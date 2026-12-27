/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup st25dv
 * @brief ST25DV driver.
 *
 * See <tessera/drivers/st25dv.h>.
 *
 * Error classification: the I2C controller reports every not-acknowledged byte the same way, so
 * after a failed transfer the driver sends a device select without data. If the device does not
 * answer it is busy (-EBUSY). If it answers, the failed transfer is repeated once, because an RF
 * request that ended meanwhile may have caused the failure, and a refused transfer changes nothing
 * in the device. A second failure means that the device refused the transfer.
 *
 * After a write, the device is silent until its write cycle ends (acknowledge polling). Once the
 * cycle ends, an RF request may take the device first and keep it silent for tens of
 * milliseconds. A device still silent after twice the longest write cycle is therefore busy as
 * well (-EBUSY): the driver cannot tell it from a write cycle that does not end.
 */

/** Devicetree compatible of the ST25DV. */
#define DT_DRV_COMPAT st_st25dv

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/pm/device.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/st25dv.h>

#include "st25dv_protocol.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(st25dv, CONFIG_TESSERA_ST25DV_LOG_LEVEL);

/**
 * Longest wait for the end of one write cycle: twice the maximum write time. A device silent for
 * longer is busy with an RF request.
 */
#define ST25DV_WRITE_CYCLE_TIMEOUT_MS 10U

/** Interval between two checks for the end of a write cycle. */
#define ST25DV_WRITE_CYCLE_POLL_INTERVAL_US 500U

/**
 * Largest read transfer. The RF interface gets no answer while I2C is busy, so long reads are
 * split to let RF requests in between (256 bytes take about 6 ms at 400 kHz).
 */
#define ST25DV_READ_TRANSFER_MAX 256U

/** Constant configuration of one device, from the devicetree. */
struct st25dv_configuration {
	/** I2C bus and user memory device select (E2 = 0). */
	struct i2c_dt_spec i2c;
	/** Low-power-down line. No port if the devicetree has no lpd-gpios. */
	struct gpio_dt_spec low_power_down;
	/** GPO interrupt line. No port if the devicetree has no gpo-gpios. */
	struct gpio_dt_spec gpo;
};

/** Run-time data of one device. */
struct st25dv_data {
	/** Serialises the calls on the device. */
	struct k_mutex lock;
	/** Identification, valid when identified is true. */
	struct st25dv_information information;
	/** The identification has been read and checked. */
	bool identified;
	/** The open I2C security session holds a power management reference. */
	bool session_holds_power;
	/** The device, for the GPO interrupt. */
	const struct device *dev;
	/** GPIO callback of the GPO line. */
	struct gpio_callback gpo_line_callback;
	/** Callback of the GPO events, NULL when none is set. */
	st25dv_gpo_callback_t gpo_callback;
	/** User data of the GPO callback. */
	void *gpo_user_data;
};

/**
 * Passwords presented to close the I2C security session. One of them is wrong whatever the
 * device password is, and a wrong password closes the session.
 */
static const uint8_t st25dv_closing_passwords[][ST25DV_PASSWORD_SIZE] = {
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
};

/** Static registers of the area ends, in programming order of the new ends. */
static const uint16_t st25dv_area_end_registers[ST25DV_AREA_END_COUNT] = {
	ST25DV_REGISTER_ENDA1,
	ST25DV_REGISTER_ENDA2,
	ST25DV_REGISTER_ENDA3,
};

/**
 * @brief Device select of the system configuration area.
 *
 * @param configuration Device configuration.
 *
 * @return The 7-bit address of the system configuration area (E2 = 1).
 */
static uint16_t st25dv_system_area_address(const struct st25dv_configuration *configuration)
{
	return configuration->i2c.addr | ST25DV_DEVICE_SELECT_SYSTEM_AREA;
}

/**
 * @brief Check whether the device answers.
 *
 * Sends a device select without data, which programs nothing. The device does not acknowledge
 * it during a write cycle, while the RF interface is busy or while it is not powered.
 *
 * @param configuration Device configuration.
 *
 * @retval true  The device acknowledged its device select.
 * @retval false The device did not answer.
 */
static bool st25dv_answers(const struct st25dv_configuration *configuration)
{
	uint8_t unused = 0;

	return i2c_write_dt(&configuration->i2c, &unused, 0) == 0;
}

/**
 * @brief Write a frame (address and data) to the device, with error classification.
 *
 * @param configuration Device configuration.
 * @param address Device select of the target area.
 * @param frame Address bytes followed by the data.
 * @param length Length of the frame in bytes.
 *
 * @retval 0       Success.
 * @retval -EBUSY  The device does not answer.
 * @retval -EACCES The device refused the write.
 */
static int st25dv_write_frame(const struct st25dv_configuration *configuration, uint16_t address,
			      const uint8_t *frame, size_t length)
{
	for (int attempt = 0; attempt < 2; attempt++) {
		if (i2c_write(configuration->i2c.bus, frame, length, address) == 0) {
			return 0;
		}
		if (!st25dv_answers(configuration)) {
			return -EBUSY;
		}
	}

	return -EACCES;
}

/**
 * @brief Read from an address of the device, with error classification.
 *
 * @param configuration Device configuration.
 * @param address Device select of the target area.
 * @param offset Address of the first byte in the area.
 * @param[out] buffer Data read.
 * @param length Number of bytes to read.
 *
 * @retval 0      Success.
 * @retval -EBUSY The device does not answer.
 * @retval -EIO   The device answers but the read failed.
 */
static int st25dv_read_bytes(const struct st25dv_configuration *configuration, uint16_t address,
			     uint16_t offset, uint8_t *buffer, size_t length)
{
	uint8_t frame[ST25DV_ADDRESS_SIZE];

	sys_put_be16(offset, frame);

	for (int attempt = 0; attempt < 2; attempt++) {
		if (i2c_write_read(configuration->i2c.bus, address, frame, sizeof(frame), buffer,
				   length) == 0) {
			return 0;
		}
		if (!st25dv_answers(configuration)) {
			return -EBUSY;
		}
	}

	return -EIO;
}

/**
 * @brief Wait for the end of a write cycle.
 *
 * The device does not answer until its write cycle ends (acknowledge polling). Still silent after
 * ST25DV_WRITE_CYCLE_TIMEOUT_MS, twice the longest write cycle, it is busy: an RF request took it
 * at the end of the cycle.
 *
 * @param configuration Device configuration.
 *
 * @retval 0      The device answers again.
 * @retval -EBUSY The device did not answer within ST25DV_WRITE_CYCLE_TIMEOUT_MS. It had
 *                acknowledged the data of the write.
 */
static int st25dv_wait_for_write_cycle(const struct st25dv_configuration *configuration)
{
	k_timepoint_t deadline = sys_timepoint_calc(K_MSEC(ST25DV_WRITE_CYCLE_TIMEOUT_MS));

	do {
		k_sleep(K_USEC(ST25DV_WRITE_CYCLE_POLL_INTERVAL_US));
		if (st25dv_answers(configuration)) {
			return 0;
		}
	} while (!sys_timepoint_expired(deadline));

	LOG_WRN("Silent %u ms after a write: RF interface busy", ST25DV_WRITE_CYCLE_TIMEOUT_MS);

	return -EBUSY;
}

/**
 * @brief Check that the identification registers describe a supported device.
 *
 * @param identification Identification registers (MEM_SIZE to IC_REV).
 * @param[out] information Identification, filled on success.
 *
 * @retval 0       The device is an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval -ENODEV The device is not supported.
 */
static int st25dv_decode_identification(const uint8_t *identification,
					struct st25dv_information *information)
{
	const uint8_t *uid = &identification[ST25DV_IDENTIFICATION_UID];
	uint32_t blocks = sys_get_le16(&identification[ST25DV_IDENTIFICATION_MEMORY_SIZE]) + 1U;
	uint32_t block_size = identification[ST25DV_IDENTIFICATION_BLOCK_SIZE] + 1U;
	uint8_t ic_reference = identification[ST25DV_IDENTIFICATION_IC_REFERENCE];
	uint32_t memory_size = blocks * block_size;
	bool supported;

	if (ic_reference == ST25DV_IC_REFERENCE_04KC) {
		supported = memory_size == ST25DV_MEMORY_SIZE_04KC;
	} else if (ic_reference == ST25DV_IC_REFERENCE_16KC_64KC) {
		supported = (memory_size == ST25DV_MEMORY_SIZE_16KC) ||
			    (memory_size == ST25DV_MEMORY_SIZE_64KC);
	} else {
		supported = false;
	}

	supported = supported && (block_size == ST25DV_BLOCK_SIZE) &&
		    (uid[ST25DV_UID_MANUFACTURER_CODE_BYTE] == ST25DV_UID_MANUFACTURER_CODE) &&
		    (uid[ST25DV_UID_ALLOCATION_CLASS_BYTE] == ST25DV_UID_ALLOCATION_CLASS);
	if (!supported) {
		LOG_ERR("Unsupported device: IC reference 0x%02x, %u blocks of %u bytes",
			ic_reference, blocks, block_size);
		return -ENODEV;
	}

	memcpy(information->uid, uid, ST25DV_UID_SIZE);
	information->ic_reference = ic_reference;
	information->ic_revision = identification[ST25DV_IDENTIFICATION_IC_REVISION];
	information->memory_size = (uint16_t)memory_size;

	return 0;
}

/**
 * @brief Read and check the identification of the device, once.
 *
 * Called with the device lock held and the device resumed.
 *
 * @param dev ST25DV device.
 *
 * @retval 0       The identification is available in the device data.
 * @retval -EBUSY  The device does not answer.
 * @retval -ENODEV The device is not supported.
 * @retval <0      Other read error.
 */
static int st25dv_identify(const struct device *dev)
{
	const struct st25dv_configuration *configuration = dev->config;
	struct st25dv_data *data = dev->data;
	uint8_t identification[ST25DV_IDENTIFICATION_SIZE];
	int result;

	if (data->identified) {
		return 0;
	}

	result = st25dv_read_bytes(configuration, st25dv_system_area_address(configuration),
				   ST25DV_IDENTIFICATION_START, identification,
				   sizeof(identification));
	if (result == -EBUSY) {
		/* Transient: an RF request has the device, and the caller may retry at once. */
		LOG_DBG("Identification not read: device busy");
		return result;
	}
	if (result < 0) {
		LOG_WRN("Cannot read the identification (%d)", result);
		return result;
	}

	result = st25dv_decode_identification(identification, &data->information);
	if (result < 0) {
		return result;
	}

	data->identified = true;
	LOG_INF("ST25DV with %u bytes of user memory, IC revision 0x%02x",
		data->information.memory_size, data->information.ic_revision);

	return 0;
}

/**
 * @brief Take the device for a call: lock it, resume it and identify it.
 *
 * On success the caller must release the device with st25dv_release().
 *
 * @param dev ST25DV device.
 *
 * @retval 0  The device is ready for the call.
 * @retval <0 Error from power management or from the identification. The device is released.
 */
static int st25dv_acquire(const struct device *dev)
{
	struct st25dv_data *data = dev->data;
	int result;

	(void)k_mutex_lock(&data->lock, K_FOREVER);

	result = pm_device_runtime_get(dev);
	if (result < 0) {
		LOG_ERR("Cannot resume the device (%d)", result);
		(void)k_mutex_unlock(&data->lock);
		return result;
	}

	result = st25dv_identify(dev);
	if (result < 0) {
		(void)pm_device_runtime_put(dev);
		(void)k_mutex_unlock(&data->lock);
		return result;
	}

	return 0;
}

/**
 * @brief Release the device taken by st25dv_acquire().
 *
 * @param dev ST25DV device.
 */
static void st25dv_release(const struct device *dev)
{
	struct st25dv_data *data = dev->data;
	int result;

	result = pm_device_runtime_put(dev);
	if (result < 0) {
		LOG_ERR("Cannot suspend the device (%d)", result);
	}

	(void)k_mutex_unlock(&data->lock);
}

/**
 * @brief Check that a range is inside the user memory.
 *
 * @param data Device data, with the identification.
 * @param offset Offset of the first byte.
 * @param length Number of bytes.
 *
 * @retval true  The range is inside the user memory.
 * @retval false The range ends after the user memory.
 */
static bool st25dv_range_is_valid(const struct st25dv_data *data, uint16_t offset, size_t length)
{
	size_t memory_size = data->information.memory_size;

	return (length <= memory_size) && (offset <= (memory_size - length));
}

/**
 * @brief Driver API: read the identification of the device.
 *
 * @param dev ST25DV device.
 * @param[out] information Identification of the device.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_get_information().
 */
static int st25dv_api_get_information(const struct device *dev,
				      struct st25dv_information *information)
{
	struct st25dv_data *data = dev->data;
	int result;

	__ASSERT_NO_MSG(information != NULL);

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	*information = data->information;
	st25dv_release(dev);

	return 0;
}

/**
 * @brief Driver API: read user memory.
 *
 * @param dev ST25DV device.
 * @param offset Offset of the first byte in the user memory.
 * @param[out] buffer Data read.
 * @param length Number of bytes to read.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_read().
 */
static int st25dv_api_read(const struct device *dev, uint16_t offset, void *buffer, size_t length)
{
	const struct st25dv_configuration *configuration = dev->config;
	struct st25dv_data *data = dev->data;
	uint8_t *destination = buffer;
	int result;

	__ASSERT_NO_MSG((buffer != NULL) || (length == 0));

	if (length == 0) {
		return 0;
	}

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	if (!st25dv_range_is_valid(data, offset, length)) {
		result = -EINVAL;
	}

	while ((result == 0) && (length > 0)) {
		size_t transfer_length = MIN(length, ST25DV_READ_TRANSFER_MAX);

		result = st25dv_read_bytes(configuration, configuration->i2c.addr, offset,
					   destination, transfer_length);
		offset += transfer_length;
		destination += transfer_length;
		length -= transfer_length;
	}

	st25dv_release(dev);

	return result;
}

/**
 * @brief Driver API: write user memory, one EEPROM row per transfer.
 *
 * @param dev ST25DV device.
 * @param offset Offset of the first byte in the user memory.
 * @param data Data to write.
 * @param length Number of bytes to write.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_write().
 */
static int st25dv_api_write(const struct device *dev, uint16_t offset, const void *data,
			    size_t length)
{
	const struct st25dv_configuration *configuration = dev->config;
	const uint8_t *source = data;
	int result;

	__ASSERT_NO_MSG((data != NULL) || (length == 0));

	if (length == 0) {
		return 0;
	}

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	if (!st25dv_range_is_valid(dev->data, offset, length)) {
		result = -EINVAL;
	}

	while ((result == 0) && (length > 0)) {
		uint8_t frame[ST25DV_ADDRESS_SIZE + ST25DV_ROW_SIZE];
		size_t row_length = MIN(length, ST25DV_ROW_SIZE - (offset % ST25DV_ROW_SIZE));

		sys_put_be16(offset, frame);
		memcpy(&frame[ST25DV_ADDRESS_SIZE], source, row_length);

		result = st25dv_write_frame(configuration, configuration->i2c.addr, frame,
					    ST25DV_ADDRESS_SIZE + row_length);
		if (result == 0) {
			result = st25dv_wait_for_write_cycle(configuration);
		}

		offset += row_length;
		source += row_length;
		length -= row_length;
	}

	st25dv_release(dev);

	return result;
}

/**
 * @brief Erase a buffer that held a password, so that no copy stays in memory.
 *
 * Volatile accesses: the compiler cannot drop the stores to a buffer that is not used again.
 *
 * @param buffer Buffer to erase.
 * @param length Length of the buffer in bytes.
 */
static void st25dv_erase(uint8_t *buffer, size_t length)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0; index < length; index++) {
		byte[index] = 0;
	}
}

/**
 * @brief Send an I2C password command: present or write.
 *
 * @param configuration Device configuration.
 * @param password Password, ST25DV_PASSWORD_SIZE bytes, most significant byte first.
 * @param validation_code ST25DV_PASSWORD_PRESENT_CODE or ST25DV_PASSWORD_WRITE_CODE.
 *
 * @retval 0       The device accepted the command.
 * @retval -EBUSY  The device does not answer.
 * @retval -EACCES The device refused the command.
 */
static int st25dv_send_password_command(const struct st25dv_configuration *configuration,
					const uint8_t *password, uint8_t validation_code)
{
	uint8_t frame[ST25DV_ADDRESS_SIZE + ST25DV_PASSWORD_COMMAND_LENGTH];
	uint8_t *command = &frame[ST25DV_ADDRESS_SIZE];
	int result;

	sys_put_be16(ST25DV_PASSWORD_ADDRESS, frame);
	memcpy(command, password, ST25DV_PASSWORD_SIZE);
	command[ST25DV_PASSWORD_SIZE] = validation_code;
	memcpy(&command[ST25DV_PASSWORD_SIZE + 1U], password, ST25DV_PASSWORD_SIZE);

	result = st25dv_write_frame(configuration, st25dv_system_area_address(configuration), frame,
				    sizeof(frame));
	st25dv_erase(frame, sizeof(frame));

	return result;
}

/**
 * @brief Read whether the I2C security session is open.
 *
 * @param configuration Device configuration.
 * @param[out] open The session is open.
 *
 * @retval 0  Success.
 * @retval <0 Read error (see st25dv_read_bytes()).
 */
static int st25dv_read_session_state(const struct st25dv_configuration *configuration, bool *open)
{
	uint8_t status;
	int result;

	result = st25dv_read_bytes(configuration, configuration->i2c.addr,
				   ST25DV_DYNAMIC_REGISTER_I2C_SSO, &status, sizeof(status));
	if (result == 0) {
		*open = (status & ST25DV_I2C_SSO_OPEN) != 0;
	}

	return result;
}

/**
 * @brief Keep the device powered while the I2C security session is open.
 *
 * Power-down closes the session, so an open session holds a power management reference, which
 * is released when the session closes. Called with the device taken (st25dv_acquire()).
 *
 * @param dev ST25DV device.
 * @param open The session is open.
 */
static void st25dv_follow_session(const struct device *dev, bool open)
{
	struct st25dv_data *data = dev->data;
	int result;

	if (open && !data->session_holds_power) {
		result = pm_device_runtime_get(dev);
		if (result < 0) {
			LOG_ERR("Cannot keep the device powered for the session (%d)", result);
			return;
		}
		data->session_holds_power = true;
	} else if (!open && data->session_holds_power) {
		result = pm_device_runtime_put(dev);
		if (result < 0) {
			LOG_ERR("Cannot release the device after the session (%d)", result);
		}
		data->session_holds_power = false;
	} else {
		/* Nothing changes. */
	}
}

/**
 * @brief Write one static register and wait for the end of its write cycle.
 *
 * @param configuration Device configuration.
 * @param address Register address.
 * @param value New value.
 *
 * @retval 0       Success.
 * @retval -EACCES The device refused the write.
 * @retval -EBUSY  The device does not answer.
 */
static int st25dv_write_register(const struct st25dv_configuration *configuration, uint16_t address,
				 uint8_t value)
{
	uint8_t frame[ST25DV_ADDRESS_SIZE + 1U];
	int result;

	sys_put_be16(address, frame);
	frame[ST25DV_ADDRESS_SIZE] = value;

	result = st25dv_write_frame(configuration, st25dv_system_area_address(configuration), frame,
				    sizeof(frame));
	if (result == 0) {
		result = st25dv_wait_for_write_cycle(configuration);
	}

	return result;
}

/**
 * @brief I2C_CFG bits that the devicetree address fixes: device code and E0.
 *
 * @param configuration Device configuration.
 *
 * @return Expected value of the I2C_CFG bits in ST25DV_I2C_CFG_ADDRESS_MASK.
 */
static uint8_t st25dv_i2c_cfg_address_bits(const struct st25dv_configuration *configuration)
{
	uint16_t address = configuration->i2c.addr;

	return (uint8_t)(((address >> 3) & 0x0fU) | ((address & 0x01U) << 4));
}

/**
 * @brief Check a set of area ends against the programming rules of the device.
 *
 * Each end is before the next one, unless it is the last end of the memory, which every
 * following end then repeats.
 *
 * @param area_ends ENDA1, ENDA2 and ENDA3.
 * @param last_end Area end register value of the last byte of the memory.
 *
 * @retval true  The ends are valid.
 * @retval false The ends are invalid.
 */
static bool st25dv_area_ends_are_valid(const uint8_t *area_ends, uint8_t last_end)
{
	if (area_ends[ST25DV_AREA_END_COUNT - 1U] > last_end) {
		return false;
	}

	for (size_t index = 0; index < (ST25DV_AREA_END_COUNT - 1U); index++) {
		bool at_last_end = area_ends[index] == last_end;

		if (at_last_end && (area_ends[index + 1U] != last_end)) {
			return false;
		}

		if (!at_last_end && (area_ends[index] >= area_ends[index + 1U])) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Program the area ends with the procedure of the device.
 *
 * An end register can only be written while the following ones are at the end of the memory.
 * Step 1 moves ENDA3, then ENDA2, to the end of the memory. Step 2 writes ENDA1, ENDA2 and
 * ENDA3 in this order. Registers that already hold the needed value are not written: writing
 * the same value can break the rules (an end equal to the next one).
 *
 * @param configuration Device configuration.
 * @param area_ends New ENDA1, ENDA2 and ENDA3, valid for the memory size.
 * @param last_end Area end register value of the last byte of the memory.
 *
 * @retval 0  Success.
 * @retval <0 Read or write error (see st25dv_write_register()).
 */
static int st25dv_program_area_ends(const struct st25dv_configuration *configuration,
				    const uint8_t *area_ends, uint8_t last_end)
{
	uint8_t registers[ST25DV_REGISTER_ENDA3 - ST25DV_REGISTER_ENDA1 + 1];
	uint8_t current[ST25DV_AREA_END_COUNT];
	int result;

	result = st25dv_read_bytes(configuration, st25dv_system_area_address(configuration),
				   ST25DV_REGISTER_ENDA1, registers, sizeof(registers));
	if (result < 0) {
		return result;
	}

	for (size_t index = 0; index < ST25DV_AREA_END_COUNT; index++) {
		current[index] =
			registers[st25dv_area_end_registers[index] - ST25DV_REGISTER_ENDA1];
	}

	if (memcmp(current, area_ends, sizeof(current)) == 0) {
		return 0;
	}

	/* Step 1: ENDA3, then ENDA2, at the end of the memory. */
	for (size_t step = 0; (result == 0) && (step < (ST25DV_AREA_END_COUNT - 1U)); step++) {
		size_t index = ST25DV_AREA_END_COUNT - 1U - step;

		if (current[index] != last_end) {
			result = st25dv_write_register(configuration,
						       st25dv_area_end_registers[index], last_end);
			current[index] = last_end;
		}
	}

	/* Step 2: the new ends, from ENDA1 to ENDA3. */
	for (size_t index = 0; (result == 0) && (index < ST25DV_AREA_END_COUNT); index++) {
		if (current[index] != area_ends[index]) {
			result = st25dv_write_register(
				configuration, st25dv_area_end_registers[index], area_ends[index]);
			current[index] = area_ends[index];
		}
	}

	return result;
}

/**
 * @brief Driver API: open the I2C security session.
 *
 * @param dev ST25DV device.
 * @param password I2C password.
 *
 * @retval 0  The session is open.
 * @retval <0 See st25dv_open_session().
 */
static int st25dv_api_open_session(const struct device *dev, const uint8_t *password)
{
	const struct st25dv_configuration *configuration = dev->config;
	bool open = false;
	int result;

	__ASSERT_NO_MSG(password != NULL);

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	result =
		st25dv_send_password_command(configuration, password, ST25DV_PASSWORD_PRESENT_CODE);
	if (result == 0) {
		result = st25dv_read_session_state(configuration, &open);
	}

	if (result == 0) {
		st25dv_follow_session(dev, open);
		if (!open) {
			LOG_WRN("Wrong I2C password");
			result = -EACCES;
		}
	}

	st25dv_release(dev);

	return result;
}

/**
 * @brief Driver API: close the I2C security session.
 *
 * Presents the closing passwords one after the other until the session is closed: the first
 * one opens the session if it happens to be the device password, the second one then closes it.
 *
 * @param dev ST25DV device.
 *
 * @retval 0  The session is closed.
 * @retval <0 See st25dv_close_session().
 */
static int st25dv_api_close_session(const struct device *dev)
{
	const struct st25dv_configuration *configuration = dev->config;
	bool open = true;
	int result;

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	for (size_t index = 0;
	     (result == 0) && open && (index < ARRAY_SIZE(st25dv_closing_passwords)); index++) {
		result =
			st25dv_send_password_command(configuration, st25dv_closing_passwords[index],
						     ST25DV_PASSWORD_PRESENT_CODE);
		if (result == 0) {
			result = st25dv_read_session_state(configuration, &open);
		}
	}

	if (result == 0) {
		__ASSERT(!open, "two different passwords opened the session");
		st25dv_follow_session(dev, false);
	}

	st25dv_release(dev);

	return result;
}

/**
 * @brief Driver API: change the I2C password.
 *
 * @param dev ST25DV device.
 * @param new_password New I2C password.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_change_password().
 */
static int st25dv_api_change_password(const struct device *dev, const uint8_t *new_password)
{
	const struct st25dv_configuration *configuration = dev->config;
	int result;

	__ASSERT_NO_MSG(new_password != NULL);

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = st25dv_send_password_command(configuration, new_password,
					      ST25DV_PASSWORD_WRITE_CODE);
	if (result == 0) {
		result = st25dv_wait_for_write_cycle(configuration);
	}

	st25dv_release(dev);

	return result;
}

/**
 * @brief Driver API: read a static register.
 *
 * @param dev ST25DV device.
 * @param address Register address.
 * @param[out] value Register value.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_read_configuration().
 */
static int st25dv_api_read_configuration(const struct device *dev, uint16_t address, uint8_t *value)
{
	const struct st25dv_configuration *configuration = dev->config;
	int result;

	__ASSERT_NO_MSG(value != NULL);

	if (address >= ST25DV_STATIC_REGISTER_COUNT) {
		return -EINVAL;
	}

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = st25dv_read_bytes(configuration, st25dv_system_area_address(configuration),
				   address, value, 1);

	st25dv_release(dev);

	return result;
}

/**
 * @brief Driver API: write a static register.
 *
 * @param dev ST25DV device.
 * @param address Register address.
 * @param value New value.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_write_configuration().
 */
static int st25dv_api_write_configuration(const struct device *dev, uint16_t address, uint8_t value)
{
	const struct st25dv_configuration *configuration = dev->config;
	int result;

	if (address > ST25DV_REGISTER_WRITABLE_LAST) {
		return -EINVAL;
	}

	if ((address == ST25DV_REGISTER_I2C_CFG) &&
	    ((value & ST25DV_I2C_CFG_ADDRESS_MASK) != st25dv_i2c_cfg_address_bits(configuration))) {
		LOG_ERR("I2C_CFG 0x%02x would move the device to another address", value);
		return -EINVAL;
	}

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = st25dv_write_register(configuration, address, value);

	st25dv_release(dev);

	return result;
}

/**
 * @brief Driver API: split the user memory into areas.
 *
 * @param dev ST25DV device.
 * @param area_ends ENDA1, ENDA2 and ENDA3.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_set_area_ends().
 */
static int st25dv_api_set_area_ends(const struct device *dev, const uint8_t *area_ends)
{
	const struct st25dv_configuration *configuration = dev->config;
	struct st25dv_data *data = dev->data;
	uint8_t last_end;
	int result;

	__ASSERT_NO_MSG(area_ends != NULL);

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	last_end = ST25DV_AREA_END(data->information.memory_size - 1U);
	if (st25dv_area_ends_are_valid(area_ends, last_end)) {
		result = st25dv_program_area_ends(configuration, area_ends, last_end);
	} else {
		result = -EINVAL;
	}

	st25dv_release(dev);

	return result;
}

/**
 * @brief Driver API: read a dynamic register.
 *
 * @param dev ST25DV device.
 * @param address Register address.
 * @param[out] value Register value.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_read_dynamic_register().
 */
static int st25dv_api_read_dynamic_register(const struct device *dev, uint16_t address,
					    uint8_t *value)
{
	const struct st25dv_configuration *configuration = dev->config;
	int result;

	__ASSERT_NO_MSG(value != NULL);

	if ((address < ST25DV_DYNAMIC_REGISTERS_START) ||
	    (address >= (ST25DV_DYNAMIC_REGISTERS_START + ST25DV_DYNAMIC_REGISTER_COUNT))) {
		return -EINVAL;
	}

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = st25dv_read_bytes(configuration, configuration->i2c.addr, address, value, 1);

	st25dv_release(dev);

	return result;
}

/**
 * @brief Driver API: write a dynamic register.
 *
 * @param dev ST25DV device.
 * @param address Register address.
 * @param value New value.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_write_dynamic_register().
 */
static int st25dv_api_write_dynamic_register(const struct device *dev, uint16_t address,
					     uint8_t value)
{
	const struct st25dv_configuration *configuration = dev->config;
	uint8_t frame[ST25DV_ADDRESS_SIZE + 1U];
	int result;

	/* The fast transfer mode is not supported: MB_CTRL_Dyn stays as it is. */
	if ((address != ST25DV_DYNAMIC_REGISTER_GPO_CTRL) &&
	    (address != ST25DV_DYNAMIC_REGISTER_EH_CTRL) &&
	    (address != ST25DV_DYNAMIC_REGISTER_RF_MNGT)) {
		return -EINVAL;
	}

	result = st25dv_acquire(dev);
	if (result < 0) {
		return result;
	}

	/* A dynamic register write takes effect at the stop condition, without write cycle. */
	sys_put_be16(address, frame);
	frame[ST25DV_ADDRESS_SIZE] = value;
	result = st25dv_write_frame(configuration, configuration->i2c.addr, frame, sizeof(frame));

	st25dv_release(dev);

	return result;
}

/**
 * @brief GPIO callback of the GPO line: calls the callback of the GPO events.
 *
 * Interrupt context.
 *
 * @param port GPIO controller of the GPO line.
 * @param callback GPIO callback of the device.
 * @param pins Pins that triggered the interrupt.
 */
static void st25dv_gpo_line_changed(const struct device *port, struct gpio_callback *callback,
				    gpio_port_pins_t pins)
{
	struct st25dv_data *data = CONTAINER_OF(callback, struct st25dv_data, gpo_line_callback);
	st25dv_gpo_callback_t gpo_callback = data->gpo_callback;

	ARG_UNUSED(port);
	ARG_UNUSED(pins);

	if (gpo_callback != NULL) {
		gpo_callback(data->dev, data->gpo_user_data);
	}
}

/**
 * @brief Driver API: set the callback of the GPO events.
 *
 * The interrupt is disabled while the callback changes, so that it never runs with the user data
 * of another callback.
 *
 * @param dev ST25DV device.
 * @param callback Callback, or NULL.
 * @param user_data User data of the callback.
 *
 * @retval 0  Success.
 * @retval <0 See st25dv_set_gpo_callback().
 */
static int st25dv_api_set_gpo_callback(const struct device *dev, st25dv_gpo_callback_t callback,
				       void *user_data)
{
	const struct st25dv_configuration *configuration = dev->config;
	struct st25dv_data *data = dev->data;
	int result;

	if (configuration->gpo.port == NULL) {
		return -ENOTSUP;
	}

	(void)k_mutex_lock(&data->lock, K_FOREVER);

	result = gpio_pin_interrupt_configure_dt(&configuration->gpo, GPIO_INT_DISABLE);
	if (result == 0) {
		data->gpo_callback = callback;
		data->gpo_user_data = user_data;
		if (callback != NULL) {
			result = gpio_pin_interrupt_configure_dt(&configuration->gpo,
								 GPIO_INT_EDGE_TO_ACTIVE);
		}
	}

	(void)k_mutex_unlock(&data->lock);

	return result;
}

/**
 * @brief Configure the GPO line as an input with its GPIO callback, interrupt disabled.
 *
 * @param dev ST25DV device.
 *
 * @retval 0       Success, or the devicetree has no GPO line.
 * @retval -ENODEV The GPIO controller of the GPO line is not ready.
 * @retval <0      Error from the GPIO driver.
 */
static int st25dv_init_gpo(const struct device *dev)
{
	const struct st25dv_configuration *configuration = dev->config;
	struct st25dv_data *data = dev->data;
	int result;

	if (configuration->gpo.port == NULL) {
		return 0;
	}

	if (!gpio_is_ready_dt(&configuration->gpo)) {
		LOG_ERR("GPO GPIO not ready");
		return -ENODEV;
	}

	result = gpio_pin_configure_dt(&configuration->gpo, GPIO_INPUT);
	if (result < 0) {
		return result;
	}

	gpio_init_callback(&data->gpo_line_callback, st25dv_gpo_line_changed,
			   BIT(configuration->gpo.pin));

	return gpio_add_callback_dt(&configuration->gpo, &data->gpo_line_callback);
}

/**
 * @brief Drive the low-power-down line.
 *
 * @param configuration Device configuration.
 * @param low_power_down true to put the device in low power down, false to power it.
 *
 * @retval 0  Success, or the devicetree has no low-power-down line.
 * @retval <0 Error from the GPIO driver.
 */
static int st25dv_set_low_power_down(const struct st25dv_configuration *configuration,
				     bool low_power_down)
{
	if (configuration->low_power_down.port == NULL) {
		return 0;
	}

	return gpio_pin_set_dt(&configuration->low_power_down, low_power_down ? 1 : 0);
}

/**
 * @brief Power management action.
 *
 * TURN_ON configures the low-power-down line, active: the device starts in low power down.
 * RESUME releases it and waits for the boot of the device. SUSPEND asserts it.
 *
 * The identification is read again after each power-up: one short read that also confirms that
 * the device answers before the access.
 *
 * @param dev ST25DV device.
 * @param action Power management action.
 *
 * @retval 0        Success.
 * @retval -ENOTSUP Unsupported action.
 * @retval <0       Error from the GPIO driver.
 */
static int st25dv_pm_action(const struct device *dev, enum pm_device_action action)
{
	const struct st25dv_configuration *configuration = dev->config;
	struct st25dv_data *data = dev->data;
	int result;

	switch (action) {
	case PM_DEVICE_ACTION_TURN_ON:
		if (configuration->low_power_down.port == NULL) {
			return 0;
		}
		return gpio_pin_configure_dt(&configuration->low_power_down, GPIO_OUTPUT_ACTIVE);
	case PM_DEVICE_ACTION_RESUME:
		result = st25dv_set_low_power_down(configuration, false);
		if ((result == 0) && (configuration->low_power_down.port != NULL)) {
			k_sleep(K_USEC(ST25DV_BOOT_TIME_MAX_US));
		}
		return result;
	case PM_DEVICE_ACTION_SUSPEND:
		result = st25dv_set_low_power_down(configuration, true);
		if ((result == 0) && (configuration->low_power_down.port != NULL)) {
			data->identified = false;
		}
		return result;
	default:
		return -ENOTSUP;
	}
}

/**
 * @brief Initialise the device.
 *
 * Does no I2C transfer: the RF interface may keep the device busy at boot, which would leave the
 * device not ready until the next reset. The device is identified on the first call. The GPO line
 * is configured with its interrupt disabled until a GPO callback is set.
 *
 * @param dev ST25DV device.
 *
 * @retval 0       Success.
 * @retval -ENODEV The I2C bus or a GPIO controller is not ready.
 * @retval <0      Error from the GPIO driver or from power management.
 */
static int st25dv_init(const struct device *dev)
{
	const struct st25dv_configuration *configuration = dev->config;
	struct st25dv_data *data = dev->data;
	int result;

	(void)k_mutex_init(&data->lock);
	data->dev = dev;

	if (!i2c_is_ready_dt(&configuration->i2c)) {
		LOG_ERR("I2C bus not ready");
		return -ENODEV;
	}

	if ((configuration->low_power_down.port != NULL) &&
	    !gpio_is_ready_dt(&configuration->low_power_down)) {
		LOG_ERR("Low-power-down GPIO not ready");
		return -ENODEV;
	}

	result = st25dv_init_gpo(dev);
	if (result < 0) {
		return result;
	}

	return pm_device_driver_init(dev, st25dv_pm_action);
}

/** Driver API of the ST25DV. */
static DEVICE_API(st25dv, st25dv_api) = {
	.get_information = st25dv_api_get_information,
	.read = st25dv_api_read,
	.write = st25dv_api_write,
	.open_session = st25dv_api_open_session,
	.close_session = st25dv_api_close_session,
	.change_password = st25dv_api_change_password,
	.read_configuration = st25dv_api_read_configuration,
	.write_configuration = st25dv_api_write_configuration,
	.set_area_ends = st25dv_api_set_area_ends,
	.read_dynamic_register = st25dv_api_read_dynamic_register,
	.write_dynamic_register = st25dv_api_write_dynamic_register,
	.set_gpo_callback = st25dv_api_set_gpo_callback,
};

/**
 * @brief Define the device of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define ST25DV_DEFINE(inst)                                                                        \
	BUILD_ASSERT((DT_INST_REG_ADDR(inst) &                                                     \
		      (ST25DV_DEVICE_SELECT_SYSTEM_AREA | ST25DV_DEVICE_SELECT_E1)) ==             \
			     ST25DV_DEVICE_SELECT_E1,                                              \
		     "st,st25dv: reg must be the user memory device select (E2 = 0, E1 = 1)");     \
                                                                                                   \
	static const struct st25dv_configuration st25dv_configuration_##inst = {                   \
		.i2c = I2C_DT_SPEC_INST_GET(inst),                                                 \
		.low_power_down = GPIO_DT_SPEC_INST_GET_OR(inst, lpd_gpios, {0}),                  \
		.gpo = GPIO_DT_SPEC_INST_GET_OR(inst, gpo_gpios, {0}),                             \
	};                                                                                         \
                                                                                                   \
	static struct st25dv_data st25dv_data_##inst;                                              \
                                                                                                   \
	PM_DEVICE_DT_INST_DEFINE(inst, st25dv_pm_action);                                          \
                                                                                                   \
	DEVICE_DT_INST_DEFINE(inst, st25dv_init, PM_DEVICE_DT_INST_GET(inst), &st25dv_data_##inst, \
			      &st25dv_configuration_##inst, POST_KERNEL,                           \
			      CONFIG_TESSERA_ST25DV_INIT_PRIORITY, &st25dv_api);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(ST25DV_DEFINE)
