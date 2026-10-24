/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * ST25DV emulator for native_sim. See <tessera/drivers/st25dv_emulator.h> and README.md.
 *
 * The emulator registers on the I2C emulation controller at both device selects of the node:
 * the user memory (E2 = 0, the node address) and the system configuration area (E2 = 1). It
 * watches the low-power-down line through the GPIO emulator.
 */

#define DT_DRV_COMPAT st_st25dv

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/drivers/i2c_emul.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

#include "../st25dv_protocol.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(st25dv_emulator, CONFIG_TESSERA_ST25DV_LOG_LEVEL);

/* Value read from an address that cannot be read: the device releases SDA. */
#define ST25DV_EMULATOR_UNREADABLE 0xff

/* Fixed UID bytes of the emulated device: serial number (bytes 0–4). */
static const uint8_t st25dv_emulator_serial_number[] = {0x10, 0x32, 0x54, 0x76, 0x98};

/* UID byte 5: ST product code of the JF devices (CMOS GPO, low-power-down input). */
#define ST25DV_EMULATOR_PRODUCT_CODE_04KC_JF      0x52
#define ST25DV_EMULATOR_PRODUCT_CODE_16KC_64KC_JF 0x53
#define ST25DV_EMULATOR_PRODUCT_CODE_BYTE         5

/* IC revision of the emulated device: any value, the datasheet gives none. */
#define ST25DV_EMULATOR_IC_REVISION 0x12

/** Constant configuration of one emulator, from the devicetree. */
struct st25dv_emulator_configuration {
	/** Low-power-down line. No port if the devicetree has no lpd-gpios. */
	struct gpio_dt_spec low_power_down;
};

/** Run-time state of one emulated device. */
struct st25dv_emulator_data {
	/** Registration on the I2C emulation controller at the system area device select. */
	struct i2c_emul system_area_bus;
	/** Callback on the changes of the low-power-down line. */
	struct gpio_callback low_power_down_callback;
	/** The emulator, for the callbacks. */
	const struct emul *target;
	/** User memory, sized for the largest variant. */
	uint8_t user_memory[ST25DV_MEMORY_SIZE_64KC];
	/** Static registers of the system configuration area. */
	uint8_t static_registers[ST25DV_STATIC_REGISTER_COUNT];
	/** User memory size of the emulated variant, in bytes. */
	uint16_t memory_size;
	/** Internal address counter, shared by every device select. */
	uint16_t address_counter;
	/** The low-power-down line is high. */
	bool low_power_down;
	/** An RF request is in progress. */
	bool rf_busy;
	/** End of the current write cycle or boot, in system ticks. */
	k_ticks_t ready_at;
	/** Write time of one EEPROM row, in microseconds. */
	uint32_t write_time_us;
	/** Transfers still to refuse (fault injection). */
	unsigned int transfers_to_refuse;
	/** I2C traffic counters. */
	struct st25dv_emulator_statistics statistics;
};

/**
 * @brief Make the device unavailable until a delay has elapsed.
 *
 * @param data Emulator state.
 * @param delay_us Delay in microseconds, from now.
 */
static void st25dv_emulator_busy_for(struct st25dv_emulator_data *data, uint64_t delay_us)
{
	k_ticks_t ready_at = k_uptime_ticks() + (k_ticks_t)k_us_to_ticks_ceil64(delay_us);

	data->ready_at = MAX(data->ready_at, ready_at);
}

/**
 * @brief Follow the low-power-down line.
 *
 * A line that is not an output reads low: the device has an internal pull-down. Releasing the
 * line boots the device, which then needs its boot time before it answers.
 *
 * @param data Emulator state.
 */
static void st25dv_emulator_update_power(struct st25dv_emulator_data *data)
{
	const struct st25dv_emulator_configuration *configuration = data->target->cfg;
	bool low_power_down = false;

	if (configuration->low_power_down.port != NULL) {
		low_power_down = gpio_emul_output_get_dt(&configuration->low_power_down) == 1;
	}

	if (low_power_down == data->low_power_down) {
		return;
	}

	data->low_power_down = low_power_down;
	if (!low_power_down) {
		st25dv_emulator_busy_for(data, ST25DV_BOOT_TIME_MAX_US);
	}
}

/**
 * @brief GPIO callback: the low-power-down line changed.
 *
 * @param port GPIO emulator port.
 * @param callback Callback of the emulator.
 * @param pins Pins that changed.
 */
static void st25dv_emulator_low_power_down_changed(const struct device *port,
						   struct gpio_callback *callback,
						   gpio_port_pins_t pins)
{
	struct st25dv_emulator_data *data =
		CONTAINER_OF(callback, struct st25dv_emulator_data, low_power_down_callback);

	ARG_UNUSED(port);
	ARG_UNUSED(pins);

	st25dv_emulator_update_power(data);
}

/**
 * @brief Check whether the device acknowledges its device select.
 *
 * Consumes one injected refusal, if any.
 *
 * @param data Emulator state.
 *
 * @retval true  The device answers.
 * @retval false Injected refusal, low power down, RF busy, write cycle or boot in progress.
 */
static bool st25dv_emulator_answers(struct st25dv_emulator_data *data)
{
	if (data->transfers_to_refuse > 0) {
		data->transfers_to_refuse--;
		return false;
	}

	return !data->low_power_down && !data->rf_busy && (k_uptime_ticks() >= data->ready_at);
}

/**
 * @brief Read one byte at an address.
 *
 * @param data Emulator state.
 * @param system_area The address is in the system configuration area.
 * @param address Address of the byte.
 * @param[out] value Byte read.
 *
 * @retval true  The address can be read.
 * @retval false The address cannot be read.
 */
static bool st25dv_emulator_read_byte(const struct st25dv_emulator_data *data, bool system_area,
				      uint16_t address, uint8_t *value)
{
	if (system_area) {
		if (address < ST25DV_STATIC_REGISTER_COUNT) {
			*value = data->static_registers[address];
			return true;
		}
		return false;
	}

	if (address < data->memory_size) {
		*value = data->user_memory[address];
		return true;
	}

	return false;
}

/**
 * @brief Sequential read from the address counter.
 *
 * The device outputs bytes until it reaches an address that cannot be read, then 0xff.
 *
 * @param data Emulator state.
 * @param system_area The read is in the system configuration area.
 * @param[out] buffer Bytes read.
 * @param length Number of bytes.
 */
static void st25dv_emulator_read(struct st25dv_emulator_data *data, bool system_area,
				 uint8_t *buffer, uint32_t length)
{
	bool readable = true;

	for (uint32_t index = 0; index < length; index++) {
		uint8_t value = ST25DV_EMULATOR_UNREADABLE;

		if (readable) {
			readable = st25dv_emulator_read_byte(data, system_area,
							     data->address_counter, &value);
		}
		buffer[index] = readable ? value : ST25DV_EMULATOR_UNREADABLE;
		data->address_counter++;
	}

	data->statistics.read_transfers++;
	data->statistics.largest_read = MAX(data->statistics.largest_read, length);
}

/**
 * @brief Sequential write in the user memory, from the address counter.
 *
 * Every byte must be writable, or nothing is written. The write cycle lasts one row write time
 * per EEPROM row touched.
 *
 * @param data Emulator state.
 * @param bytes Data bytes.
 * @param length Number of data bytes.
 *
 * @retval 0    The data is written.
 * @retval -EIO A byte is not acknowledged: nothing is written.
 */
static int st25dv_emulator_write_user_memory(struct st25dv_emulator_data *data,
					     const uint8_t *bytes, uint32_t length)
{
	uint32_t start = data->address_counter;
	uint32_t end = start + length;
	uint32_t rows;

	if (length > ST25DV_SEQUENTIAL_WRITE_MAX) {
		LOG_DBG("Write of %u bytes, more than one sequential write", length);
		return -EIO;
	}

	if (end > data->memory_size) {
		LOG_DBG("Write of 0x%04x..0x%04x outside the user memory", start, end - 1U);
		return -EIO;
	}

	memcpy(&data->user_memory[start], bytes, length);
	rows = ((end - 1U) / ST25DV_ROW_SIZE) - (start / ST25DV_ROW_SIZE) + 1U;
	st25dv_emulator_busy_for(data, (uint64_t)rows * data->write_time_us);

	data->address_counter = (uint16_t)end;
	data->statistics.write_transfers++;
	data->statistics.programmed_rows += rows;
	data->statistics.largest_write = MAX(data->statistics.largest_write, length);

	return 0;
}

/**
 * @brief Process the messages of one transfer to an answering device.
 *
 * Supported transfers: a device select alone, a write (address, optional data), a current
 * address read, and a random address read (address write, then read).
 *
 * @param data Emulator state.
 * @param system_area The device select is the system configuration area.
 * @param messages Messages of the transfer.
 * @param count Number of messages.
 *
 * @retval 0    Success.
 * @retval -EIO A byte is not acknowledged, or the transfer is not supported.
 */
static int st25dv_emulator_process(struct st25dv_emulator_data *data, bool system_area,
				   struct i2c_msg *messages, int count)
{
	struct i2c_msg *first = &messages[0];

	if ((count == 2) && ((first->flags & I2C_MSG_READ) == 0) &&
	    (first->len == ST25DV_ADDRESS_SIZE) && ((messages[1].flags & I2C_MSG_READ) != 0)) {
		data->address_counter = sys_get_be16(first->buf);
		st25dv_emulator_read(data, system_area, messages[1].buf, messages[1].len);
		return 0;
	}

	if (count != 1) {
		LOG_ERR("Unsupported transfer of %d messages", count);
		return -EIO;
	}

	if ((first->flags & I2C_MSG_READ) != 0) {
		st25dv_emulator_read(data, system_area, first->buf, first->len);
		return 0;
	}

	if (first->len == 0) {
		return 0;
	}

	if (first->len < ST25DV_ADDRESS_SIZE) {
		LOG_ERR("Write without a complete address");
		return -EIO;
	}

	data->address_counter = sys_get_be16(first->buf);
	if (first->len == ST25DV_ADDRESS_SIZE) {
		return 0;
	}

	if (system_area) {
		LOG_DBG("System area write refused: I2C security session closed");
		return -EIO;
	}

	if (data->address_counter >= ST25DV_DYNAMIC_REGISTERS_START) {
		LOG_DBG("Write at 0x%04x refused", data->address_counter);
		return -EIO;
	}

	return st25dv_emulator_write_user_memory(data, &first->buf[ST25DV_ADDRESS_SIZE],
						 first->len - ST25DV_ADDRESS_SIZE);
}

/**
 * @brief I2C emulation API: transfer to the device.
 *
 * @param target ST25DV emulator.
 * @param messages Messages of the transfer. Read messages are filled.
 * @param count Number of messages.
 * @param address Device select of the transfer.
 *
 * @retval 0    Success.
 * @retval -EIO The device does not answer, or a byte is not acknowledged.
 */
static int st25dv_emulator_transfer(const struct emul *target, struct i2c_msg *messages, int count,
				    int address)
{
	struct st25dv_emulator_data *data = target->data;
	bool system_area = (address & ST25DV_DEVICE_SELECT_SYSTEM_AREA) != 0;
	int result = -EIO;

	if (st25dv_emulator_answers(data)) {
		result = st25dv_emulator_process(data, system_area, messages, count);
	}

	if (result < 0) {
		data->statistics.refused_transfers++;
	}

	return result;
}

static const struct i2c_emul_api st25dv_emulator_bus_api = {
	.transfer = st25dv_emulator_transfer,
};

/**
 * @brief Check that a range is inside the user memory.
 *
 * @param data Emulator state.
 * @param offset Offset of the first byte.
 * @param length Number of bytes.
 *
 * @retval true  The range is inside the user memory.
 * @retval false The range ends after the user memory.
 */
static bool st25dv_emulator_range_is_valid(const struct st25dv_emulator_data *data, uint16_t offset,
					   size_t length)
{
	return (length <= data->memory_size) && (offset <= (data->memory_size - length));
}

/**
 * @brief Reset the emulator to a factory-new device of a variant.
 *
 * @param target ST25DV emulator.
 * @param variant Variant to emulate.
 */
void st25dv_emulator_reset(const struct emul *target, enum st25dv_emulator_variant variant)
{
	struct st25dv_emulator_data *data = target->data;
	uint8_t *registers = data->static_registers;
	uint8_t ic_reference = ST25DV_IC_REFERENCE_16KC_64KC;
	uint8_t product_code = ST25DV_EMULATOR_PRODUCT_CODE_16KC_64KC_JF;
	uint8_t area_end;

	switch (variant) {
	case ST25DV_EMULATOR_VARIANT_04KC:
		data->memory_size = ST25DV_MEMORY_SIZE_04KC;
		ic_reference = ST25DV_IC_REFERENCE_04KC;
		product_code = ST25DV_EMULATOR_PRODUCT_CODE_04KC_JF;
		break;
	case ST25DV_EMULATOR_VARIANT_16KC:
		data->memory_size = ST25DV_MEMORY_SIZE_16KC;
		break;
	default:
		data->memory_size = ST25DV_MEMORY_SIZE_64KC;
		break;
	}

	/* Factory values (datasheet register tables). Every area ends at the end of memory. */
	area_end = (uint8_t)((data->memory_size / 32U) - 1U);
	memset(registers, 0, ST25DV_STATIC_REGISTER_COUNT);
	registers[ST25DV_REGISTER_GPO1] = 0x11;    /* GPO_EN, FIELD_CHANGE_EN */
	registers[ST25DV_REGISTER_GPO2] = 0x0c;    /* IT_TIME = 3 */
	registers[ST25DV_REGISTER_EH_MODE] = 0x01; /* energy harvesting on demand */
	registers[ST25DV_REGISTER_ENDA1] = area_end;
	registers[ST25DV_REGISTER_ENDA2] = area_end;
	registers[ST25DV_REGISTER_ENDA3] = area_end;
	registers[ST25DV_REGISTER_I2C_CFG] = 0x1a; /* device code 1010b, E0 = 1 */
	sys_put_le16((data->memory_size / ST25DV_BLOCK_SIZE) - 1U,
		     &registers[ST25DV_REGISTER_MEM_SIZE]);
	registers[ST25DV_REGISTER_BLK_SIZE] = ST25DV_BLOCK_SIZE - 1U;
	registers[ST25DV_REGISTER_IC_REF] = ic_reference;
	memcpy(&registers[ST25DV_REGISTER_UID], st25dv_emulator_serial_number,
	       sizeof(st25dv_emulator_serial_number));
	registers[ST25DV_REGISTER_UID + ST25DV_EMULATOR_PRODUCT_CODE_BYTE] = product_code;
	registers[ST25DV_REGISTER_UID + ST25DV_UID_MANUFACTURER_CODE_BYTE] =
		ST25DV_UID_MANUFACTURER_CODE;
	registers[ST25DV_REGISTER_UID + ST25DV_UID_ALLOCATION_CLASS_BYTE] =
		ST25DV_UID_ALLOCATION_CLASS;
	registers[ST25DV_REGISTER_IC_REV] = ST25DV_EMULATOR_IC_REVISION;

	/* The factory initialises every user memory byte to 0x00. */
	memset(data->user_memory, 0, sizeof(data->user_memory));

	data->address_counter = 0;
	data->rf_busy = false;
	data->ready_at = 0;
	data->write_time_us = ST25DV_WRITE_TIME_MAX_US;
	data->transfers_to_refuse = 0;
	memset(&data->statistics, 0, sizeof(data->statistics));

	st25dv_emulator_update_power(data);
}

/**
 * @brief Read the user memory directly, without protection.
 *
 * @param target ST25DV emulator.
 * @param offset Offset of the first byte.
 * @param[out] buffer Data read.
 * @param length Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL The range is outside the user memory.
 */
int st25dv_emulator_read_memory(const struct emul *target, uint16_t offset, void *buffer,
				size_t length)
{
	const struct st25dv_emulator_data *data = target->data;

	if (!st25dv_emulator_range_is_valid(data, offset, length)) {
		return -EINVAL;
	}

	memcpy(buffer, &data->user_memory[offset], length);

	return 0;
}

/**
 * @brief Write the user memory directly, without protection checks or write cycle.
 *
 * @param target ST25DV emulator.
 * @param offset Offset of the first byte.
 * @param data Data to write.
 * @param length Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL The range is outside the user memory.
 */
int st25dv_emulator_write_memory(const struct emul *target, uint16_t offset, const void *data,
				 size_t length)
{
	struct st25dv_emulator_data *emulator_data = target->data;

	if (!st25dv_emulator_range_is_valid(emulator_data, offset, length)) {
		return -EINVAL;
	}

	memcpy(&emulator_data->user_memory[offset], data, length);

	return 0;
}

/**
 * @brief Set a static register directly, without access checks or write cycle.
 *
 * @param target ST25DV emulator.
 * @param address Address of the register in the system configuration area.
 * @param value New value.
 *
 * @retval 0       Success.
 * @retval -EINVAL No static register at this address.
 */
int st25dv_emulator_set_static_register(const struct emul *target, uint16_t address, uint8_t value)
{
	struct st25dv_emulator_data *data = target->data;

	if (address >= ST25DV_STATIC_REGISTER_COUNT) {
		return -EINVAL;
	}

	data->static_registers[address] = value;

	return 0;
}

/**
 * @brief Make the RF interface busy or free.
 *
 * @param target ST25DV emulator.
 * @param busy true while an RF request is in progress.
 */
void st25dv_emulator_set_rf_busy(const struct emul *target, bool busy)
{
	struct st25dv_emulator_data *data = target->data;

	data->rf_busy = busy;
}

/**
 * @brief Set the write time of one EEPROM row.
 *
 * @param target ST25DV emulator.
 * @param write_time_us Write time of one row, in microseconds.
 */
void st25dv_emulator_set_write_time(const struct emul *target, uint32_t write_time_us)
{
	struct st25dv_emulator_data *data = target->data;

	data->write_time_us = write_time_us;
}

/**
 * @brief Refuse the next transfers, as a bus fault would.
 *
 * @param target ST25DV emulator.
 * @param count Number of transfers to refuse.
 */
void st25dv_emulator_refuse_next_transfers(const struct emul *target, unsigned int count)
{
	struct st25dv_emulator_data *data = target->data;

	data->transfers_to_refuse = count;
}

/**
 * @brief Check whether the device is in low power down.
 *
 * @param target ST25DV emulator.
 *
 * @retval true  The low-power-down line is high.
 * @retval false The device is powered from VCC.
 */
bool st25dv_emulator_is_low_power_down(const struct emul *target)
{
	const struct st25dv_emulator_data *data = target->data;

	return data->low_power_down;
}

/**
 * @brief Read the I2C traffic counters since the last reset.
 *
 * @param target ST25DV emulator.
 * @param[out] statistics Counters.
 */
void st25dv_emulator_get_statistics(const struct emul *target,
				    struct st25dv_emulator_statistics *statistics)
{
	const struct st25dv_emulator_data *data = target->data;

	*statistics = data->statistics;
}

/**
 * @brief Initialise the emulator: factory-new ST25DV64KC, registered at both device selects.
 *
 * @param target ST25DV emulator.
 * @param parent I2C emulation controller.
 *
 * @retval 0  Success.
 * @retval <0 Error from the GPIO or I2C emulation controller.
 */
static int st25dv_emulator_init(const struct emul *target, const struct device *parent)
{
	const struct st25dv_emulator_configuration *configuration = target->cfg;
	struct st25dv_emulator_data *data = target->data;
	int result;

	data->target = target;

	if (configuration->low_power_down.port != NULL) {
		gpio_init_callback(&data->low_power_down_callback,
				   st25dv_emulator_low_power_down_changed,
				   BIT(configuration->low_power_down.pin));
		result = gpio_add_callback_dt(&configuration->low_power_down,
					      &data->low_power_down_callback);
		if (result < 0) {
			return result;
		}
	}

	st25dv_emulator_reset(target, ST25DV_EMULATOR_VARIANT_64KC);

	/* The node address is the user memory device select. Add the system area one. */
	data->system_area_bus.api = &st25dv_emulator_bus_api;
	data->system_area_bus.addr = target->bus.i2c->addr | ST25DV_DEVICE_SELECT_SYSTEM_AREA;
	data->system_area_bus.target = target;

	return i2c_emul_register(parent, &data->system_area_bus);
}

#define ST25DV_EMULATOR_DEFINE(inst)                                                               \
	static const struct st25dv_emulator_configuration st25dv_emulator_configuration_##inst = { \
		.low_power_down = GPIO_DT_SPEC_INST_GET_OR(inst, lpd_gpios, {0}),                  \
	};                                                                                         \
                                                                                                   \
	static struct st25dv_emulator_data st25dv_emulator_data_##inst;                            \
                                                                                                   \
	EMUL_DT_INST_DEFINE(inst, st25dv_emulator_init, &st25dv_emulator_data_##inst,              \
			    &st25dv_emulator_configuration_##inst, &st25dv_emulator_bus_api,       \
			    NULL);

DT_INST_FOREACH_STATUS_OKAY(ST25DV_EMULATOR_DEFINE)
