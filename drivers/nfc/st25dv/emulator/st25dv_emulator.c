/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup st25dv_emulator
 * @brief ST25DV emulator for native_sim.
 *
 * See <tessera/drivers/st25dv_emulator.h> and README.md.
 *
 * The emulator registers on the I2C emulation controller at both device selects of the node:
 * the user memory (E2 = 0, the node address) and the system configuration area (E2 = 1). It
 * watches the low-power-down line through the GPIO emulator.
 */

/** Devicetree compatible of the ST25DV. */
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

/** Value read from an address that cannot be read: the device releases SDA. */
#define ST25DV_EMULATOR_UNREADABLE 0xff

/** Fixed UID bytes of the emulated device: serial number (bytes 0–4). */
static const uint8_t st25dv_emulator_serial_number[] = {0x10, 0x32, 0x54, 0x76, 0x98};

/** ST product code of the ST25DV04KC-JF (CMOS GPO, low-power-down input), in UID byte 5. */
#define ST25DV_EMULATOR_PRODUCT_CODE_04KC_JF      0x52
/** ST product code of the ST25DV16KC-JF and ST25DV64KC-JF, in UID byte 5. */
#define ST25DV_EMULATOR_PRODUCT_CODE_16KC_64KC_JF 0x53
/** UID byte that holds the ST product code. */
#define ST25DV_EMULATOR_PRODUCT_CODE_BYTE         5

/** IC revision of the emulated device: any value, the datasheet gives none. */
#define ST25DV_EMULATOR_IC_REVISION 0x12

/** Distance between two area end registers (ENDA1, ENDA2, ENDA3), and between two RFAnSS. */
#define ST25DV_EMULATOR_AREA_REGISTER_STEP 2U

/** RF block size. */
#define ST25DV_EMULATOR_RF_BLOCK_SIZE 4U
/** Largest RF write: Write Multiple Blocks of four blocks. */
#define ST25DV_EMULATOR_RF_WRITE_MAX  16U

BUILD_ASSERT(ST25DV_EMULATOR_STATIC_REGISTER_COUNT == ST25DV_STATIC_REGISTER_COUNT,
	     "the content of the emulator holds every static register");

/** Constant configuration of one emulator, from the devicetree. */
struct st25dv_emulator_configuration {
	/** Low-power-down line. No port if the devicetree has no lpd-gpios. */
	struct gpio_dt_spec low_power_down;
	/** GPO line, an input of the GPIO emulator. No port if the devicetree has no gpo-gpios. */
	struct gpio_dt_spec gpo;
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
	/**
	 * Dynamic registers. I2C_SSO_Dyn follows session_open; the FIELD_ON and VCC_ON bits of
	 * EH_CTRL_Dyn follow rf_field and low_power_down.
	 */
	uint8_t dynamic_registers[ST25DV_DYNAMIC_REGISTER_COUNT];
	/** I2C password, most significant byte first (I2C_PWD at 0x0900 to 0x0907). */
	uint8_t password[ST25DV_PASSWORD_SIZE];
	/** The I2C security session is open. */
	bool session_open;
	/** User memory size of the emulated variant, in bytes. */
	uint16_t memory_size;
	/** Internal address counter, shared by every device select. */
	uint16_t address_counter;
	/** The low-power-down line is high: no power from VCC. */
	bool low_power_down;
	/** An RF field is present: power from the field. */
	bool rf_field;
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
 * @brief Storage of a dynamic register.
 *
 * @param data Emulator state.
 * @param address Dynamic register address.
 *
 * @return The stored value of the register.
 */
static uint8_t *st25dv_emulator_dynamic_register(struct st25dv_emulator_data *data,
						 uint16_t address)
{
	return &data->dynamic_registers[address - ST25DV_DYNAMIC_REGISTERS_START];
}

/**
 * @brief Set the dynamic registers from their static images, as at boot.
 *
 * The interrupt status is cleared.
 *
 * @param data Emulator state.
 */
static void st25dv_emulator_load_dynamic_registers(struct st25dv_emulator_data *data)
{
	const uint8_t *registers = data->static_registers;

	memset(data->dynamic_registers, 0, ST25DV_DYNAMIC_REGISTER_COUNT);
	*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_GPO_CTRL) =
		registers[ST25DV_REGISTER_GPO1] & ST25DV_GPO1_GPO_EN;
	*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_RF_MNGT) =
		registers[ST25DV_REGISTER_RF_MNGT] &
		(ST25DV_RF_MNGT_RF_DISABLE | ST25DV_RF_MNGT_RF_SLEEP);
	if ((registers[ST25DV_REGISTER_EH_MODE] & ST25DV_EH_MODE_ON_DEMAND) == 0) {
		/* Energy harvesting forced after boot. */
		*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_EH_CTRL) =
			ST25DV_EH_CTRL_EH_EN | ST25DV_EH_CTRL_EH_ON;
	}
}

/**
 * @brief Change the power sources: VCC (low-power-down line low) and the RF field.
 *
 * The device boots when the first source appears: its dynamic registers are loaded. It needs its
 * boot time before I2C answers, unless the RF field had already booted it. The I2C security
 * session needs VCC. Without any source, the volatile state is lost at the next boot.
 *
 * @param data Emulator state.
 * @param low_power_down The low-power-down line is high.
 * @param rf_field An RF field is present.
 */
static void st25dv_emulator_change_power(struct st25dv_emulator_data *data, bool low_power_down,
					 bool rf_field)
{
	bool was_powered = !data->low_power_down || data->rf_field;
	bool powered = !low_power_down || rf_field;

	if (!was_powered && powered) {
		st25dv_emulator_load_dynamic_registers(data);
	}

	if (data->low_power_down != low_power_down) {
		data->session_open = false;
		if (!low_power_down && !was_powered) {
			st25dv_emulator_busy_for(data, ST25DV_BOOT_TIME_MAX_US);
		}
	}

	data->low_power_down = low_power_down;
	data->rf_field = rf_field;
}

/**
 * @brief Follow the low-power-down line.
 *
 * A line that is not an output reads low: the device has an internal pull-down.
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

	st25dv_emulator_change_power(data, low_power_down, data->rf_field);
}

/**
 * @brief Emit one pulse on the GPO line.
 *
 * @param data Emulator state.
 */
static void st25dv_emulator_pulse_gpo(struct st25dv_emulator_data *data)
{
	const struct st25dv_emulator_configuration *configuration = data->target->cfg;

	data->statistics.gpo_pulses++;
	if (configuration->gpo.port != NULL) {
		(void)gpio_emul_input_set_dt(&configuration->gpo, 1);
		(void)gpio_emul_input_set_dt(&configuration->gpo, 0);
	}
}

/**
 * @brief Report an RF event: interrupt status and GPO pulse.
 *
 * The event must be enabled in GPO1. RF off: nothing is reported. RF sleep: the status is set
 * but the GPO does not move. The GPO pulses only while GPO_CTRL_Dyn enables it.
 *
 * @param data Emulator state.
 * @param enable GPO1 bit that enables the event.
 * @param status IT_STS_Dyn bit of the event.
 */
static void st25dv_emulator_report_rf_event(struct st25dv_emulator_data *data, uint8_t enable,
					    uint8_t status)
{
	uint8_t rf_management =
		*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_RF_MNGT);

	if (((data->static_registers[ST25DV_REGISTER_GPO1] & enable) == 0) ||
	    ((rf_management & ST25DV_RF_MNGT_RF_OFF) != 0)) {
		return;
	}

	*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_IT_STS) |= status;

	if (((rf_management & ST25DV_RF_MNGT_RF_SLEEP) == 0) &&
	    ((*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_GPO_CTRL) &
	      ST25DV_GPO_CTRL_GPO_EN) != 0)) {
		st25dv_emulator_pulse_gpo(data);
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
 * @brief Find the area of a user memory address.
 *
 * @param data Emulator state.
 * @param address User memory address.
 *
 * @return Area number, 1 to 4.
 */
static unsigned int st25dv_emulator_area_of(const struct st25dv_emulator_data *data,
					    uint16_t address)
{
	for (unsigned int area = 1; area < 4U; area++) {
		uint16_t end_register =
			ST25DV_REGISTER_ENDA1 + ((area - 1U) * ST25DV_EMULATOR_AREA_REGISTER_STEP);
		uint32_t last_byte =
			((uint32_t)data->static_registers[end_register] * ST25DV_AREA_GRANULARITY) +
			ST25DV_AREA_GRANULARITY - 1U;

		if (address <= last_byte) {
			return area;
		}
	}

	return 4;
}

/**
 * @brief I2C access protection of an area (I2CSS), applied while the session is closed.
 *
 * @param data Emulator state.
 * @param area Area number, 1 to 4.
 *
 * @return The two protection bits of the area: bit 0 for writes, bit 1 for reads.
 */
static uint8_t st25dv_emulator_area_protection(const struct st25dv_emulator_data *data,
					       unsigned int area)
{
	if (data->session_open) {
		return ST25DV_I2C_PROTECTION_NONE;
	}

	return (data->static_registers[ST25DV_REGISTER_I2CSS] >> ST25DV_I2CSS_SHIFT(area)) & 0x3U;
}

/**
 * @brief Check whether a user memory byte can be read over I2C.
 *
 * Area 1 is always readable. Other areas need the session if their read protection is set.
 *
 * @param data Emulator state.
 * @param address User memory address.
 *
 * @retval true  The byte can be read.
 * @retval false The byte reads as 0xff.
 */
static bool st25dv_emulator_memory_is_readable(const struct st25dv_emulator_data *data,
					       uint16_t address)
{
	unsigned int area = st25dv_emulator_area_of(data, address);

	return (area == 1U) || ((st25dv_emulator_area_protection(data, area) & BIT(1)) == 0);
}

/**
 * @brief Check whether a user memory byte is in a block locked by LOCK_CCFILE (blocks 0 and 1).
 *
 * @param data Emulator state.
 * @param address User memory address.
 *
 * @retval true  The byte is locked against writes, from RF and from I2C.
 * @retval false The byte is not locked.
 */
static bool st25dv_emulator_block_is_locked(const struct st25dv_emulator_data *data,
					    uint16_t address)
{
	uint8_t locks = data->static_registers[ST25DV_REGISTER_LOCK_CCFILE];

	return ((address < 4U) && ((locks & ST25DV_LOCK_CCFILE_BLOCK0) != 0)) ||
	       ((address >= 4U) && (address < 8U) && ((locks & ST25DV_LOCK_CCFILE_BLOCK1) != 0));
}

/**
 * @brief Check whether a user memory byte can be written over I2C.
 *
 * @param data Emulator state.
 * @param address User memory address.
 *
 * @retval true  The byte can be written.
 * @retval false The byte is locked (LOCK_CCFILE) or write protected while the session is closed.
 */
static bool st25dv_emulator_memory_is_writable(const struct st25dv_emulator_data *data,
					       uint16_t address)
{
	if (st25dv_emulator_block_is_locked(data, address)) {
		return false;
	}

	return (st25dv_emulator_area_protection(data, st25dv_emulator_area_of(data, address)) &
		BIT(0)) == 0;
}

/**
 * @brief Read one dynamic register.
 *
 * @param data Emulator state.
 * @param address Dynamic register address.
 *
 * @return Register value.
 */
static uint8_t st25dv_emulator_read_dynamic_register(struct st25dv_emulator_data *data,
						     uint16_t address)
{
	uint8_t *stored = st25dv_emulator_dynamic_register(data, address);
	uint8_t value = *stored;

	switch (address) {
	case ST25DV_DYNAMIC_REGISTER_I2C_SSO:
		value = data->session_open ? ST25DV_I2C_SSO_OPEN : 0;
		break;
	case ST25DV_DYNAMIC_REGISTER_EH_CTRL:
		if (data->rf_field) {
			value |= ST25DV_EH_CTRL_FIELD_ON;
		}
		if (!data->low_power_down) {
			value |= ST25DV_EH_CTRL_VCC_ON;
		}
		break;
	case ST25DV_DYNAMIC_REGISTER_IT_STS:
		/* Cleared by the read. */
		*stored = 0;
		break;
	default:
		break;
	}

	return value;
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
static bool st25dv_emulator_read_byte(struct st25dv_emulator_data *data, bool system_area,
				      uint16_t address, uint8_t *value)
{
	if (system_area) {
		if (address < ST25DV_STATIC_REGISTER_COUNT) {
			*value = data->static_registers[address];
			return true;
		}
		if (data->session_open && (address >= ST25DV_PASSWORD_ADDRESS) &&
		    (address < (ST25DV_PASSWORD_ADDRESS + ST25DV_PASSWORD_SIZE))) {
			*value = data->password[address - ST25DV_PASSWORD_ADDRESS];
			return true;
		}
		return false;
	}

	if (address < data->memory_size) {
		if (!st25dv_emulator_memory_is_readable(data, address)) {
			return false;
		}
		*value = data->user_memory[address];
		return true;
	}

	/* On the ST25DV64KC the dynamic registers follow the user memory. */
	if ((address >= ST25DV_DYNAMIC_REGISTERS_START) &&
	    (address < (ST25DV_DYNAMIC_REGISTERS_START + ST25DV_DYNAMIC_REGISTER_COUNT))) {
		*value = st25dv_emulator_read_dynamic_register(data, address);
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

	if (st25dv_emulator_area_of(data, start) != st25dv_emulator_area_of(data, end - 1U)) {
		LOG_DBG("Write of 0x%04x..0x%04x across an area border", start, end - 1U);
		return -EIO;
	}

	if ((*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_MB_CTRL) &
	     ST25DV_MB_CTRL_MB_EN) != 0) {
		LOG_DBG("EEPROM write refused: fast transfer mode enabled");
		return -EIO;
	}

	for (uint32_t address = start; address < end; address++) {
		if (!st25dv_emulator_memory_is_writable(data, address)) {
			LOG_DBG("Write at 0x%04x refused: protected", address);
			return -EIO;
		}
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
 * @brief Check a new area end against the programming rules of the device.
 *
 * ENDA1 needs ENDA2 and ENDA3 at the end of memory, ENDA2 needs ENDA3 there, and each end must
 * be after the previous one.
 *
 * @param data Emulator state.
 * @param address Static register address.
 * @param value New value.
 *
 * @retval true  Not an area end, or a valid new area end.
 * @retval false The new area end breaks the rules.
 */
static bool st25dv_emulator_area_end_is_accepted(const struct st25dv_emulator_data *data,
						 uint16_t address, uint8_t value)
{
	const uint8_t *registers = data->static_registers;
	uint8_t last_end = ST25DV_AREA_END(data->memory_size - 1U);
	uint8_t end1 = registers[ST25DV_REGISTER_ENDA1];
	uint8_t end2 = registers[ST25DV_REGISTER_ENDA2];
	uint8_t end3 = registers[ST25DV_REGISTER_ENDA3];

	switch (address) {
	case ST25DV_REGISTER_ENDA1:
		return (value <= end2) && (end2 == last_end) && (end3 == last_end);
	case ST25DV_REGISTER_ENDA2:
		return (end1 < value) && (value <= end3) && (end3 == last_end);
	case ST25DV_REGISTER_ENDA3:
		return (end2 < value) && (value <= last_end);
	default:
		return true;
	}
}

/**
 * @brief Update the dynamic image of a static register that has just been written.
 *
 * @param data Emulator state.
 * @param address Register address.
 * @param value New value.
 */
static void st25dv_emulator_apply_static_register(struct st25dv_emulator_data *data,
						  uint16_t address, uint8_t value)
{
	uint8_t *rf_management;

	switch (address) {
	case ST25DV_REGISTER_GPO1:
		*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_GPO_CTRL) =
			value & ST25DV_GPO1_GPO_EN;
		break;
	case ST25DV_REGISTER_RF_MNGT:
		rf_management =
			st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_RF_MNGT);
		*rf_management = (*rf_management & ST25DV_RF_MNGT_RF_OFF) |
				 (value & (ST25DV_RF_MNGT_RF_DISABLE | ST25DV_RF_MNGT_RF_SLEEP));
		break;
	case ST25DV_REGISTER_EH_MODE:
		/* Writing 0 enables energy harvesting at once; writing 1 changes nothing now. */
		if ((value & ST25DV_EH_MODE_ON_DEMAND) == 0) {
			*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_EH_CTRL) =
				ST25DV_EH_CTRL_EH_EN | ST25DV_EH_CTRL_EH_ON;
		}
		break;
	case ST25DV_REGISTER_FTM:
		if ((value & ST25DV_FTM_MB_MODE) == 0) {
			*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_MB_CTRL) =
				0;
		}
		break;
	default:
		break;
	}
}

/**
 * @brief Write a dynamic register: one byte, immediate, no session needed.
 *
 * Writable: GPO_CTRL_Dyn, EH_CTRL_Dyn and RF_MNGT_Dyn (bit 0, bits 0 and 1), and MB_CTRL_Dyn
 * bit 0 when the fast transfer mode is authorised.
 *
 * @param data Emulator state.
 * @param address Register address.
 * @param bytes Data bytes.
 * @param length Number of data bytes.
 *
 * @retval 0    The register is written.
 * @retval -EIO A byte is not acknowledged: nothing is written.
 */
static int st25dv_emulator_write_dynamic_register(struct st25dv_emulator_data *data,
						  uint16_t address, const uint8_t *bytes,
						  uint32_t length)
{
	uint8_t *stored;
	uint8_t value;

	if ((length != 1U) ||
	    (address >= (ST25DV_DYNAMIC_REGISTERS_START + ST25DV_DYNAMIC_REGISTER_COUNT))) {
		LOG_DBG("Write of %u bytes at 0x%04x refused", length, address);
		return -EIO;
	}

	stored = st25dv_emulator_dynamic_register(data, address);
	value = bytes[0];

	switch (address) {
	case ST25DV_DYNAMIC_REGISTER_GPO_CTRL:
		*stored = value & ST25DV_GPO_CTRL_GPO_EN;
		break;
	case ST25DV_DYNAMIC_REGISTER_EH_CTRL:
		*stored = ((value & ST25DV_EH_CTRL_EH_EN) != 0)
				  ? (ST25DV_EH_CTRL_EH_EN | ST25DV_EH_CTRL_EH_ON)
				  : 0;
		break;
	case ST25DV_DYNAMIC_REGISTER_RF_MNGT:
		*stored = (*stored & ST25DV_RF_MNGT_RF_OFF) |
			  (value & (ST25DV_RF_MNGT_RF_DISABLE | ST25DV_RF_MNGT_RF_SLEEP));
		break;
	case ST25DV_DYNAMIC_REGISTER_MB_CTRL:
		if ((data->static_registers[ST25DV_REGISTER_FTM] & ST25DV_FTM_MB_MODE) == 0) {
			LOG_DBG("MB_CTRL_Dyn write refused: fast transfer mode not authorised");
			return -EIO;
		}
		*stored =
			(*stored & (uint8_t)~ST25DV_MB_CTRL_MB_EN) | (value & ST25DV_MB_CTRL_MB_EN);
		break;
	default:
		LOG_DBG("Write at 0x%04x refused: read-only register", address);
		return -EIO;
	}

	data->statistics.write_transfers++;

	return 0;
}

/**
 * @brief Write a static register: one byte, with the I2C security session.
 *
 * @param data Emulator state.
 * @param address Register address.
 * @param bytes Data bytes.
 * @param length Number of data bytes.
 *
 * @retval 0    The register is written.
 * @retval -EIO A byte is not acknowledged: nothing is written.
 */
static int st25dv_emulator_write_static_register(struct st25dv_emulator_data *data,
						 uint16_t address, const uint8_t *bytes,
						 uint32_t length)
{
	if (length != 1U) {
		LOG_DBG("Write of %u bytes in the system area", length);
		return -EIO;
	}

	if (!data->session_open) {
		LOG_DBG("Write at 0x%04x refused: I2C security session closed", address);
		return -EIO;
	}

	if (address > ST25DV_REGISTER_WRITABLE_LAST) {
		LOG_DBG("Write at 0x%04x refused: read-only register", address);
		return -EIO;
	}

	if (!st25dv_emulator_area_end_is_accepted(data, address, bytes[0])) {
		LOG_DBG("Area end 0x%02x at 0x%04x refused", bytes[0], address);
		return -EIO;
	}

	data->static_registers[address] = bytes[0];
	st25dv_emulator_apply_static_register(data, address, bytes[0]);
	st25dv_emulator_busy_for(data, data->write_time_us);
	data->statistics.write_transfers++;
	data->statistics.programmed_rows++;

	return 0;
}

/**
 * @brief I2C password command: present or write.
 *
 * Present compares the password and opens or closes the session. Write needs the session and
 * starts a write cycle. If the two copies of the password differ, nothing happens.
 *
 * @param data Emulator state.
 * @param bytes Password, validation code, password again.
 * @param length Number of bytes.
 *
 * @retval 0    The command is accepted.
 * @retval -EIO A byte is not acknowledged.
 */
static int st25dv_emulator_password_command(struct st25dv_emulator_data *data, const uint8_t *bytes,
					    uint32_t length)
{
	const uint8_t *password = bytes;
	const uint8_t *copy = &bytes[ST25DV_PASSWORD_SIZE + 1U];
	bool copies_match;

	if (length != ST25DV_PASSWORD_COMMAND_LENGTH) {
		LOG_ERR("Password command of %u bytes", length);
		return -EIO;
	}

	copies_match = memcmp(password, copy, ST25DV_PASSWORD_SIZE) == 0;

	switch (bytes[ST25DV_PASSWORD_SIZE]) {
	case ST25DV_PASSWORD_PRESENT_CODE:
		if (copies_match) {
			data->session_open =
				memcmp(password, data->password, ST25DV_PASSWORD_SIZE) == 0;
		}
		break;
	case ST25DV_PASSWORD_WRITE_CODE:
		if (!data->session_open) {
			LOG_DBG("Password write refused: I2C security session closed");
			return -EIO;
		}
		if (copies_match) {
			memcpy(data->password, password, ST25DV_PASSWORD_SIZE);
			st25dv_emulator_busy_for(data, data->write_time_us);
			data->statistics.programmed_rows++;
		}
		break;
	default:
		LOG_ERR("Unknown password validation code 0x%02x", bytes[ST25DV_PASSWORD_SIZE]);
		return -EIO;
	}

	data->statistics.write_transfers++;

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
		if (data->address_counter == ST25DV_PASSWORD_ADDRESS) {
			return st25dv_emulator_password_command(data,
								&first->buf[ST25DV_ADDRESS_SIZE],
								first->len - ST25DV_ADDRESS_SIZE);
		}
		return st25dv_emulator_write_static_register(data, data->address_counter,
							     &first->buf[ST25DV_ADDRESS_SIZE],
							     first->len - ST25DV_ADDRESS_SIZE);
	}

	if (data->address_counter >= ST25DV_DYNAMIC_REGISTERS_START) {
		return st25dv_emulator_write_dynamic_register(data, data->address_counter,
							      &first->buf[ST25DV_ADDRESS_SIZE],
							      first->len - ST25DV_ADDRESS_SIZE);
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

/** I2C emulation API of the emulator. */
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
 * Restores the factory values of every register, fills the user memory with 0x00, ends any write
 * cycle, clears the injected conditions and the statistics. The power state follows the
 * low-power-down line.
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

	/* The factory initialises every user memory byte and the I2C password to 0x00. */
	memset(data->user_memory, 0, sizeof(data->user_memory));
	memset(data->password, 0, sizeof(data->password));
	data->session_open = false;
	data->rf_field = false;
	st25dv_emulator_load_dynamic_registers(data);

	data->address_counter = 0;
	data->rf_busy = false;
	data->ready_at = 0;
	data->write_time_us = ST25DV_WRITE_TIME_MAX_US;
	data->transfers_to_refuse = 0;
	memset(&data->statistics, 0, sizeof(data->statistics));

	st25dv_emulator_update_power(data);
}

/**
 * @brief Get the non-volatile content of the device.
 *
 * @param target ST25DV emulator.
 * @param[out] content Content.
 */
void st25dv_emulator_get_content(const struct emul *target, struct st25dv_emulator_content *content)
{
	const struct st25dv_emulator_data *data = target->data;

	memset(content, 0, sizeof(*content));
	content->memory_size = data->memory_size;
	memcpy(content->user_memory, data->user_memory, sizeof(content->user_memory));
	memcpy(content->static_registers, data->static_registers,
	       sizeof(content->static_registers));
	memcpy(content->password, data->password, sizeof(content->password));
}

/**
 * @brief Start the emulator again with the content of another run, as after a power loss.
 *
 * The rest of the state is the one of st25dv_emulator_reset(): security session closed, no RF
 * field, no write cycle, no injected condition. The dynamic registers are loaded from the static
 * registers of the content.
 *
 * @param target ST25DV emulator.
 * @param content Content, from st25dv_emulator_get_content().
 *
 * @retval 0       Success.
 * @retval -EINVAL The memory size is not the one of a variant. The device is unchanged.
 */
int st25dv_emulator_set_content(const struct emul *target,
				const struct st25dv_emulator_content *content)
{
	struct st25dv_emulator_data *data = target->data;
	enum st25dv_emulator_variant variant;

	switch (content->memory_size) {
	case ST25DV_MEMORY_SIZE_04KC:
		variant = ST25DV_EMULATOR_VARIANT_04KC;
		break;
	case ST25DV_MEMORY_SIZE_16KC:
		variant = ST25DV_EMULATOR_VARIANT_16KC;
		break;
	case ST25DV_MEMORY_SIZE_64KC:
		variant = ST25DV_EMULATOR_VARIANT_64KC;
		break;
	default:
		return -EINVAL;
	}

	st25dv_emulator_reset(target, variant);
	memcpy(data->user_memory, content->user_memory, sizeof(data->user_memory));
	memcpy(data->static_registers, content->static_registers, sizeof(data->static_registers));
	memcpy(data->password, content->password, sizeof(data->password));
	st25dv_emulator_load_dynamic_registers(data);

	return 0;
}

/**
 * @brief Read the user memory directly, as the RF side would see it without protection.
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
 * Used to prepare unusual or protected states, for example an unknown IC reference.
 *
 * @param target ST25DV emulator.
 * @param address Address of the register in the system configuration area (0x0000–0x0023).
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
 * @brief Set the I2C password directly, as a provisioned unit would have it.
 *
 * The factory password is 0x00 in every byte.
 *
 * @param target ST25DV emulator.
 * @param password Password, ST25DV_PASSWORD_SIZE bytes, most significant byte first.
 */
void st25dv_emulator_set_password(const struct emul *target, const uint8_t *password)
{
	struct st25dv_emulator_data *data = target->data;

	memcpy(data->password, password, ST25DV_PASSWORD_SIZE);
}

/**
 * @brief Check whether the I2C security session is open.
 *
 * @param target ST25DV emulator.
 *
 * @retval true  The session is open.
 * @retval false The session is closed.
 */
bool st25dv_emulator_is_session_open(const struct emul *target)
{
	const struct st25dv_emulator_data *data = target->data;

	return data->session_open;
}

/**
 * @brief Make the RF interface busy or free.
 *
 * While the RF interface is busy the device acknowledges no I2C transfer.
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
 * @brief Make an RF field appear or disappear.
 *
 * The field powers the device, also in low power down. Reports FIELD_RISING, or FIELD_FALLING
 * when VCC powers the device, if GPO1 enables FIELD_CHANGE: interrupt status and GPO pulse
 * (see the fidelity sheet for the RF modes).
 *
 * @param target ST25DV emulator.
 * @param present true while a reader field couples to the antenna.
 */
void st25dv_emulator_set_rf_field(const struct emul *target, bool present)
{
	struct st25dv_emulator_data *data = target->data;
	bool vcc = !data->low_power_down;

	if (present == data->rf_field) {
		return;
	}

	st25dv_emulator_change_power(data, data->low_power_down, present);

	/* A field that disappears is only reported with VCC: without it, the device stops. */
	if (present) {
		st25dv_emulator_report_rf_event(data, ST25DV_GPO1_FIELD_CHANGE_EN,
						ST25DV_IT_STS_FIELD_RISING);
	} else if (vcc) {
		st25dv_emulator_report_rf_event(data, ST25DV_GPO1_FIELD_CHANGE_EN,
						ST25DV_IT_STS_FIELD_FALLING);
	} else {
		/* Nothing is reported. */
	}
}

/**
 * @brief Check whether an RF reader may write a range of the user memory.
 *
 * @param data Emulator state.
 * @param offset Offset of the first byte.
 * @param length Number of bytes.
 *
 * @retval true  The write is allowed.
 * @retval false RF disabled, asleep or off, fast transfer mode enabled, range across an area
 *               border, area protected for RF, or locked block.
 */
static bool st25dv_emulator_rf_write_is_allowed(struct st25dv_emulator_data *data, uint16_t offset,
						size_t length)
{
	uint8_t rf_management =
		*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_RF_MNGT);
	uint16_t last = (uint16_t)(offset + length - 1U);
	unsigned int area = st25dv_emulator_area_of(data, offset);
	uint16_t protection_register =
		ST25DV_REGISTER_RFA1SS + ((area - 1U) * ST25DV_EMULATOR_AREA_REGISTER_STEP);

	if ((rf_management != 0) ||
	    ((*st25dv_emulator_dynamic_register(data, ST25DV_DYNAMIC_REGISTER_MB_CTRL) &
	      ST25DV_MB_CTRL_MB_EN) != 0) ||
	    (area != st25dv_emulator_area_of(data, last))) {
		return false;
	}

	/* The RF user session is not modelled: any protection refuses the write. */
	if ((data->static_registers[protection_register] & ST25DV_RFASS_PROTECTION_MASK) != 0) {
		return false;
	}

	return !st25dv_emulator_block_is_locked(data, offset) &&
	       !st25dv_emulator_block_is_locked(data, last);
}

/**
 * @brief Write the user memory as an RF reader would (Write Single or Multiple Blocks).
 *
 * Needs the RF field. Refused in the RF disable, sleep and off modes, while the fast transfer
 * mode is enabled, across an area border, in an area protected for RF (the RF user session is
 * not modelled) and in a block locked by LOCK_CCFILE. Reports RF_WRITE if GPO1 enables it.
 *
 * @param target ST25DV emulator.
 * @param offset Offset of the first byte, a multiple of the 4-byte RF block.
 * @param data Data, one to four RF blocks.
 * @param length Number of bytes.
 *
 * @retval 0       The data is written.
 * @retval -ENODEV No RF field.
 * @retval -EINVAL Not whole RF blocks, more than four blocks, or outside the user memory.
 * @retval -EACCES The device refuses the write.
 */
int st25dv_emulator_rf_write(const struct emul *target, uint16_t offset, const void *data,
			     size_t length)
{
	struct st25dv_emulator_data *emulator_data = target->data;

	if (!emulator_data->rf_field) {
		return -ENODEV;
	}

	if (((offset % ST25DV_EMULATOR_RF_BLOCK_SIZE) != 0U) || (length == 0U) ||
	    ((length % ST25DV_EMULATOR_RF_BLOCK_SIZE) != 0U) ||
	    (length > ST25DV_EMULATOR_RF_WRITE_MAX) ||
	    !st25dv_emulator_range_is_valid(emulator_data, offset, length)) {
		return -EINVAL;
	}

	if (!st25dv_emulator_rf_write_is_allowed(emulator_data, offset, length)) {
		return -EACCES;
	}

	memcpy(&emulator_data->user_memory[offset], data, length);
	st25dv_emulator_report_rf_event(emulator_data, ST25DV_GPO1_RF_WRITE_EN,
					ST25DV_IT_STS_RF_WRITE);

	return 0;
}

/**
 * @brief Set the write time of one EEPROM row.
 *
 * The default is the datasheet maximum (tW, 5 ms).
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
 * Device selects without data count as transfers.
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
 * @retval true  The low-power-down line is high: the device is not powered from VCC.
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

/**
 * @brief Define the emulator of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define ST25DV_EMULATOR_DEFINE(inst)                                                               \
	static const struct st25dv_emulator_configuration st25dv_emulator_configuration_##inst = { \
		.low_power_down = GPIO_DT_SPEC_INST_GET_OR(inst, lpd_gpios, {0}),                  \
		.gpo = GPIO_DT_SPEC_INST_GET_OR(inst, gpo_gpios, {0}),                             \
	};                                                                                         \
                                                                                                   \
	static struct st25dv_emulator_data st25dv_emulator_data_##inst;                            \
                                                                                                   \
	EMUL_DT_INST_DEFINE(inst, st25dv_emulator_init, &st25dv_emulator_data_##inst,              \
			    &st25dv_emulator_configuration_##inst, &st25dv_emulator_bus_api,       \
			    NULL);

DT_INST_FOREACH_STATUS_OKAY(ST25DV_EMULATOR_DEFINE)
