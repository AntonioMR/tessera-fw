/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 emulator for native_sim. See <tessera/drivers/stsafe_a120_emulator.h> and
 * README.md.
 *
 * The emulator registers on the I2C emulation controller at the node address. It watches the
 * supply switch control (enable-gpios of the power domain of the node) and RESET (reset-gpios)
 * through the GPIO emulator, checks the power sequence of DS14609 section 7.2 on each change, and
 * acknowledges transfers only while the device is powered, out of reset and past tI2C_READY.
 *
 * Frames, as STSELib encodes them. A command frame is a command code, its data and a CRC. A
 * response frame is a status, the length of its data and CRC, its data and a CRC. The CRC is a
 * CRC-16/X-25 of the code or status and of the data, most significant byte first. A command is
 * processed when its frame is written; the device does not acknowledge any transfer until the end
 * of the processing time, then each read returns the response from its start.
 */

#define DT_DRV_COMPAT st_stsafe_a120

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
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/stsafe_a120_emulator.h>

/* Delay from the release of RESET to the first acknowledged transfer: tI2C_READY, maximum. */
#define STSAFE_A120_EMULATOR_I2C_READY_TIME_MS 20U

/* Wake-up time from standby: tWAKE-STDBY, typical. */
#define STSAFE_A120_EMULATOR_WAKE_TIME_US 60U

/* Longest frame of the STSAFE-A120: command code or status, and data. */
#define STSAFE_A120_EMULATOR_FRAME_SIZE_MAX 752U

/* Size of the CRC and of the length field of a response. */
#define STSAFE_A120_EMULATOR_CRC_SIZE    2U
#define STSAFE_A120_EMULATOR_LENGTH_SIZE 2U

/* Longest command frame: the longest frame and its CRC. */
#define STSAFE_A120_EMULATOR_COMMAND_SIZE_MAX                                                      \
	(STSAFE_A120_EMULATOR_FRAME_SIZE_MAX + STSAFE_A120_EMULATOR_CRC_SIZE)

/* Offset of the data in a response frame: after the status and the length. */
#define STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET (1U + STSAFE_A120_EMULATOR_LENGTH_SIZE)

/* Largest response data: the longest frame without its status. */
#define STSAFE_A120_EMULATOR_RESPONSE_DATA_SIZE_MAX (STSAFE_A120_EMULATOR_FRAME_SIZE_MAX - 1U)

/* Longest response frame: status, length, data and CRC. */
#define STSAFE_A120_EMULATOR_RESPONSE_SIZE_MAX                                                     \
	(STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET + STSAFE_A120_EMULATOR_RESPONSE_DATA_SIZE_MAX + \
	 STSAFE_A120_EMULATOR_CRC_SIZE)

/* CRC-16/X-25: polynomial 0x1021 reflected, seed and final XOR 0xFFFF. */
#define STSAFE_A120_EMULATOR_CRC_SEED      0xFFFFU
#define STSAFE_A120_EMULATOR_CRC_FINAL_XOR 0xFFFFU

/* Access conditions of a data zone. */
#define STSAFE_A120_EMULATOR_ACCESS_ALWAYS 0U
#define STSAFE_A120_EMULATOR_ACCESS_HOST   1U
#define STSAFE_A120_EMULATOR_ACCESS_NEVER  7U

/* Access condition of a command in the command authorization records: free. */
#define STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE 1U

/* Bit of the Read and Update options that requests a change of access condition. */
#define STSAFE_A120_EMULATOR_OPTION_CHANGE_ACCESS BIT(4)

/* Read command data: option, zone, offset and length. */
#define STSAFE_A120_EMULATOR_READ_DATA_LENGTH 6U

/* Update command data before the bytes to write: option, zone and offset. */
#define STSAFE_A120_EMULATOR_UPDATE_HEADER_LENGTH 4U

/* Total size of the data zones. */
#define STSAFE_A120_EMULATOR_ZONES_SIZE                                                            \
	(STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE + STSAFE_A120_EMULATOR_DATA_ZONE_SIZE +        \
	 STSAFE_A120_EMULATOR_PROTECTED_ZONE_SIZE)

/* Seed of the random bytes: a fixed sequence, the same after each reset. */
#define STSAFE_A120_EMULATOR_RANDOM_SEED 0x2545f491U

/** One data zone of the partition. */
struct stsafe_a120_emulator_zone {
	/** Offset of the zone in the zone memory of the emulator. */
	size_t start;
	/** Size in bytes. */
	size_t size;
	/** Access condition of Read. */
	uint8_t read_access;
	/** Access condition of Update. */
	uint8_t update_access;
};

/* Data partition of the emulator, in zone order: certificate, data and protected zones. */
static const struct stsafe_a120_emulator_zone
	stsafe_a120_emulator_zones[STSAFE_A120_EMULATOR_ZONE_COUNT] = {
		{
			.start = 0,
			.size = STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE,
			.read_access = STSAFE_A120_EMULATOR_ACCESS_ALWAYS,
			.update_access = STSAFE_A120_EMULATOR_ACCESS_NEVER,
		},
		{
			.start = STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE,
			.size = STSAFE_A120_EMULATOR_DATA_ZONE_SIZE,
			.read_access = STSAFE_A120_EMULATOR_ACCESS_ALWAYS,
			.update_access = STSAFE_A120_EMULATOR_ACCESS_ALWAYS,
		},
		{
			.start = STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE +
				 STSAFE_A120_EMULATOR_DATA_ZONE_SIZE,
			.size = STSAFE_A120_EMULATOR_PROTECTED_ZONE_SIZE,
			.read_access = STSAFE_A120_EMULATOR_ACCESS_HOST,
			.update_access = STSAFE_A120_EMULATOR_ACCESS_HOST,
		},
};

BUILD_ASSERT((STSAFE_A120_EMULATOR_CERTIFICATE_ZONE == 0U) &&
		     (STSAFE_A120_EMULATOR_DATA_ZONE == 1U) &&
		     (STSAFE_A120_EMULATOR_PROTECTED_ZONE == 2U),
	     "the zone table is in zone order");

/*
 * Start of the device certificate in zone 0: an X.509 certificate up to its serial number, the
 * 11 bytes at offset 15 that STSELib reads as the device identifier. The rest of the zone is 0.
 */
static const uint8_t stsafe_a120_emulator_certificate_start[] = {
	0x30, 0x82, 0x01, 0xf0,       /* Certificate: SEQUENCE of 496 bytes */
	0x30, 0x82, 0x01, 0x96,       /* To-be-signed certificate: SEQUENCE of 406 bytes */
	0xa0, 0x03, 0x02, 0x01, 0x02, /* Version 3 */
	0x02, 0x0b,                   /* Serial number: INTEGER of 11 bytes */
	0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
};

/*
 * Product data: entries of a sub-tag, a length and a value. The first one is the mask
 * identification, whose last two bytes are the mask number: 0x6000 and above for an STSAFE-A120
 * in STSELib. A second entry with arbitrary content follows, which a host must skip.
 */
static const uint8_t stsafe_a120_emulator_product_data[] = {
	0x01, 0x03, 0x00, 0x00, 0x00, /* Mask identification: the mask number goes in bytes 3-4 */
	0x02, 0x02, 0x5a, 0xa5,       /* Further entry */
};

/* Offset of the mask number in the product data. */
#define STSAFE_A120_EMULATOR_MASK_NUMBER_OFFSET 3U

/*
 * Command authorization: change rights, number of records, then a code, an access condition and
 * host encryption flags per command. Every command modelled is free, without encryption.
 */
static const uint8_t stsafe_a120_emulator_command_authorization[] = {
	0x00,
	6,
	STSAFE_A120_EMULATOR_COMMAND_ECHO,
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE,
	0x00,
	STSAFE_A120_EMULATOR_COMMAND_RESET,
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE,
	0x00,
	STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM,
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE,
	0x00,
	STSAFE_A120_EMULATOR_COMMAND_READ,
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE,
	0x00,
	STSAFE_A120_EMULATOR_COMMAND_UPDATE,
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE,
	0x00,
	STSAFE_A120_EMULATOR_COMMAND_QUERY,
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE,
	0x00,
};

/** Constant configuration of one emulator, from the devicetree. */
struct stsafe_a120_emulator_configuration {
	/** Supply switch control: enable-gpios of the power domain. Pulled to off (R27). */
	struct gpio_dt_spec supply_control;
	/** Active-low RESET line. Pulled low (R42). */
	struct gpio_dt_spec reset;
	/** Time for VCC to fall to 0.3 V after power-off: off-on-delay-us of the power domain. */
	uint32_t discharge_time_us;
};

/** Run-time state of one emulator. */
struct stsafe_a120_emulator_data {
	/** The emulator, for the GPIO callbacks. */
	const struct emul *target;
	/** GPIO callback of the supply switch control. */
	struct gpio_callback supply_control_callback;
	/** GPIO callback of RESET. */
	struct gpio_callback reset_callback;
	/** The supply is on. */
	bool supply_on;
	/** RESET is low. */
	bool reset_low;
	/** Uptime in ticks from which the device answers, once powered and out of reset. */
	int64_t ready_at;
	/** Uptime in ticks at which VCC has fallen to 0.3 V after the last power-off. */
	int64_t discharged_at;
	/** Uptime in ticks at which the processing of the last command ends. */
	int64_t processing_until;
	/** Uptime in ticks of the last bus activity: transfer, end of reset or wake-up. */
	int64_t last_activity;
	/** Uptime in ticks at which the device is awake, after a wake-up from standby. */
	int64_t awake_at;
	/** The standby mode is enabled (LOW POWER MODE attribute). */
	bool standby_enabled;
	/** Idle bus time to standby, in milliseconds. */
	uint32_t idle_time_to_standby_ms;
	/** Transfers still to refuse. */
	unsigned int refusals_to_inject;
	/** The next response gets a wrong CRC. */
	bool corrupt_next_response;
	/** State of the random byte generator. */
	uint32_t random_state;
	/** Mask number in the product data. */
	uint16_t mask_number;
	/** Response of the last command: status, length, data and CRC. */
	uint8_t response[STSAFE_A120_EMULATOR_RESPONSE_SIZE_MAX];
	/** Length of the response, 0 when there is none. */
	size_t response_length;
	/** Content of the data zones. */
	uint8_t zones[STSAFE_A120_EMULATOR_ZONES_SIZE];
	/** Counters. */
	struct stsafe_a120_emulator_statistics statistics;
};

/**
 * @brief Physical level of a line: the output level of the GPIO emulator, or the board pull when
 * the pin is not an output.
 *
 * @param line Line on the GPIO emulator.
 * @param pulled_high The board pulls the line high when it is not driven.
 *
 * @retval true  The line is high.
 * @retval false The line is low.
 */
static bool stsafe_a120_emulator_line_is_high(const struct gpio_dt_spec *line, bool pulled_high)
{
	gpio_flags_t flags = 0;

	(void)gpio_emul_flags_get_dt(line, &flags);
	if ((flags & GPIO_OUTPUT) == 0U) {
		return pulled_high;
	}

	return gpio_emul_output_get_dt(line) == 1;
}

/**
 * @brief Follow the supply switch control and RESET, and check the power sequence.
 *
 * The volatile state of the device starts again each time it leaves reset.
 *
 * @param data Emulator state.
 * @param configuration Emulator configuration.
 */
static void
stsafe_a120_emulator_update_power(struct stsafe_a120_emulator_data *data,
				  const struct stsafe_a120_emulator_configuration *configuration)
{
	bool control_active_low = (configuration->supply_control.dt_flags & GPIO_ACTIVE_LOW) != 0U;
	bool control_high = stsafe_a120_emulator_line_is_high(&configuration->supply_control, true);
	bool supply_on = control_high != control_active_low;
	bool reset_low = !stsafe_a120_emulator_line_is_high(&configuration->reset, false);
	bool back_powered = !supply_on && !reset_low;
	bool was_back_powered = !data->supply_on && !data->reset_low;
	int64_t now = k_uptime_ticks();

	if (supply_on && !data->supply_on) {
		if (!reset_low) {
			data->statistics.supply_on_with_reset_released++;
		}
		if (now < data->discharged_at) {
			data->statistics.supply_on_before_discharge++;
		}
	}

	if (!supply_on && data->supply_on) {
		if (!reset_low) {
			data->statistics.supply_off_with_reset_released++;
		}
		data->discharged_at =
			now + (int64_t)k_us_to_ticks_ceil64(configuration->discharge_time_us);
	}

	if (back_powered && !was_back_powered) {
		data->statistics.reset_released_without_supply++;
	}

	/* The device leaves reset: RESET released with the supply on, or the supply rises with
	 * RESET high.
	 */
	if (supply_on && !reset_low && (!data->supply_on || data->reset_low)) {
		data->ready_at =
			now + (int64_t)k_ms_to_ticks_ceil64(STSAFE_A120_EMULATOR_I2C_READY_TIME_MS);
		data->processing_until = 0;
		data->last_activity = data->ready_at;
		data->awake_at = 0;
		data->response_length = 0;
	}

	data->supply_on = supply_on;
	data->reset_low = reset_low;
}

/**
 * @brief GPIO callback: the supply switch control changed.
 *
 * @param port GPIO emulator port.
 * @param callback Callback of the emulator.
 * @param pins Pins that changed.
 */
static void stsafe_a120_emulator_supply_control_changed(const struct device *port,
							struct gpio_callback *callback,
							gpio_port_pins_t pins)
{
	struct stsafe_a120_emulator_data *data =
		CONTAINER_OF(callback, struct stsafe_a120_emulator_data, supply_control_callback);

	ARG_UNUSED(port);
	ARG_UNUSED(pins);

	stsafe_a120_emulator_update_power(data, data->target->cfg);
}

/**
 * @brief GPIO callback: RESET changed.
 *
 * @param port GPIO emulator port.
 * @param callback Callback of the emulator.
 * @param pins Pins that changed.
 */
static void stsafe_a120_emulator_reset_changed(const struct device *port,
					       struct gpio_callback *callback,
					       gpio_port_pins_t pins)
{
	struct stsafe_a120_emulator_data *data =
		CONTAINER_OF(callback, struct stsafe_a120_emulator_data, reset_callback);

	ARG_UNUSED(port);
	ARG_UNUSED(pins);

	stsafe_a120_emulator_update_power(data, data->target->cfg);
}

/**
 * @brief Check whether the device acknowledges its address.
 *
 * @param data Emulator state.
 *
 * @retval true  The device is powered, out of reset and past tI2C_READY.
 * @retval false The device does not answer.
 */
static bool stsafe_a120_emulator_answers(const struct stsafe_a120_emulator_data *data)
{
	return data->supply_on && !data->reset_low && (k_uptime_ticks() >= data->ready_at);
}

/**
 * @brief Wake the device from standby, if it is in standby or waking up.
 *
 * The device enters standby when the bus has been idle for the idle time, counted from the end of
 * the processing of the last command. The first transfer in standby wakes it up.
 *
 * @param data Emulator state.
 * @param now Uptime in ticks.
 *
 * @retval true  The device is in standby or still waking up: the transfer is not acknowledged.
 * @retval false The device is awake.
 */
static bool stsafe_a120_emulator_wakes_up(struct stsafe_a120_emulator_data *data, int64_t now)
{
	int64_t idle_since;

	if (!data->standby_enabled) {
		return false;
	}
	if (now < data->awake_at) {
		return true;
	}

	idle_since = MAX(data->last_activity, data->processing_until);
	if (now < idle_since + (int64_t)k_ms_to_ticks_ceil64(data->idle_time_to_standby_ms)) {
		return false;
	}

	data->awake_at = now + (int64_t)k_us_to_ticks_ceil64(STSAFE_A120_EMULATOR_WAKE_TIME_US);
	data->last_activity = data->awake_at;

	return true;
}

/**
 * @brief Processing time of a command.
 *
 * The execution times that STSELib waits for on the STSAFE-A120 when it does not poll the
 * response.
 *
 * @param command Command code.
 *
 * @return Processing time in milliseconds.
 */
static uint32_t stsafe_a120_emulator_processing_time_ms(uint8_t command)
{
	switch (command) {
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM:
		return 4U;
	case STSAFE_A120_EMULATOR_COMMAND_READ:
		return 23U;
	case STSAFE_A120_EMULATOR_COMMAND_UPDATE:
		return 22U;
	case STSAFE_A120_EMULATOR_COMMAND_QUERY:
		return 5U;
	default:
		/* Echo, Reset, and the frames and commands that are refused. */
		return 2U;
	}
}

/**
 * @brief Find a data zone.
 *
 * @param zone Zone index.
 *
 * @return The zone, or NULL if there is no such zone.
 */
static const struct stsafe_a120_emulator_zone *stsafe_a120_emulator_find_zone(uint8_t zone)
{
	return (zone < STSAFE_A120_EMULATOR_ZONE_COUNT) ? &stsafe_a120_emulator_zones[zone] : NULL;
}

/**
 * @brief Check that an access stays inside a zone.
 *
 * @param zone Data zone.
 * @param offset Offset of the first byte in the zone.
 * @param length Number of bytes.
 *
 * @retval true  The access ends inside the zone.
 * @retval false It goes beyond its end.
 */
static bool stsafe_a120_emulator_fits_in_zone(const struct stsafe_a120_emulator_zone *zone,
					      size_t offset, size_t length)
{
	return (offset <= zone->size) && (length <= (zone->size - offset));
}

/**
 * @brief Next random byte: a 32-bit xorshift sequence.
 *
 * @param data Emulator state.
 *
 * @return Random byte.
 */
static uint8_t stsafe_a120_emulator_random_byte(struct stsafe_a120_emulator_data *data)
{
	uint32_t state = data->random_state;

	state ^= state << 13;
	state ^= state >> 17;
	state ^= state << 5;
	data->random_state = state;

	return (uint8_t)state;
}

/**
 * @brief Echo command: answer the data of the command.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_echo(struct stsafe_a120_emulator_data *data,
					 const uint8_t *command_data, size_t command_length,
					 uint8_t *response_data, size_t *response_length)
{
	ARG_UNUSED(data);

	memcpy(response_data, command_data, command_length);
	*response_length = command_length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Reset command: no data. The emulator has no volatile state to end.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_reset_command(struct stsafe_a120_emulator_data *data,
						  const uint8_t *command_data,
						  size_t command_length, uint8_t *response_data,
						  size_t *response_length)
{
	ARG_UNUSED(data);
	ARG_UNUSED(command_data);
	ARG_UNUSED(response_data);
	ARG_UNUSED(response_length);

	return (command_length == 0U) ? STSAFE_A120_EMULATOR_STATUS_OK
				      : STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
}

/**
 * @brief Generate Random command: subject 0x00 and a number of bytes.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_generate_random(struct stsafe_a120_emulator_data *data,
						    const uint8_t *command_data,
						    size_t command_length, uint8_t *response_data,
						    size_t *response_length)
{
	size_t length;

	if ((command_length != 2U) || (command_data[1] == 0U)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (command_data[0] != 0x00U) {
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	length = command_data[1];
	for (size_t index = 0; index < length; index++) {
		response_data[index] = stsafe_a120_emulator_random_byte(data);
	}
	*response_length = length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Read command: option, zone, offset and length, offset and length most significant byte
 * first.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_read(struct stsafe_a120_emulator_data *data,
					 const uint8_t *command_data, size_t command_length,
					 uint8_t *response_data, size_t *response_length)
{
	const struct stsafe_a120_emulator_zone *zone;
	size_t offset;
	size_t length;

	if (command_length != STSAFE_A120_EMULATOR_READ_DATA_LENGTH) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if ((command_data[0] & STSAFE_A120_EMULATOR_OPTION_CHANGE_ACCESS) != 0U) {
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	zone = stsafe_a120_emulator_find_zone(command_data[1]);
	if (zone == NULL) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}

	offset = sys_get_be16(&command_data[2]);
	length = sys_get_be16(&command_data[4]);
	if (length == 0U) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (length > STSAFE_A120_EMULATOR_RESPONSE_DATA_SIZE_MAX) {
		return STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED;
	}
	if (zone->read_access != STSAFE_A120_EMULATOR_ACCESS_ALWAYS) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}
	if (!stsafe_a120_emulator_fits_in_zone(zone, offset, length)) {
		return STSAFE_A120_EMULATOR_STATUS_BOUNDARY_EXCEEDED;
	}

	memcpy(response_data, &data->zones[zone->start + offset], length);
	*response_length = length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Update command: option, zone, offset most significant byte first, and the bytes to
 * write. The update is atomic whatever the option.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_update(struct stsafe_a120_emulator_data *data,
					   const uint8_t *command_data, size_t command_length,
					   uint8_t *response_data, size_t *response_length)
{
	const struct stsafe_a120_emulator_zone *zone;
	size_t offset;
	size_t length;

	ARG_UNUSED(response_data);
	ARG_UNUSED(response_length);

	if (command_length <= STSAFE_A120_EMULATOR_UPDATE_HEADER_LENGTH) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if ((command_data[0] & STSAFE_A120_EMULATOR_OPTION_CHANGE_ACCESS) != 0U) {
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	zone = stsafe_a120_emulator_find_zone(command_data[1]);
	if (zone == NULL) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}

	offset = sys_get_be16(&command_data[2]);
	length = command_length - STSAFE_A120_EMULATOR_UPDATE_HEADER_LENGTH;
	if (zone->update_access != STSAFE_A120_EMULATOR_ACCESS_ALWAYS) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}
	if (!stsafe_a120_emulator_fits_in_zone(zone, offset, length)) {
		return STSAFE_A120_EMULATOR_STATUS_BOUNDARY_EXCEEDED;
	}

	memcpy(&data->zones[zone->start + offset],
	       &command_data[STSAFE_A120_EMULATOR_UPDATE_HEADER_LENGTH], length);

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Data partition record of each zone: index, type (data zone), access conditions and
 * size, most significant byte first.
 *
 * @param[out] response_data Number of zones, then the records.
 *
 * @return Length of the response data.
 */
static size_t stsafe_a120_emulator_data_partition(uint8_t *response_data)
{
	size_t length = 0;

	response_data[length++] = STSAFE_A120_EMULATOR_ZONE_COUNT;
	for (uint8_t index = 0; index < STSAFE_A120_EMULATOR_ZONE_COUNT; index++) {
		const struct stsafe_a120_emulator_zone *zone = &stsafe_a120_emulator_zones[index];

		response_data[length++] = index;
		response_data[length++] = 0x00;
		response_data[length++] = (uint8_t)((zone->read_access << 4) | zone->update_access);
		sys_put_be16((uint16_t)zone->size, &response_data[length]);
		length += sizeof(uint16_t);
	}

	return length;
}

/**
 * @brief Query command: a subject tag.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_query(struct stsafe_a120_emulator_data *data,
					  const uint8_t *command_data, size_t command_length,
					  uint8_t *response_data, size_t *response_length)
{
	if (command_length != 1U) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	switch (command_data[0]) {
	case STSAFE_A120_EMULATOR_QUERY_PRODUCT_DATA:
		memcpy(response_data, stsafe_a120_emulator_product_data,
		       sizeof(stsafe_a120_emulator_product_data));
		sys_put_be16(data->mask_number,
			     &response_data[STSAFE_A120_EMULATOR_MASK_NUMBER_OFFSET]);
		*response_length = sizeof(stsafe_a120_emulator_product_data);
		return STSAFE_A120_EMULATOR_STATUS_OK;
	case STSAFE_A120_EMULATOR_QUERY_DATA_PARTITION:
		*response_length = stsafe_a120_emulator_data_partition(response_data);
		return STSAFE_A120_EMULATOR_STATUS_OK;
	case STSAFE_A120_EMULATOR_QUERY_COMMAND_AUTHORIZATION:
		memcpy(response_data, stsafe_a120_emulator_command_authorization,
		       sizeof(stsafe_a120_emulator_command_authorization));
		*response_length = sizeof(stsafe_a120_emulator_command_authorization);
		return STSAFE_A120_EMULATOR_STATUS_OK;
	default:
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}
}

/**
 * @brief Execute a command.
 *
 * @param data Emulator state.
 * @param command Command code.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_execute(struct stsafe_a120_emulator_data *data, uint8_t command,
					    const uint8_t *command_data, size_t command_length,
					    uint8_t *response_data, size_t *response_length)
{
	switch (command) {
	case STSAFE_A120_EMULATOR_COMMAND_ECHO:
		return stsafe_a120_emulator_echo(data, command_data, command_length, response_data,
						 response_length);
	case STSAFE_A120_EMULATOR_COMMAND_RESET:
		return stsafe_a120_emulator_reset_command(data, command_data, command_length,
							  response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM:
		return stsafe_a120_emulator_generate_random(data, command_data, command_length,
							    response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_READ:
		return stsafe_a120_emulator_read(data, command_data, command_length, response_data,
						 response_length);
	case STSAFE_A120_EMULATOR_COMMAND_UPDATE:
		return stsafe_a120_emulator_update(data, command_data, command_length,
						   response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_QUERY:
		return stsafe_a120_emulator_query(data, command_data, command_length, response_data,
						  response_length);
	default:
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}
}

/**
 * @brief Check the length and the CRC of a command frame.
 *
 * @param frame Command frame.
 * @param length Length of the frame.
 *
 * @retval true  The frame holds a command code and a correct CRC, and is not too long.
 * @retval false The frame is invalid.
 */
static bool stsafe_a120_emulator_frame_is_valid(const uint8_t *frame, size_t length)
{
	size_t crc_offset;
	uint16_t crc;

	if ((length < (1U + STSAFE_A120_EMULATOR_CRC_SIZE)) ||
	    (length > STSAFE_A120_EMULATOR_COMMAND_SIZE_MAX)) {
		return false;
	}

	crc_offset = length - STSAFE_A120_EMULATOR_CRC_SIZE;
	crc = crc16_ccitt(STSAFE_A120_EMULATOR_CRC_SEED, frame, crc_offset) ^
	      STSAFE_A120_EMULATOR_CRC_FINAL_XOR;

	return crc == sys_get_be16(&frame[crc_offset]);
}

/**
 * @brief Complete the response: status, length and CRC around the response data.
 *
 * @param data Emulator state, with the response data in place.
 * @param status Response status.
 * @param response_length Length of the response data.
 */
static void stsafe_a120_emulator_respond(struct stsafe_a120_emulator_data *data, uint8_t status,
					 size_t response_length)
{
	uint8_t *response = data->response;
	size_t crc_offset = STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET + response_length;
	uint16_t crc;

	response[0] = status;
	sys_put_be16((uint16_t)(response_length + STSAFE_A120_EMULATOR_CRC_SIZE), &response[1]);

	crc = crc16_ccitt(STSAFE_A120_EMULATOR_CRC_SEED, &response[0], 1U);
	crc = crc16_ccitt(crc, &response[STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET],
			  response_length);
	crc ^= STSAFE_A120_EMULATOR_CRC_FINAL_XOR;
	if (data->corrupt_next_response) {
		data->corrupt_next_response = false;
		crc = (uint16_t)~crc;
	}
	sys_put_be16(crc, &response[crc_offset]);

	data->response_length = crc_offset + STSAFE_A120_EMULATOR_CRC_SIZE;
}

/**
 * @brief Process a command frame: check it, execute it and prepare the response.
 *
 * @param data Emulator state.
 * @param frame Command frame.
 * @param length Length of the frame.
 * @param now Uptime in ticks.
 */
static void stsafe_a120_emulator_process(struct stsafe_a120_emulator_data *data,
					 const uint8_t *frame, size_t length, int64_t now)
{
	uint8_t *response_data = &data->response[STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET];
	size_t response_length = 0;
	uint8_t command = 0;
	uint8_t status;

	data->statistics.commands++;

	if (stsafe_a120_emulator_frame_is_valid(frame, length)) {
		command = frame[0];
		status = stsafe_a120_emulator_execute(data, command, &frame[1],
						      length - 1U - STSAFE_A120_EMULATOR_CRC_SIZE,
						      response_data, &response_length);
	} else {
		data->statistics.invalid_frames++;
		status = STSAFE_A120_EMULATOR_STATUS_COMMUNICATION_ERROR;
	}

	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		response_length = 0;
	}
	stsafe_a120_emulator_respond(data, status, response_length);

	data->processing_until = now + (int64_t)k_ms_to_ticks_ceil64(
					       stsafe_a120_emulator_processing_time_ms(command));
}

/**
 * @brief I2C emulation transfer: process the command frames written, return the response on reads.
 *
 * @param target STSAFE-A120 emulator.
 * @param messages Messages of the transfer.
 * @param count Number of messages.
 * @param address Target address.
 *
 * @retval 0    Success.
 * @retval -EIO The device does not acknowledge: not ready, processing a command, no response to
 *              read, waking from standby, or a refusal injected by the test.
 */
static int stsafe_a120_emulator_transfer(const struct emul *target, struct i2c_msg *messages,
					 int count, int address)
{
	struct stsafe_a120_emulator_data *data = target->data;
	int64_t now = k_uptime_ticks();

	ARG_UNUSED(address);

	if (!stsafe_a120_emulator_answers(data)) {
		data->statistics.refused_transfers++;
		return -EIO;
	}
	if (data->refusals_to_inject > 0U) {
		data->refusals_to_inject--;
		data->statistics.refused_by_injection++;
		return -EIO;
	}
	if (stsafe_a120_emulator_wakes_up(data, now)) {
		data->statistics.refused_in_standby++;
		return -EIO;
	}
	if (now < data->processing_until) {
		data->statistics.refused_while_processing++;
		return -EIO;
	}

	for (int index = 0; index < count; index++) {
		struct i2c_msg *message = &messages[index];
		size_t copied;

		if ((message->flags & I2C_MSG_READ) == 0U) {
			stsafe_a120_emulator_process(data, message->buf, message->len, now);
			continue;
		}

		if (data->response_length == 0U) {
			data->statistics.refused_while_processing++;
			return -EIO;
		}

		copied = MIN(message->len, data->response_length);
		memcpy(message->buf, data->response, copied);
		memset(&message->buf[copied], 0, message->len - copied);
	}

	data->last_activity = now;
	data->statistics.accepted_transfers++;

	return 0;
}

static const struct i2c_emul_api stsafe_a120_emulator_bus_api = {
	.transfer = stsafe_a120_emulator_transfer,
};

void stsafe_a120_emulator_reset(const struct emul *target)
{
	struct stsafe_a120_emulator_data *data = target->data;

	memset(&data->statistics, 0, sizeof(data->statistics));
	memset(data->zones, 0, sizeof(data->zones));
	memcpy(data->zones, stsafe_a120_emulator_certificate_start,
	       sizeof(stsafe_a120_emulator_certificate_start));
	data->processing_until = 0;
	data->response_length = 0;
	data->standby_enabled = false;
	data->awake_at = 0;
	data->refusals_to_inject = 0;
	data->corrupt_next_response = false;
	data->random_state = STSAFE_A120_EMULATOR_RANDOM_SEED;
	data->mask_number = STSAFE_A120_EMULATOR_DEFAULT_MASK_NUMBER;
}

void stsafe_a120_emulator_get_statistics(const struct emul *target,
					 struct stsafe_a120_emulator_statistics *statistics)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	*statistics = data->statistics;
}

unsigned int stsafe_a120_emulator_violations(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->statistics.supply_on_with_reset_released +
	       data->statistics.supply_on_before_discharge +
	       data->statistics.supply_off_with_reset_released +
	       data->statistics.reset_released_without_supply;
}

bool stsafe_a120_emulator_is_powered(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->supply_on;
}

bool stsafe_a120_emulator_is_in_reset(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->reset_low;
}

int stsafe_a120_emulator_read_zone(const struct emul *target, uint8_t zone, size_t offset,
				   uint8_t *buffer, size_t length)
{
	const struct stsafe_a120_emulator_data *data = target->data;
	const struct stsafe_a120_emulator_zone *found = stsafe_a120_emulator_find_zone(zone);

	if ((found == NULL) || !stsafe_a120_emulator_fits_in_zone(found, offset, length)) {
		return -EINVAL;
	}

	memcpy(buffer, &data->zones[found->start + offset], length);

	return 0;
}

int stsafe_a120_emulator_write_zone(const struct emul *target, uint8_t zone, size_t offset,
				    const uint8_t *content, size_t length)
{
	struct stsafe_a120_emulator_data *data = target->data;
	const struct stsafe_a120_emulator_zone *found = stsafe_a120_emulator_find_zone(zone);

	if ((found == NULL) || !stsafe_a120_emulator_fits_in_zone(found, offset, length)) {
		return -EINVAL;
	}

	memcpy(&data->zones[found->start + offset], content, length);

	return 0;
}

void stsafe_a120_emulator_set_standby(const struct emul *target, bool enabled,
				      uint32_t idle_time_ms)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->standby_enabled = enabled;
	data->idle_time_to_standby_ms = idle_time_ms;
}

void stsafe_a120_emulator_refuse_next_transfers(const struct emul *target, unsigned int count)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->refusals_to_inject = count;
}

void stsafe_a120_emulator_corrupt_next_response(const struct emul *target)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->corrupt_next_response = true;
}

void stsafe_a120_emulator_set_mask_number(const struct emul *target, uint16_t mask_number)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->mask_number = mask_number;
}

/**
 * @brief Initialise the emulator: new device, supply off and discharged, watch the supply and
 * RESET lines.
 *
 * @param target STSAFE-A120 emulator.
 * @param parent I2C emulation controller.
 *
 * @retval 0  Success.
 * @retval <0 Error from the GPIO emulator.
 */
static int stsafe_a120_emulator_init(const struct emul *target, const struct device *parent)
{
	const struct stsafe_a120_emulator_configuration *configuration = target->cfg;
	struct stsafe_a120_emulator_data *data = target->data;
	int result;

	ARG_UNUSED(parent);

	data->target = target;
	data->supply_on = false;
	data->reset_low = true;
	data->discharged_at = 0;
	stsafe_a120_emulator_reset(target);
	stsafe_a120_emulator_update_power(data, configuration);

	gpio_init_callback(&data->supply_control_callback,
			   stsafe_a120_emulator_supply_control_changed,
			   BIT(configuration->supply_control.pin));
	result = gpio_add_callback_dt(&configuration->supply_control,
				      &data->supply_control_callback);
	if (result < 0) {
		return result;
	}

	gpio_init_callback(&data->reset_callback, stsafe_a120_emulator_reset_changed,
			   BIT(configuration->reset.pin));

	return gpio_add_callback_dt(&configuration->reset, &data->reset_callback);
}

/* Power domain of an instance: the supply switch. */
#define STSAFE_A120_EMULATOR_POWER_DOMAIN(inst) DT_INST_PHANDLE(inst, power_domains)

#define STSAFE_A120_EMULATOR_DEFINE(inst)                                                          \
	BUILD_ASSERT(                                                                              \
		DT_NODE_HAS_COMPAT(STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), power_domain_gpio),    \
		"st,stsafe-a120 emulator: the power domain must be a power-domain-gpio");          \
                                                                                                   \
	static const struct stsafe_a120_emulator_configuration                                     \
		stsafe_a120_emulator_configuration_##inst = {                                      \
			.supply_control = GPIO_DT_SPEC_GET(                                        \
				STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), enable_gpios),            \
			.reset = GPIO_DT_SPEC_INST_GET(inst, reset_gpios),                         \
			.discharge_time_us =                                                       \
				DT_PROP(STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), off_on_delay_us), \
	};                                                                                         \
                                                                                                   \
	static struct stsafe_a120_emulator_data stsafe_a120_emulator_data_##inst;                  \
                                                                                                   \
	EMUL_DT_INST_DEFINE(inst, stsafe_a120_emulator_init, &stsafe_a120_emulator_data_##inst,    \
			    &stsafe_a120_emulator_configuration_##inst,                            \
			    &stsafe_a120_emulator_bus_api, NULL);

DT_INST_FOREACH_STATUS_OKAY(STSAFE_A120_EMULATOR_DEFINE)
