/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 driver against its emulator: shared definitions.
 */

#ifndef STSAFE_A120_TEST_H_
#define STSAFE_A120_TEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/i2c.h>

#include <tessera/drivers/stsafe_a120_emulator.h>

/** The STSAFE-A120 of the test devicetree. */
#define STSAFE_A120_TEST_NODE DT_NODELABEL(stsafe)

/** Its power domain: the supply switch. */
#define STSAFE_A120_TEST_POWER_DOMAIN_NODE DT_NODELABEL(stsafe_power)

/** Minimum off time of the power domain before a new power-on. */
#define STSAFE_A120_TEST_OFF_ON_DELAY_US                                                           \
	DT_PROP(STSAFE_A120_TEST_POWER_DOMAIN_NODE, off_on_delay_us)

/** Delay from the release of RESET to the first accepted I2C command: tI2C_READY, maximum. */
#define STSAFE_A120_TEST_I2C_READY_TIME_MS 20

/** Driver instance under test. */
static const struct device *const stsafe_a120_test_device = DEVICE_DT_GET(STSAFE_A120_TEST_NODE);

/** Power domain of the device. */
static const struct device *const stsafe_a120_test_power_domain =
	DEVICE_DT_GET(STSAFE_A120_TEST_POWER_DOMAIN_NODE);

/** Emulator of the device. */
static const struct emul *const stsafe_a120_test_emulator = EMUL_DT_GET(STSAFE_A120_TEST_NODE);

/** RESET line, driven directly by the tests of the emulator. */
static const struct gpio_dt_spec stsafe_a120_test_reset =
	GPIO_DT_SPEC_GET(STSAFE_A120_TEST_NODE, reset_gpios);

/** Supply switch control, driven directly by the tests of the emulator. */
static const struct gpio_dt_spec stsafe_a120_test_supply_control =
	GPIO_DT_SPEC_GET(STSAFE_A120_TEST_POWER_DOMAIN_NODE, enable_gpios);

/** I2C bus and address of the device, for transfers that bypass the driver. */
static const struct i2c_dt_spec stsafe_a120_test_bus = I2C_DT_SPEC_GET(STSAFE_A120_TEST_NODE);

/** Longest frame of the STSAFE-A120: command code or status, and data. */
#define STSAFE_A120_TEST_FRAME_SIZE_MAX 752U

/** Size of the CRC of a frame. */
#define STSAFE_A120_TEST_CRC_SIZE 2U

/** Longest command frame: the longest frame and its CRC. */
#define STSAFE_A120_TEST_COMMAND_SIZE_MAX                                                          \
	(STSAFE_A120_TEST_FRAME_SIZE_MAX + STSAFE_A120_TEST_CRC_SIZE)

/** Largest response data: the longest frame without its status. */
#define STSAFE_A120_TEST_RESPONSE_DATA_SIZE_MAX (STSAFE_A120_TEST_FRAME_SIZE_MAX - 1U)

/** Longest processing time of the emulator: Generate Signature. */
#define STSAFE_A120_TEST_PROCESSING_TIME_MAX_MS 37

/** Data zone that the tests protect with the host session (access conditions host). */
#define STSAFE_A120_TEST_PROTECTED_ZONE 2U

/** Response of the emulator, read by stsafe_a120_test_read_response(). */
struct stsafe_a120_test_response {
	/** Status. */
	uint8_t status;
	/** Length of the data. */
	size_t length;
	/** Data. */
	uint8_t data[STSAFE_A120_TEST_RESPONSE_DATA_SIZE_MAX];
	/** The CRC of the response is correct. */
	bool crc_is_valid;
};

/**
 * @brief Build a command frame: command code, data and CRC.
 *
 * @param command Command code.
 * @param data Data of the command, or NULL when there is none.
 * @param length Length of the data.
 * @param[out] frame Command frame, at least length + 3 bytes.
 *
 * @return Length of the frame.
 */
size_t stsafe_a120_test_build_command(uint8_t command, const uint8_t *data, size_t length,
				      uint8_t *frame);

/**
 * @brief Read the response of the emulator, bypassing the driver.
 *
 * Reads as STSELib does: the status and length first, then the whole response.
 *
 * @param[out] response Response.
 *
 * @retval 0         Success.
 * @retval -EMSGSIZE The length of the response is invalid.
 * @retval <0        Error of the I2C transfers: the device did not acknowledge.
 */
int stsafe_a120_test_read_response(struct stsafe_a120_test_response *response);

/**
 * @brief Send a command to the emulator and read its response after the longest processing
 * time, bypassing the driver. The device must be powered.
 *
 * @param command Command code.
 * @param data Data of the command, or NULL when there is none.
 * @param length Length of the data: at most the longest frame, so that the frame can be one byte
 *               too long.
 * @param[out] response Response.
 *
 * @retval 0  Success.
 * @retval <0 Error of the I2C transfers or of the response length.
 */
int stsafe_a120_test_command(uint8_t command, const uint8_t *data, size_t length,
			     struct stsafe_a120_test_response *response);

#endif /* STSAFE_A120_TEST_H_ */
