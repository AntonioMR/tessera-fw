/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the ST25DV driver against its emulator: shared definitions.
 */

#ifndef ST25DV_TEST_H_
#define ST25DV_TEST_H_

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

/** The ST25DV of the test devicetree. */
#define ST25DV_TEST_NODE DT_NODELABEL(st25dv)

/** I2C password of a factory-new device. */
static const uint8_t st25dv_test_factory_password[ST25DV_PASSWORD_SIZE] = {0};

/** I2C password of a provisioned unit. */
static const uint8_t st25dv_test_unit_password[ST25DV_PASSWORD_SIZE] = {
	0x3c, 0x9a, 0x51, 0xe7, 0x08, 0xd4, 0x6b, 0x22,
};

/** Driver instance under test. */
static const struct device *const st25dv_test_device = DEVICE_DT_GET(ST25DV_TEST_NODE);

/** Emulator of the device. */
static const struct emul *const st25dv_test_emulator = EMUL_DT_GET(ST25DV_TEST_NODE);

/**
 * @brief Suite setup before each test: a factory-new ST25DV64KC, the part of the bill of
 * materials.
 *
 * @param fixture Unused.
 */
static inline void st25dv_test_reset(void *fixture)
{
	ARG_UNUSED(fixture);

	st25dv_emulator_reset(st25dv_test_emulator, ST25DV_EMULATOR_VARIANT_64KC);
}

/**
 * @brief Suite teardown after each test: close a security session left open by the test, so
 * that the driver releases the power it holds for it.
 *
 * @param fixture Unused.
 */
static inline void st25dv_test_close_session(void *fixture)
{
	ARG_UNUSED(fixture);

	st25dv_emulator_set_rf_busy(st25dv_test_emulator, false);
	st25dv_emulator_refuse_next_transfers(st25dv_test_emulator, 0);
	(void)st25dv_close_session(st25dv_test_device);
}

/**
 * @brief Fill a buffer with a pattern that differs for every offset and seed.
 *
 * @param[out] buffer Buffer to fill.
 * @param length Length of the buffer.
 * @param seed Seed of the pattern.
 */
static inline void st25dv_test_fill_pattern(uint8_t *buffer, size_t length, uint8_t seed)
{
	for (size_t index = 0; index < length; index++) {
		buffer[index] = (uint8_t)((index * 7U) + seed);
	}
}

#endif /* ST25DV_TEST_H_ */
