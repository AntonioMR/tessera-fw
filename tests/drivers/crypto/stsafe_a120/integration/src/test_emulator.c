/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 emulator: it detects each power sequence violation and
 * refuses the transfers the real device would not acknowledge. The tests drive the supply
 * switch, RESET and the bus directly, bypassing the driver, so that the zero-violation checks of
 * the driver tests are meaningful.
 */

#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/ztest.h>

#include "stsafe_a120_test.h"

/**
 * @brief Suite setup before each test: supply discharged, statistics cleared.
 *
 * The previous suite may have switched the supply off less than the discharge time ago.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_before(void *fixture)
{
	ARG_UNUSED(fixture);

	k_sleep(K_USEC(STSAFE_A120_TEST_OFF_ON_DELAY_US));
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
}

/**
 * @brief Suite teardown after each test: RESET low, supply off and discharged.
 *
 * The tests switch the supply off without the power domain, which then does not wait for the
 * discharge before its next power-on.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_after(void *fixture)
{
	ARG_UNUSED(fixture);

	if (!IS_ENABLED(CONFIG_PM_DEVICE_RUNTIME)) {
		return;
	}

	(void)gpio_pin_set_dt(&stsafe_a120_test_reset, 1);
	while (pm_device_runtime_usage(stsafe_a120_test_power_domain) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_power_domain);
	}
	(void)gpio_pin_set_dt(&stsafe_a120_test_supply_control, 0);
	k_sleep(K_USEC(STSAFE_A120_TEST_OFF_ON_DELAY_US));
}

ZTEST(stsafe_a120_emulator, test_emulator_detects_reset_released_without_supply)
{
	struct stsafe_a120_emulator_statistics statistics;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(gpio_pin_set_dt(&stsafe_a120_test_reset, 0));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.reset_released_without_supply, 1);
}

ZTEST(stsafe_a120_emulator, test_emulator_detects_supply_on_with_reset_released)
{
	struct stsafe_a120_emulator_statistics statistics;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(gpio_pin_set_dt(&stsafe_a120_test_reset, 0));
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_power_domain));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.supply_on_with_reset_released, 1);
}

ZTEST(stsafe_a120_emulator, test_emulator_detects_supply_off_with_reset_released)
{
	struct stsafe_a120_emulator_statistics statistics;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_power_domain));
	zassert_ok(gpio_pin_set_dt(&stsafe_a120_test_reset, 0));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_power_domain));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.supply_off_with_reset_released, 1);
	zassert_equal(statistics.reset_released_without_supply, 1);
}

ZTEST(stsafe_a120_emulator, test_emulator_detects_supply_on_before_discharge)
{
	struct stsafe_a120_emulator_statistics statistics;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(gpio_pin_set_dt(&stsafe_a120_test_supply_control, 1));
	zassert_ok(gpio_pin_set_dt(&stsafe_a120_test_supply_control, 0));
	zassert_ok(gpio_pin_set_dt(&stsafe_a120_test_supply_control, 1));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.supply_on_before_discharge, 1);
}

ZTEST(stsafe_a120_emulator, test_emulator_refuses_transfers_while_unpowered)
{
	const uint8_t request[] = {0x00};
	struct stsafe_a120_emulator_statistics statistics;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_equal(i2c_write_dt(&stsafe_a120_test_bus, request, sizeof(request)), -EIO);

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.refused_transfers, 1);
	zassert_equal(statistics.accepted_transfers, 0);
}

ZTEST(stsafe_a120_emulator, test_emulator_refuses_transfers_before_the_i2c_ready_time)
{
	const uint8_t request[] = {0x00};
	struct stsafe_a120_emulator_statistics statistics;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_power_domain));

	/* In reset. */
	zassert_equal(i2c_write_dt(&stsafe_a120_test_bus, request, sizeof(request)), -EIO);

	/* Out of reset, before tI2C_READY, then after it. */
	zassert_ok(gpio_pin_set_dt(&stsafe_a120_test_reset, 0));
	k_sleep(K_MSEC(STSAFE_A120_TEST_I2C_READY_TIME_MS - 1));
	zassert_equal(i2c_write_dt(&stsafe_a120_test_bus, request, sizeof(request)), -EIO);
	k_sleep(K_MSEC(1));
	zassert_ok(i2c_write_dt(&stsafe_a120_test_bus, request, sizeof(request)));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.refused_transfers, 2);
	zassert_equal(statistics.accepted_transfers, 1);
	zassert_equal(stsafe_a120_emulator_violations(stsafe_a120_test_emulator), 0);
}

ZTEST_SUITE(stsafe_a120_emulator, NULL, NULL, stsafe_a120_emulator_before,
	    stsafe_a120_emulator_after, NULL);
