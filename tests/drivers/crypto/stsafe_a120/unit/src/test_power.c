/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the STSAFE-A120 driver: power and reset sequencing of the switched supply.
 */

#include <errno.h>

#include <zephyr/pm/device.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/ztest.h>

#include "stsafe_a120_bus.h"
#include "stsafe_a120_test.h"

/**
 * @brief Power state of the device under test.
 *
 * @return State of the device.
 */
static enum pm_device_state stsafe_a120_test_state(void)
{
	enum pm_device_state state;

	zassert_ok(pm_device_state_get(stsafe_a120_test_device, &state));

	return state;
}

ZTEST(stsafe_a120_power, test_device_is_off_after_boot)
{
	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_equal(stsafe_a120_test_state(), PM_DEVICE_STATE_OFF);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_power, test_power_up_releases_reset_after_the_supply_rise)
{
	static const enum stsafe_a120_test_event expected[] = {
		STSAFE_A120_TEST_SUPPLY_ON,
		STSAFE_A120_TEST_RESET_HIGH,
	};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));

	stsafe_a120_test_assert_events(expected, ARRAY_SIZE(expected));
	zassert_true(stsafe_a120_test_interval_us(0, 1) >= STSAFE_A120_TEST_STARTUP_DELAY_US,
		     "RESET released %lld us after the supply", stsafe_a120_test_interval_us(0, 1));
	zassert_equal(stsafe_a120_test_state(), PM_DEVICE_STATE_ACTIVE);

	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_power, test_first_transfer_follows_the_i2c_ready_time)
{
	static const enum stsafe_a120_test_event expected[] = {
		STSAFE_A120_TEST_SUPPLY_ON,
		STSAFE_A120_TEST_RESET_HIGH,
		STSAFE_A120_TEST_I2C_TRANSFER,
	};
	const uint8_t frame[] = {0x00};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(stsafe_a120_send(stsafe_a120_test_device, frame, sizeof(frame)));

	stsafe_a120_test_assert_events(expected, ARRAY_SIZE(expected));
	zassert_true(stsafe_a120_test_interval_us(1, 2) >= STSAFE_A120_TEST_I2C_READY_TIME_US,
		     "I2C transfer %lld us after the release of RESET",
		     stsafe_a120_test_interval_us(1, 2));

	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_power, test_power_down_drives_reset_low_before_removing_the_supply)
{
	static const enum stsafe_a120_test_event expected[] = {
		STSAFE_A120_TEST_SUPPLY_ON,
		STSAFE_A120_TEST_RESET_HIGH,
		STSAFE_A120_TEST_RESET_LOW,
		STSAFE_A120_TEST_SUPPLY_OFF,
	};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	stsafe_a120_test_assert_events(expected, ARRAY_SIZE(expected));
	zassert_equal(stsafe_a120_test_state(), PM_DEVICE_STATE_OFF);
}

ZTEST(stsafe_a120_power, test_power_up_waits_for_the_supply_discharge)
{
	static const enum stsafe_a120_test_event expected[] = {
		STSAFE_A120_TEST_SUPPLY_ON, STSAFE_A120_TEST_RESET_HIGH,
		STSAFE_A120_TEST_RESET_LOW, STSAFE_A120_TEST_SUPPLY_OFF,
		STSAFE_A120_TEST_SUPPLY_ON, STSAFE_A120_TEST_RESET_HIGH,
	};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));

	stsafe_a120_test_assert_events(expected, ARRAY_SIZE(expected));
	zassert_true(stsafe_a120_test_interval_us(3, 4) >= STSAFE_A120_TEST_OFF_ON_DELAY_US,
		     "supply on again %lld us after power-off", stsafe_a120_test_interval_us(3, 4));

	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
}

ZTEST(stsafe_a120_power, test_held_reference_keeps_the_device_powered)
{
	static const enum stsafe_a120_test_event expected[] = {
		STSAFE_A120_TEST_SUPPLY_ON,
		STSAFE_A120_TEST_RESET_HIGH,
	};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	stsafe_a120_test_assert_events(expected, ARRAY_SIZE(expected));
	zassert_equal(stsafe_a120_test_state(), PM_DEVICE_STATE_ACTIVE);

	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
	zassert_equal(stsafe_a120_test_state(), PM_DEVICE_STATE_OFF);
}

ZTEST(stsafe_a120_power, test_failed_reset_release_removes_the_supply)
{
	static const enum stsafe_a120_test_event expected[] = {
		STSAFE_A120_TEST_SUPPLY_ON,
		STSAFE_A120_TEST_SUPPLY_OFF,
	};
	const uint8_t frame[] = {0x00};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	stsafe_a120_test_fail_pin(STSAFE_A120_TEST_RESET_PIN);

	zassert_equal(pm_device_runtime_get(stsafe_a120_test_device), -EIO);

	stsafe_a120_test_assert_events(expected, ARRAY_SIZE(expected));
	zassert_not_equal(stsafe_a120_test_state(), PM_DEVICE_STATE_ACTIVE);
	zassert_equal(stsafe_a120_send(stsafe_a120_test_device, frame, sizeof(frame)), -EPERM);
}

ZTEST(stsafe_a120_power, test_failed_reset_assertion_keeps_the_supply_on)
{
	static const enum stsafe_a120_test_event expected[] = {
		STSAFE_A120_TEST_SUPPLY_ON,
		STSAFE_A120_TEST_RESET_HIGH,
	};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	stsafe_a120_test_fail_pin(STSAFE_A120_TEST_RESET_PIN);

	/* The supply is not removed while RESET is high: the line would power the device. */
	zassert_equal(pm_device_runtime_put(stsafe_a120_test_device), -EIO);

	stsafe_a120_test_assert_events(expected, ARRAY_SIZE(expected));
	zassert_equal(stsafe_a120_test_state(), PM_DEVICE_STATE_ACTIVE);
}

ZTEST(stsafe_a120_power, test_device_without_runtime_power_management_is_active_after_boot)
{
	Z_TEST_SKIP_IFDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_equal(stsafe_a120_test_state(), PM_DEVICE_STATE_ACTIVE);
}

ZTEST_SUITE(stsafe_a120_power, NULL, NULL, stsafe_a120_test_reset, stsafe_a120_test_release, NULL);
