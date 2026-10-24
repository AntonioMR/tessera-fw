/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the ST25DV driver: low-power-down line and power management.
 */

#include <zephyr/pm/device_runtime.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

#include "st25dv_test.h"

ZTEST(st25dv_power, test_device_stays_in_low_power_down_between_calls)
{
	uint8_t byte;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_true(st25dv_emulator_is_low_power_down(st25dv_test_emulator), "after boot");

	zassert_ok(st25dv_read(st25dv_test_device, 0, &byte, sizeof(byte)));
	zassert_true(st25dv_emulator_is_low_power_down(st25dv_test_emulator), "after a read");

	zassert_ok(st25dv_write(st25dv_test_device, 0, &byte, sizeof(byte)));
	zassert_true(st25dv_emulator_is_low_power_down(st25dv_test_emulator), "after a write");
}

ZTEST(st25dv_power, test_held_reference_keeps_the_device_powered)
{
	uint8_t byte;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(st25dv_test_device));
	zassert_ok(st25dv_read(st25dv_test_device, 0, &byte, sizeof(byte)));
	zassert_false(st25dv_emulator_is_low_power_down(st25dv_test_emulator));

	zassert_ok(pm_device_runtime_put(st25dv_test_device));
	zassert_true(st25dv_emulator_is_low_power_down(st25dv_test_emulator));
}

/** @verifies COM-08 */
ZTEST(st25dv_power, test_first_access_waits_for_the_boot_of_the_device)
{
	struct st25dv_emulator_statistics statistics;
	uint8_t byte;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(st25dv_read(st25dv_test_device, 0, &byte, sizeof(byte)));

	/* A transfer during the boot time would not be acknowledged. */
	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.refused_transfers, 0);
}

ZTEST(st25dv_power, test_device_without_runtime_power_management_stays_powered)
{
	uint8_t byte;

	Z_TEST_SKIP_IFDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_false(st25dv_emulator_is_low_power_down(st25dv_test_emulator), "after boot");

	zassert_ok(st25dv_read(st25dv_test_device, 0, &byte, sizeof(byte)));
	zassert_false(st25dv_emulator_is_low_power_down(st25dv_test_emulator), "after a read");
}

ZTEST_SUITE(st25dv_power, NULL, NULL, st25dv_test_reset, NULL, NULL);
