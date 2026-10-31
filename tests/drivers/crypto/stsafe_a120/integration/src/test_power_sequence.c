/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 driver against its emulator: power sequence of the
 * switched supply, checked by the emulator on the supply switch and RESET lines.
 */

#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/ztest.h>

#include "stsafe_a120_bus.h"
#include "stsafe_a120_test.h"

/* Power sequence violations from boot to the start of the suite. */
static unsigned int stsafe_a120_test_boot_violations;

/**
 * @brief Suite setup: keep the violations of the boot, before the first reset of the emulator.
 *
 * @return No fixture.
 */
static void *stsafe_a120_power_sequence_setup(void)
{
	stsafe_a120_test_boot_violations =
		stsafe_a120_emulator_violations(stsafe_a120_test_emulator);

	return NULL;
}

/**
 * @brief Suite setup before each test: statistics of the emulator cleared.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_power_sequence_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
}

/**
 * @brief Suite teardown after each test: release the power references a failed test kept.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_power_sequence_after(void *fixture)
{
	ARG_UNUSED(fixture);

	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_power_sequence, test_boot_follows_the_datasheet_sequence)
{
	zassert_equal(stsafe_a120_test_boot_violations, 0);

	if (IS_ENABLED(CONFIG_PM_DEVICE_RUNTIME)) {
		zassert_false(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator));
	} else {
		zassert_true(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator));
		zassert_false(stsafe_a120_emulator_is_in_reset(stsafe_a120_test_emulator));
	}
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_power_sequence, test_command_follows_the_datasheet_sequence)
{
	const uint8_t message[] = {0x14};
	struct stsafe_a120_emulator_statistics statistics;
	uint8_t request[sizeof(message) + 3];
	size_t request_length;
	/* Status, length, the echoed byte and the CRC. */
	uint8_t response[6] = {0};

	request_length = stsafe_a120_test_build_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
							sizeof(message), request);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(stsafe_a120_send(stsafe_a120_test_device, request, request_length));
	k_sleep(K_MSEC(STSAFE_A120_TEST_PROCESSING_TIME_MAX_MS));
	zassert_ok(stsafe_a120_receive(stsafe_a120_test_device, response, sizeof(response)));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.accepted_transfers, 2);
	zassert_equal(statistics.refused_transfers, 0, "transfer before tI2C_READY");
	zassert_equal(stsafe_a120_emulator_violations(stsafe_a120_test_emulator), 0);
	zassert_equal(response[0], STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(response[3], message[0]);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_power_sequence, test_device_is_unpowered_between_uses)
{
	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_false(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator), "before use");
	zassert_true(stsafe_a120_emulator_is_in_reset(stsafe_a120_test_emulator), "before use");

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_true(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator), "in use");
	zassert_false(stsafe_a120_emulator_is_in_reset(stsafe_a120_test_emulator), "in use");

	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
	zassert_false(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator), "after use");
	zassert_true(stsafe_a120_emulator_is_in_reset(stsafe_a120_test_emulator), "after use");

	zassert_equal(stsafe_a120_emulator_violations(stsafe_a120_test_emulator), 0);
}

ZTEST(stsafe_a120_power_sequence, test_repeated_power_cycles_follow_the_datasheet_sequence)
{
	const uint8_t request[] = {0x00, 0x14};
	struct stsafe_a120_emulator_statistics statistics;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	for (int cycle = 0; cycle < 3; cycle++) {
		zassert_ok(pm_device_runtime_get(stsafe_a120_test_device), "cycle %d", cycle);
		zassert_ok(stsafe_a120_send(stsafe_a120_test_device, request, sizeof(request)),
			   "cycle %d", cycle);
		zassert_ok(pm_device_runtime_put(stsafe_a120_test_device), "cycle %d", cycle);
	}

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.accepted_transfers, 3);
	zassert_equal(statistics.refused_transfers, 0);
	zassert_equal(statistics.supply_on_before_discharge, 0);
	zassert_equal(stsafe_a120_emulator_violations(stsafe_a120_test_emulator), 0);
}

ZTEST_SUITE(stsafe_a120_power_sequence, NULL, stsafe_a120_power_sequence_setup,
	    stsafe_a120_power_sequence_before, stsafe_a120_power_sequence_after, NULL);
