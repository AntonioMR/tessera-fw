/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the STSAFE-A120 driver: driver API calls that end before any command, because of
 * their arguments or of the power-up of the device. The calls with commands run against the
 * emulator (integration suite).
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/pm/device_runtime.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/stsafe_a120.h>
#include <tessera/test/fake_i2c.h>

#include "stsafe_a120_test.h"

ZTEST(stsafe_a120_api, test_invalid_lengths_are_refused_before_any_power_up)
{
	static uint8_t buffer[STSAFE_A120_ECHO_SIZE_MAX + 1U];
	static uint8_t echoed[STSAFE_A120_ECHO_SIZE_MAX + 1U];

	zassert_equal(stsafe_a120_echo(stsafe_a120_test_device, buffer, echoed, 0), -EINVAL);
	zassert_equal(stsafe_a120_echo(stsafe_a120_test_device, buffer, echoed,
				       STSAFE_A120_ECHO_SIZE_MAX + 1U),
		      -EINVAL);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, 1, 0, buffer, 0), -EINVAL);
	/* The last byte would be at offset 65536. */
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, 1, UINT16_MAX, buffer, 2),
		      -EINVAL);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_equal(stsafe_a120_test_record_count, 0, "the device was powered");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_api, test_calls_return_the_power_up_error)
{
	uint8_t buffer[STSAFE_A120_SERIAL_NUMBER_SIZE] = {0};
	uint8_t echoed[1];

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	/* RESET cannot be released: the power-up fails, and the supply is switched off again. */
	stsafe_a120_test_fail_pin(STSAFE_A120_TEST_RESET_PIN);

	zassert_equal(stsafe_a120_echo(stsafe_a120_test_device, buffer, echoed, 1), -EIO);
	zassert_equal(stsafe_a120_read_serial_number(stsafe_a120_test_device, buffer), -EIO);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, 1, 0, buffer, 1), -EIO);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_equal(pm_device_runtime_usage(stsafe_a120_test_device), 0);
}

ZTEST_SUITE(stsafe_a120_api, NULL, NULL, stsafe_a120_test_reset, stsafe_a120_test_release, NULL);
