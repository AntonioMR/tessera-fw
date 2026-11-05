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
#include <stddef.h>
#include <stdint.h>

#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/stsafe_a120.h>
#include <tessera/test/fake_i2c.h>

#include "stsafe_a120_test.h"

ZTEST(stsafe_a120_api, test_invalid_lengths_are_refused_before_any_power_up)
{
	static uint8_t buffer[STSAFE_A120_ECHO_SIZE_MAX + 1U];
	static uint8_t echoed[STSAFE_A120_ECHO_SIZE_MAX + 1U];
	uint8_t public_key[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	/* One byte longer than the longest digest, SHA-512. */
	uint8_t digest[65] = {0};
	size_t length;

	zassert_equal(stsafe_a120_echo(stsafe_a120_test_device, buffer, echoed, 0), -EINVAL);
	zassert_equal(stsafe_a120_echo(stsafe_a120_test_device, buffer, echoed,
				       STSAFE_A120_ECHO_SIZE_MAX + 1U),
		      -EINVAL);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, 1, 0, buffer, 0,
					    STSAFE_A120_PROTECTION_NONE),
		      -EINVAL);
	/* The last byte would be at offset 65536. */
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, 1, UINT16_MAX, buffer, 2,
					    STSAFE_A120_PROTECTION_NONE),
		      -EINVAL);
	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device, 1, 0, buffer, 0,
					      STSAFE_A120_PROTECTION_NONE),
		      -EINVAL);
	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device, 1, UINT16_MAX, buffer, 2,
					      STSAFE_A120_PROTECTION_HOST_MAC),
		      -EINVAL);

	/* Curves that the driver does not support, buffers too small, digests out of range. */
	zassert_equal(stsafe_a120_generate_key_pair(stsafe_a120_test_device, 1,
						    STSAFE_A120_CURVE_OTHER, public_key,
						    sizeof(public_key), &length),
		      -EINVAL);
	zassert_equal(stsafe_a120_generate_key_pair(stsafe_a120_test_device, 1,
						    STSAFE_A120_CURVE_NIST_P256, public_key, 64,
						    &length),
		      -ENOBUFS);
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device, 1, STSAFE_A120_CURVE_OTHER,
					      digest, 32, signature, sizeof(signature), &length),
		      -EINVAL);
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device, 1,
					      STSAFE_A120_CURVE_NIST_P256, digest, 0, signature,
					      sizeof(signature), &length),
		      -EINVAL);
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device, 1,
					      STSAFE_A120_CURVE_NIST_P256, digest, sizeof(digest),
					      signature, sizeof(signature), &length),
		      -EINVAL);
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device, 1,
					      STSAFE_A120_CURVE_NIST_P521, digest, 32, signature,
					      131, &length),
		      -ENOBUFS);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_equal(stsafe_a120_test_record_count, 0, "the device was powered");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_api, test_calls_return_the_power_up_error)
{
	uint8_t buffer[STSAFE_A120_SERIAL_NUMBER_SIZE] = {0};
	uint8_t echoed[1];
	struct stsafe_a120_private_key_slot slots[STSAFE_A120_PRIVATE_KEY_SLOT_COUNT];
	uint8_t public_key[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	size_t length;
	size_t count;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	/* RESET cannot be released: the power-up fails, and the supply is switched off again. */
	stsafe_a120_test_fail_pin(STSAFE_A120_TEST_RESET_PIN);

	zassert_equal(stsafe_a120_echo(stsafe_a120_test_device, buffer, echoed, 1), -EIO);
	zassert_equal(stsafe_a120_read_serial_number(stsafe_a120_test_device, buffer), -EIO);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, 1, 0, buffer, 1,
					    STSAFE_A120_PROTECTION_NONE),
		      -EIO);
	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device, 1, 0, buffer, 1,
					      STSAFE_A120_PROTECTION_NONE),
		      -EIO);
	zassert_equal(stsafe_a120_read_private_key_table(stsafe_a120_test_device, slots,
							 ARRAY_SIZE(slots), &count),
		      -EIO);
	zassert_equal(stsafe_a120_generate_key_pair(stsafe_a120_test_device, 1,
						    STSAFE_A120_CURVE_NIST_P256, public_key,
						    sizeof(public_key), &length),
		      -EIO);
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device, 1,
					      STSAFE_A120_CURVE_NIST_P256, buffer, sizeof(buffer),
					      signature, sizeof(signature), &length),
		      -EIO);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_equal(pm_device_runtime_usage(stsafe_a120_test_device), 0);
}

ZTEST_SUITE(stsafe_a120_api, NULL, NULL, stsafe_a120_test_reset, stsafe_a120_test_release, NULL);
