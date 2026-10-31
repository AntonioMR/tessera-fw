/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests of the STSAFE-A120 driver on the prototype: communication, serial number and device
 * certificate of the real device, through the public driver API only. The device is powered for
 * each call and off between calls.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/stsafe_a120.h>

/* Bytes of the echo test. */
#define STSAFE_A120_PROTOTYPE_ECHO_LENGTH 32

/* Start of the device certificate read by the certificate test: up to the end of the serial
 * number, at offset 15.
 */
#define STSAFE_A120_PROTOTYPE_CERTIFICATE_START (15 + STSAFE_A120_SERIAL_NUMBER_SIZE)

static const struct device *const stsafe_a120_prototype_device =
	DEVICE_DT_GET(DT_NODELABEL(stsafe));

/** @verifies SW-09, COM-06 */
ZTEST(stsafe_a120_prototype, test_device_echoes_a_message)
{
	uint8_t message[STSAFE_A120_PROTOTYPE_ECHO_LENGTH];
	uint8_t echoed_message[STSAFE_A120_PROTOTYPE_ECHO_LENGTH] = {0};
	int64_t start;

	for (size_t index = 0; index < sizeof(message); index++) {
		message[index] = (uint8_t)(0x30U + index);
	}

	zassert_true(device_is_ready(stsafe_a120_prototype_device));

	start = k_uptime_get();
	zassert_ok(stsafe_a120_echo(stsafe_a120_prototype_device, message, echoed_message,
				    sizeof(message)));
	TC_PRINT("Echo with power-up: %lld ms\n", k_uptime_get() - start);

	zassert_mem_equal(echoed_message, message, sizeof(message));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_serial_number_is_read)
{
	uint8_t serial_number[STSAFE_A120_SERIAL_NUMBER_SIZE] = {0};
	bool all_zero = true;
	bool all_one = true;

	zassert_ok(stsafe_a120_read_serial_number(stsafe_a120_prototype_device, serial_number));

	TC_PRINT("Serial number:");
	for (size_t index = 0; index < sizeof(serial_number); index++) {
		TC_PRINT(" %02x", serial_number[index]);
		all_zero = all_zero && (serial_number[index] == 0x00U);
		all_one = all_one && (serial_number[index] == 0xffU);
	}
	TC_PRINT("\n");

	zassert_false(all_zero || all_one, "blank serial number");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_serial_number_is_that_of_the_device_certificate)
{
	uint8_t start[STSAFE_A120_PROTOTYPE_CERTIFICATE_START] = {0};
	uint8_t serial_number[STSAFE_A120_SERIAL_NUMBER_SIZE] = {0};

	zassert_ok(stsafe_a120_read_zone(stsafe_a120_prototype_device, STSAFE_A120_CERTIFICATE_ZONE,
					 0, start, sizeof(start)));
	zassert_ok(stsafe_a120_read_serial_number(stsafe_a120_prototype_device, serial_number));

	/* X.509 certificate: SEQUENCE with a two-byte length, then the to-be-signed SEQUENCE. */
	zassert_equal(start[0], 0x30);
	zassert_equal(start[1], 0x82);
	zassert_equal(start[4], 0x30);
	/* Serial number: INTEGER of 11 bytes at offset 13, its value at offset 15. */
	zassert_equal(start[13], 0x02, "no INTEGER before the serial number");
	zassert_equal(start[14], STSAFE_A120_SERIAL_NUMBER_SIZE, "serial number of another size");
	zassert_mem_equal(&start[15], serial_number, sizeof(serial_number));
}

ZTEST_SUITE(stsafe_a120_prototype, NULL, NULL, NULL, NULL, NULL);
