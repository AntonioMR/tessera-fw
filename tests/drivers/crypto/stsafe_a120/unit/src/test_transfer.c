/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the STSAFE-A120 driver: frame transfers.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/ztest.h>

#include <tessera/test/fake_i2c.h>

#include "stsafe_a120_bus.h"
#include "stsafe_a120_test.h"

/** @verifies SW-09 */
ZTEST(stsafe_a120_transfer, test_transfers_are_refused_while_the_device_is_off)
{
	const uint8_t frame[] = {0x00, 0x01};
	uint8_t buffer[2];

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_equal(stsafe_a120_send(stsafe_a120_test_device, frame, sizeof(frame)), -EPERM);
	zassert_equal(stsafe_a120_receive(stsafe_a120_test_device, buffer, sizeof(buffer)), -EPERM);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_equal(stsafe_a120_test_record_count, 0, "the device was powered");
}

ZTEST(stsafe_a120_transfer, test_send_writes_the_frame_to_the_device_address)
{
	const uint8_t frame[] = {0x00, 0x03, 0xa1, 0x5c};

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(stsafe_a120_send(stsafe_a120_test_device, frame, sizeof(frame)));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_equal(fake_i2c_transfer_fake.call_count, 1);
	zassert_equal(stsafe_a120_test_last_message.address, STSAFE_A120_TEST_ADDRESS);
	zassert_equal(stsafe_a120_test_last_message.message_count, 1);
	zassert_equal(stsafe_a120_test_last_message.flags, I2C_MSG_WRITE | I2C_MSG_STOP);
	zassert_equal(stsafe_a120_test_last_message.length, sizeof(frame));
	zassert_mem_equal(stsafe_a120_test_last_message.data, frame, sizeof(frame));
}

ZTEST(stsafe_a120_transfer, test_receive_reads_the_frame_from_the_device)
{
	const uint8_t response[] = {0x00, 0x02, 0x7e, 0x11};
	uint8_t buffer[sizeof(response)] = {0};

	memcpy(stsafe_a120_test_read_data, response, sizeof(response));

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(stsafe_a120_receive(stsafe_a120_test_device, buffer, sizeof(buffer)));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_equal(fake_i2c_transfer_fake.call_count, 1);
	zassert_equal(stsafe_a120_test_last_message.address, STSAFE_A120_TEST_ADDRESS);
	zassert_equal(stsafe_a120_test_last_message.message_count, 1);
	zassert_equal(stsafe_a120_test_last_message.flags, I2C_MSG_READ | I2C_MSG_STOP);
	zassert_equal(stsafe_a120_test_last_message.length, sizeof(buffer));
	zassert_mem_equal(buffer, response, sizeof(response));
}

ZTEST(stsafe_a120_transfer, test_transfer_errors_are_reported)
{
	const uint8_t frame[] = {0x00};
	uint8_t buffer[1];

	/* The device does not acknowledge its address while it processes a command. */
	fake_i2c_transfer_fake.return_val = -EIO;

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(stsafe_a120_send(stsafe_a120_test_device, frame, sizeof(frame)), -EIO);
	zassert_equal(stsafe_a120_receive(stsafe_a120_test_device, buffer, sizeof(buffer)), -EIO);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
}

ZTEST_SUITE(stsafe_a120_transfer, NULL, NULL, stsafe_a120_test_reset, stsafe_a120_test_release,
	    NULL);
