/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Self-test of the fake I2C controller (tests/common/mocks).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/ztest.h>

#include <tessera/test/fake_i2c.h>

#define TARGET_ADDRESS 0x2d

static const struct device *const bus = DEVICE_DT_GET(DT_NODELABEL(fake_i2c));

static const uint8_t register_value[] = {0xa5, 0x5a};

/* Answers every read message with register_value. */
static int transfer_returning_register_value(const struct device *dev, struct i2c_msg *messages,
					     uint8_t message_count, uint16_t address)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(address);

	for (uint8_t index = 0; index < message_count; index++) {
		if ((messages[index].flags & I2C_MSG_RW_MASK) == I2C_MSG_READ) {
			memcpy(messages[index].buf, register_value,
			       MIN(messages[index].len, sizeof(register_value)));
		}
	}

	return 0;
}

ZTEST(fake_i2c_api, test_bus_is_ready)
{
	zassert_true(device_is_ready(bus));
}

ZTEST(fake_i2c_api, test_write_is_recorded_with_target_address)
{
	const uint8_t command[] = {0x01, 0x02};

	zassert_ok(i2c_write(bus, command, sizeof(command), TARGET_ADDRESS));

	zassert_equal(fake_i2c_transfer_fake.call_count, 1);
	zassert_equal(fake_i2c_transfer_fake.arg0_val, bus);
	zassert_equal(fake_i2c_transfer_fake.arg2_val, 1);
	zassert_equal(fake_i2c_transfer_fake.arg3_val, TARGET_ADDRESS);
}

ZTEST(fake_i2c_api, test_custom_fake_supplies_read_data)
{
	const uint8_t register_address = 0x10;
	uint8_t read_buffer[2] = {0};

	fake_i2c_transfer_fake.custom_fake = transfer_returning_register_value;

	zassert_ok(i2c_write_read(bus, TARGET_ADDRESS, &register_address, 1, read_buffer,
				  sizeof(read_buffer)));

	zassert_equal(fake_i2c_transfer_fake.arg2_val, 2);
	zassert_mem_equal(read_buffer, register_value, sizeof(register_value));
}

ZTEST(fake_i2c_api, test_transfer_error_is_returned)
{
	const uint8_t command = 0x01;

	fake_i2c_transfer_fake.return_val = -EIO;

	zassert_equal(i2c_write(bus, &command, 1, TARGET_ADDRESS), -EIO);
}

ZTEST(fake_i2c_api, test_reset_clears_history_and_behaviour)
{
	const uint8_t command = 0x01;

	fake_i2c_transfer_fake.return_val = -EIO;
	(void)i2c_write(bus, &command, 1, TARGET_ADDRESS);

	fake_i2c_reset();

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_ok(i2c_write(bus, &command, 1, TARGET_ADDRESS));
}

ZTEST_SUITE(fake_i2c_api, NULL, NULL, NULL, NULL, NULL);
