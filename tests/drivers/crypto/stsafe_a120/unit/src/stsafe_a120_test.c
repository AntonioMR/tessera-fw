/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the STSAFE-A120 driver: recording fakes. See "stsafe_a120_test.h".
 */

#include <errno.h>
#include <string.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/test/fake_gpio.h>
#include <tessera/test/fake_i2c.h>

#include "stsafe_a120_test.h"

struct stsafe_a120_test_record stsafe_a120_test_records[STSAFE_A120_TEST_RECORDS_MAX];
size_t stsafe_a120_test_record_count;
struct stsafe_a120_test_message stsafe_a120_test_last_message;
uint8_t stsafe_a120_test_read_data[STSAFE_A120_TEST_MESSAGE_SIZE_MAX];

/* Pins whose writes fail. */
static gpio_port_pins_t stsafe_a120_test_failing_pins;

/**
 * @brief Record an event at the current time.
 *
 * @param event Event.
 */
static void stsafe_a120_test_record(enum stsafe_a120_test_event event)
{
	zassert_true(stsafe_a120_test_record_count < STSAFE_A120_TEST_RECORDS_MAX,
		     "too many records");

	stsafe_a120_test_records[stsafe_a120_test_record_count].event = event;
	stsafe_a120_test_records[stsafe_a120_test_record_count].time_us =
		(int64_t)k_ticks_to_us_floor64(k_uptime_ticks());
	stsafe_a120_test_record_count++;
}

/**
 * @brief Record the pin changes of one raw write of the fake GPIO controller.
 *
 * @param pins Pins written.
 * @param high The pins are driven high.
 */
static void stsafe_a120_test_record_pins(gpio_port_pins_t pins, bool high)
{
	if ((pins & BIT(STSAFE_A120_TEST_SUPPLY_PIN)) != 0U) {
		/* Active low: the switch is on when the control is low. */
		stsafe_a120_test_record(high ? STSAFE_A120_TEST_SUPPLY_OFF
					     : STSAFE_A120_TEST_SUPPLY_ON);
	}
	if ((pins & BIT(STSAFE_A120_TEST_RESET_PIN)) != 0U) {
		stsafe_a120_test_record(high ? STSAFE_A120_TEST_RESET_HIGH
					     : STSAFE_A120_TEST_RESET_LOW);
	}
}

/**
 * @brief Custom fake of port_set_bits_raw: record, or fail on a failing pin.
 *
 * @param port Fake GPIO controller.
 * @param pins Pins driven high.
 *
 * @retval 0    Success.
 * @retval -EIO A pin is failing.
 */
static int stsafe_a120_test_set_bits(const struct device *port, gpio_port_pins_t pins)
{
	ARG_UNUSED(port);

	if ((pins & stsafe_a120_test_failing_pins) != 0U) {
		return -EIO;
	}
	stsafe_a120_test_record_pins(pins, true);

	return 0;
}

/**
 * @brief Custom fake of port_clear_bits_raw: record, or fail on a failing pin.
 *
 * @param port Fake GPIO controller.
 * @param pins Pins driven low.
 *
 * @retval 0    Success.
 * @retval -EIO A pin is failing.
 */
static int stsafe_a120_test_clear_bits(const struct device *port, gpio_port_pins_t pins)
{
	ARG_UNUSED(port);

	if ((pins & stsafe_a120_test_failing_pins) != 0U) {
		return -EIO;
	}
	stsafe_a120_test_record_pins(pins, false);

	return 0;
}

/**
 * @brief Custom fake of the I2C transfer: record, keep the first message, answer reads.
 *
 * @param bus Fake I2C controller.
 * @param messages Messages of the transfer.
 * @param message_count Number of messages.
 * @param address Target address.
 *
 * @return fake_i2c_transfer_fake.return_val.
 */
static int stsafe_a120_test_transfer(const struct device *bus, struct i2c_msg *messages,
				     uint8_t message_count, uint16_t address)
{
	struct stsafe_a120_test_message *last = &stsafe_a120_test_last_message;
	size_t length = MIN(messages[0].len, STSAFE_A120_TEST_MESSAGE_SIZE_MAX);

	ARG_UNUSED(bus);

	stsafe_a120_test_record(STSAFE_A120_TEST_I2C_TRANSFER);

	last->address = address;
	last->message_count = message_count;
	last->flags = messages[0].flags;
	last->length = messages[0].len;
	if ((messages[0].flags & I2C_MSG_READ) != 0U) {
		memcpy(messages[0].buf, stsafe_a120_test_read_data, length);
	}
	memcpy(last->data, messages[0].buf, length);

	return fake_i2c_transfer_fake.return_val;
}

void stsafe_a120_test_fail_pin(gpio_pin_t pin)
{
	stsafe_a120_test_failing_pins |= BIT(pin);
}

void stsafe_a120_test_assert_events(const enum stsafe_a120_test_event *expected, size_t count)
{
	zassert_equal(stsafe_a120_test_record_count, count, "%zu events instead of %zu",
		      stsafe_a120_test_record_count, count);

	for (size_t index = 0; index < count; index++) {
		zassert_equal(stsafe_a120_test_records[index].event, expected[index],
			      "event %zu is %d instead of %d", index,
			      stsafe_a120_test_records[index].event, expected[index]);
	}
}

int64_t stsafe_a120_test_interval_us(size_t first, size_t second)
{
	return stsafe_a120_test_records[second].time_us - stsafe_a120_test_records[first].time_us;
}

void stsafe_a120_test_reset(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_test_record_count = 0;
	stsafe_a120_test_failing_pins = 0;
	memset(&stsafe_a120_test_last_message, 0, sizeof(stsafe_a120_test_last_message));
	memset(stsafe_a120_test_read_data, 0, sizeof(stsafe_a120_test_read_data));

	fake_gpio_port_set_bits_raw_fake.custom_fake = stsafe_a120_test_set_bits;
	fake_gpio_port_clear_bits_raw_fake.custom_fake = stsafe_a120_test_clear_bits;
	fake_i2c_transfer_fake.custom_fake = stsafe_a120_test_transfer;
}

void stsafe_a120_test_release(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_test_failing_pins = 0;
	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}
