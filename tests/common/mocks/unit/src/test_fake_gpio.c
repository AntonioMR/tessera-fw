/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Self-test of the fake GPIO controller (tests/common/mocks).
 */

#include <errno.h>

#include <zephyr/drivers/gpio.h>
#include <zephyr/ztest.h>

#include <tessera/test/fake_gpio.h>

#define USER_NODE DT_PATH(zephyr_user)

static const struct gpio_dt_spec active_high_pin = GPIO_DT_SPEC_GET(USER_NODE, active_high_gpios);
static const struct gpio_dt_spec active_low_pin = GPIO_DT_SPEC_GET(USER_NODE, active_low_gpios);

ZTEST(fake_gpio_api, test_controller_is_ready)
{
	zassert_true(gpio_is_ready_dt(&active_high_pin));
}

ZTEST(fake_gpio_api, test_pin_reads_input_level)
{
	fake_gpio_set_input(active_high_pin.port, BIT(3));
	zassert_equal(gpio_pin_get_dt(&active_high_pin), 1);

	fake_gpio_set_input(active_high_pin.port, 0);
	zassert_equal(gpio_pin_get_dt(&active_high_pin), 0);
}

ZTEST(fake_gpio_api, test_active_low_pin_reads_inverted_level)
{
	zassert_ok(gpio_pin_configure_dt(&active_low_pin, GPIO_INPUT));

	fake_gpio_set_input(active_low_pin.port, BIT(5));
	zassert_equal(gpio_pin_get_dt(&active_low_pin), 0);

	fake_gpio_set_input(active_low_pin.port, 0);
	zassert_equal(gpio_pin_get_dt(&active_low_pin), 1);
}

ZTEST(fake_gpio_api, test_read_error_is_returned)
{
	fake_gpio_port_get_raw_fake.return_val = -EIO;

	zassert_equal(gpio_pin_get_dt(&active_high_pin), -EIO);
}

ZTEST(fake_gpio_api, test_pin_configuration_is_recorded)
{
	zassert_ok(gpio_pin_configure_dt(&active_high_pin, GPIO_INPUT));

	zassert_equal(fake_gpio_pin_configure_fake.call_count, 1);
	zassert_equal(fake_gpio_pin_configure_fake.arg0_val, active_high_pin.port);
	zassert_equal(fake_gpio_pin_configure_fake.arg1_val, 3);
	zassert_true(fake_gpio_pin_configure_fake.arg2_val & GPIO_INPUT);
}

ZTEST(fake_gpio_api, test_configuration_error_is_returned)
{
	fake_gpio_pin_configure_fake.return_val = -ENOTSUP;

	zassert_equal(gpio_pin_configure_dt(&active_high_pin, GPIO_INPUT), -ENOTSUP);
}

ZTEST(fake_gpio_api, test_output_levels_are_recorded)
{
	zassert_ok(gpio_pin_set_dt(&active_high_pin, 1));
	zassert_equal(fake_gpio_port_set_bits_raw_fake.call_count, 1);
	zassert_equal(fake_gpio_port_set_bits_raw_fake.arg1_val, BIT(3));

	zassert_ok(gpio_pin_set_dt(&active_high_pin, 0));
	zassert_equal(fake_gpio_port_clear_bits_raw_fake.call_count, 1);
	zassert_equal(fake_gpio_port_clear_bits_raw_fake.arg1_val, BIT(3));
}

ZTEST(fake_gpio_api, test_reset_clears_history_and_input)
{
	fake_gpio_set_input(active_high_pin.port, BIT(3));
	fake_gpio_port_get_raw_fake.return_val = -EIO;
	(void)gpio_pin_get_dt(&active_high_pin);

	fake_gpio_reset();

	zassert_equal(fake_gpio_port_get_raw_fake.call_count, 0);
	zassert_equal(gpio_pin_get_dt(&active_high_pin), 0);
}

ZTEST_SUITE(fake_gpio_api, NULL, NULL, NULL, NULL, NULL);
