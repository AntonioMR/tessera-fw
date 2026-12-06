/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the BQ25170 driver: status outputs on the GPIO emulator.
 */

#include <stdbool.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/charger.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/ztest.h>

/** The charger of the test devicetree. */
#define BQ25170_TEST_NODE DT_NODELABEL(charger)

/** Driver instance under test. */
static const struct device *const bq25170_test_device = DEVICE_DT_GET(BQ25170_TEST_NODE);

/** STAT output of the charger. */
static const struct gpio_dt_spec bq25170_test_status =
	GPIO_DT_SPEC_GET(BQ25170_TEST_NODE, stat_gpios);

/** PG output of the charger. */
static const struct gpio_dt_spec bq25170_test_power_good =
	GPIO_DT_SPEC_GET(BQ25170_TEST_NODE, pg_gpios);

/**
 * @brief Drive a status output of the emulated charger.
 *
 * @param output Status output.
 * @param asserted True to assert the output (low level on the board, which is active low).
 */
static void bq25170_test_drive(const struct gpio_dt_spec *output, bool asserted)
{
	bool active_low = (output->dt_flags & GPIO_ACTIVE_LOW) != 0U;

	zassert_ok(gpio_emul_input_set_dt(output, (asserted != active_low) ? 1 : 0));
}

/**
 * @brief Drive both status outputs of the emulated charger.
 *
 * @param power_good True to assert PG.
 * @param charging True to assert STAT.
 */
static void bq25170_test_set_outputs(bool power_good, bool charging)
{
	bq25170_test_drive(&bq25170_test_power_good, power_good);
	bq25170_test_drive(&bq25170_test_status, charging);
}

/**
 * @brief Read the online property and check it.
 *
 * @param expected Expected value.
 */
static void bq25170_test_expect_online(enum charger_online expected)
{
	union charger_propval value;

	zassert_ok(charger_get_prop(bq25170_test_device, CHARGER_PROP_ONLINE, &value));
	zassert_equal(value.online, expected, "online %d, expected %d", value.online, expected);
}

/**
 * @brief Read the status property and check it.
 *
 * @param expected Expected value.
 */
static void bq25170_test_expect_status(enum charger_status expected)
{
	union charger_propval value;

	zassert_ok(charger_get_prop(bq25170_test_device, CHARGER_PROP_STATUS, &value));
	zassert_equal(value.status, expected, "status %d, expected %d", value.status, expected);
}

/**
 * @brief Check that a status output is an input without an internal pull.
 *
 * @param output Status output.
 */
static void bq25170_test_expect_input_without_pull(const struct gpio_dt_spec *output)
{
	gpio_flags_t flags;

	zassert_ok(gpio_emul_flags_get(output->port, output->pin, &flags));
	zassert_true((flags & GPIO_INPUT) != 0U, "pin %u is not an input", output->pin);
	zassert_equal(flags & GPIO_OUTPUT, 0U, "pin %u is an output", output->pin);
	zassert_equal(flags & (GPIO_PULL_UP | GPIO_PULL_DOWN), 0U, "pin %u has a pull",
		      output->pin);
}

ZTEST(bq25170, test_device_is_ready)
{
	zassert_true(device_is_ready(bq25170_test_device));
}

ZTEST(bq25170, test_outputs_are_inputs_without_internal_pull)
{
	bq25170_test_expect_input_without_pull(&bq25170_test_status);
	bq25170_test_expect_input_without_pull(&bq25170_test_power_good);
}

ZTEST(bq25170, test_without_power_good_the_charger_is_offline)
{
	bq25170_test_set_outputs(false, false);

	bq25170_test_expect_online(CHARGER_ONLINE_OFFLINE);
	bq25170_test_expect_status(CHARGER_STATUS_DISCHARGING);
}

ZTEST(bq25170, test_without_power_good_stat_is_ignored)
{
	bq25170_test_set_outputs(false, true);

	bq25170_test_expect_online(CHARGER_ONLINE_OFFLINE);
	bq25170_test_expect_status(CHARGER_STATUS_DISCHARGING);
}

/** @verifies FR-12 */
ZTEST(bq25170, test_stat_asserted_reports_charging)
{
	bq25170_test_set_outputs(true, true);

	bq25170_test_expect_online(CHARGER_ONLINE_FIXED);
	bq25170_test_expect_status(CHARGER_STATUS_CHARGING);
}

/** @verifies FR-12 */
ZTEST(bq25170, test_stat_released_reports_full)
{
	bq25170_test_set_outputs(true, false);

	bq25170_test_expect_online(CHARGER_ONLINE_FIXED);
	bq25170_test_expect_status(CHARGER_STATUS_FULL);
}

ZTEST(bq25170, test_each_reading_follows_the_outputs)
{
	/* A blinking STAT (fault) gives alternate readings: the driver latches nothing. */
	bq25170_test_set_outputs(true, true);
	bq25170_test_expect_status(CHARGER_STATUS_CHARGING);

	bq25170_test_drive(&bq25170_test_status, false);
	bq25170_test_expect_status(CHARGER_STATUS_FULL);

	bq25170_test_drive(&bq25170_test_status, true);
	bq25170_test_expect_status(CHARGER_STATUS_CHARGING);

	bq25170_test_drive(&bq25170_test_power_good, false);
	bq25170_test_expect_status(CHARGER_STATUS_DISCHARGING);
}

ZTEST(bq25170, test_other_properties_are_not_supported)
{
	union charger_propval value;

	zassert_equal(charger_get_prop(bq25170_test_device, CHARGER_PROP_HEALTH, &value), -ENOTSUP);
	zassert_equal(charger_get_prop(bq25170_test_device, CHARGER_PROP_PRESENT, &value),
		      -ENOTSUP);
}

ZTEST(bq25170, test_the_charge_cannot_be_controlled)
{
	union charger_propval value = {.status = CHARGER_STATUS_NOT_CHARGING};

	zassert_equal(charger_set_prop(bq25170_test_device, CHARGER_PROP_STATUS, &value), -ENOTSUP);
	zassert_equal(charger_charge_enable(bq25170_test_device, false), -ENOTSUP);
	zassert_equal(charger_charge_enable(bq25170_test_device, true), -ENOTSUP);
}

ZTEST_SUITE(bq25170, NULL, NULL, NULL, NULL, NULL);
