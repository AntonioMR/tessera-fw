/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the power service: the module with the BQ25170 driver, whose status
 * outputs are on the GPIO emulator with the polarity of the board (app.overlay).
 *
 * The suite setup drives the outputs, starts the module and keeps the state that it published at
 * its start: not asserted in the default scenario (the badge boots on battery), power good and
 * charging with CONFIG_POWER_TEST_POWER_GOOD_AT_START (it boots with the cable plugged in). With
 * CONFIG_CHARGER=n the board has no charger for the service: the outputs are not read. The tests
 * report VBUS as the USB transport does, drive the outputs and read power_state_channel.
 * Timings: the Kconfig defaults of the service, sample period 250 ms and settle time 1.5 s.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/module_runtime.h>
#include <tessera/power.h>

#define TEST_CHARGER_NODE DT_NODELABEL(charger)

#define TEST_PERIOD_MS CONFIG_TESSERA_POWER_CHARGER_SAMPLE_PERIOD_MS
#define TEST_SETTLE_MS CONFIG_TESSERA_POWER_CHARGER_SETTLE_MS

/** Half period of the 1 Hz blink of the status output on a fault. */
#define TEST_BLINK_HALF_PERIOD_MS 500

/** Time for the module to handle a VBUS report. */
#define TEST_REPORT_MS 20

/** Time after which a settled charge state is published: the settle time and two samples. */
#define TEST_SETTLED_MS (TEST_SETTLE_MS + 2 * TEST_PERIOD_MS)

MODULE_RUNTIME_DECLARE(power);

/** STAT output of the charger. */
static const struct gpio_dt_spec test_status = GPIO_DT_SPEC_GET(TEST_CHARGER_NODE, stat_gpios);

/** PG output of the charger. */
static const struct gpio_dt_spec test_power_good = GPIO_DT_SPEC_GET(TEST_CHARGER_NODE, pg_gpios);

/** State on power_state_channel right after the start of the module. */
static struct power_state_message test_state_at_start;

/** Charge state published while the outputs settled after the start of the module. */
static enum power_charge_state test_charge_after_start;

/** Publications on power_state_channel since the last reset of the count. */
static atomic_t test_publications;

/**
 * @brief Count each publication on power_state_channel. Runs in the publisher context: the
 * module queue.
 *
 * @param channel power_state_channel.
 */
static void test_on_power_state(const struct zbus_channel *channel)
{
	ARG_UNUSED(channel);

	(void)atomic_inc(&test_publications);
}

ZBUS_LISTENER_DEFINE(test_power_listener, test_on_power_state);
ZBUS_CHAN_ADD_OBS(power_state_channel, test_power_listener, 1);

/**
 * @brief Drive a status output of the emulated charger.
 *
 * @param output Status output.
 * @param asserted True to assert the output (low level, as on the board).
 */
static void test_drive(const struct gpio_dt_spec *output, bool asserted)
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
static void test_set_charger(bool power_good, bool charging)
{
	test_drive(&test_power_good, power_good);
	test_drive(&test_status, charging);
}

/**
 * @brief Read power_state_channel.
 *
 * @return Current state.
 */
static struct power_state_message test_read_state(void)
{
	struct power_state_message state;

	zassert_ok(zbus_chan_read(&power_state_channel, &state, K_MSEC(100)));

	return state;
}

/**
 * @brief Check the state on power_state_channel.
 *
 * @param source Expected power source.
 * @param charge Expected charge state.
 */
static void test_expect_state(enum power_source source, enum power_charge_state charge)
{
	struct power_state_message state = test_read_state();

	zassert_equal(state.source, source, "source %d, expected %d", state.source, source);
	zassert_equal(state.charge, charge, "charge %d, expected %d", state.charge, charge);
}

/**
 * @brief Report VBUS as the USB transport does, and let the module handle it.
 *
 * @param present VBUS is present.
 */
static void test_report_vbus(bool present)
{
	zassert_ok(power_report_vbus(present));
	k_sleep(K_MSEC(TEST_REPORT_MS));
}

/**
 * @brief Suite setup: drive the outputs of the scenario, start the module, keep its first state.
 *
 * @return No fixture.
 */
static void *test_setup(void)
{
	bool at_start = IS_ENABLED(CONFIG_POWER_TEST_POWER_GOOD_AT_START);

	/*
	 * The GPIO emulator sets input pins only. The charger driver configures them, but without
	 * it (CONFIG_CHARGER=n) nothing does.
	 */
	zassert_ok(gpio_pin_configure_dt(&test_status, GPIO_INPUT));
	zassert_ok(gpio_pin_configure_dt(&test_power_good, GPIO_INPUT));

	test_set_charger(at_start, at_start);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(power)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(power), K_SECONDS(1)));

	test_state_at_start = test_read_state();

	k_sleep(K_MSEC(TEST_SETTLED_MS));
	test_charge_after_start = test_read_state().charge;

	return NULL;
}

/**
 * @brief Suite setup before each test: VBUS gone, outputs not asserted, no publication counted.
 *
 * @param fixture Unused.
 */
static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	test_report_vbus(false);
	test_set_charger(false, false);
	test_expect_state(POWER_SOURCE_BATTERY, POWER_CHARGE_STATE_NONE);
	(void)atomic_set(&test_publications, 0);
}

ZTEST_SUITE(power, NULL, test_setup, test_before, NULL, NULL);

ZTEST(power, test_start_without_power_good_is_on_battery)
{
	Z_TEST_SKIP_IFDEF(CONFIG_POWER_TEST_POWER_GOOD_AT_START);

	zassert_equal(test_state_at_start.source, POWER_SOURCE_BATTERY);
	zassert_equal(test_state_at_start.charge, POWER_CHARGE_STATE_NONE);
	zassert_equal(test_charge_after_start, POWER_CHARGE_STATE_NONE, "sampled on battery");
}

/** @verifies FR-12 */
ZTEST(power, test_start_with_power_good_is_on_usb_and_samples_the_charger)
{
	Z_TEST_SKIP_IFNDEF(CONFIG_POWER_TEST_POWER_GOOD_AT_START);

	/* Published by the init, before the application reads the channel. */
	zassert_equal(test_state_at_start.source, POWER_SOURCE_USB);
	zassert_equal(test_state_at_start.charge, POWER_CHARGE_STATE_NONE);
	zassert_equal(test_charge_after_start, POWER_CHARGE_STATE_CHARGING);
}

ZTEST(power, test_vbus_reports_switch_the_power_source)
{
	test_report_vbus(true);
	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_NONE);
	zassert_equal(atomic_get(&test_publications), 1);

	test_report_vbus(false);
	test_expect_state(POWER_SOURCE_BATTERY, POWER_CHARGE_STATE_NONE);
	zassert_equal(atomic_get(&test_publications), 2);
}

ZTEST(power, test_repeated_vbus_report_changes_nothing)
{
	test_report_vbus(true);
	test_report_vbus(true);
	zassert_equal(atomic_get(&test_publications), 1);

	test_report_vbus(false);
	test_report_vbus(false);
	zassert_equal(atomic_get(&test_publications), 2);
}

/** @verifies FR-12 */
ZTEST(power, test_charging_is_published_once_settled)
{
	Z_TEST_SKIP_IFNDEF(CONFIG_CHARGER);

	test_set_charger(true, true);
	test_report_vbus(true);

	k_sleep(K_MSEC(TEST_SETTLE_MS - TEST_PERIOD_MS));
	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_NONE);

	k_sleep(K_MSEC(2 * TEST_PERIOD_MS));
	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_CHARGING);
}

/** @verifies FR-12 */
ZTEST(power, test_end_of_charge_is_published)
{
	Z_TEST_SKIP_IFNDEF(CONFIG_CHARGER);

	test_set_charger(true, true);
	test_report_vbus(true);
	k_sleep(K_MSEC(TEST_SETTLED_MS));
	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_CHARGING);

	test_drive(&test_status, false);
	k_sleep(K_MSEC(TEST_SETTLED_MS));
	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_COMPLETE);
}

/** @verifies FR-12 */
ZTEST(power, test_blinking_status_is_published_as_a_fault)
{
	Z_TEST_SKIP_IFNDEF(CONFIG_CHARGER);

	bool charging = true;

	test_set_charger(true, charging);
	test_report_vbus(true);
	k_sleep(K_MSEC(TEST_SETTLED_MS));

	/* 1 Hz blink for 3 s. */
	for (int half_period = 0; half_period < 6; half_period++) {
		charging = !charging;
		test_drive(&test_status, charging);
		k_sleep(K_MSEC(TEST_BLINK_HALF_PERIOD_MS));
	}

	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_FAULT);
}

ZTEST(power, test_vbus_removed_ends_the_charge)
{
	Z_TEST_SKIP_IFNDEF(CONFIG_CHARGER);

	test_set_charger(true, true);
	test_report_vbus(true);
	k_sleep(K_MSEC(TEST_SETTLED_MS));
	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_CHARGING);

	test_report_vbus(false);
	test_expect_state(POWER_SOURCE_BATTERY, POWER_CHARGE_STATE_NONE);
}

ZTEST(power, test_charger_is_not_sampled_on_battery)
{
	/* The outputs change, but without VBUS nothing reads them. */
	test_set_charger(true, true);
	k_sleep(K_MSEC(TEST_SETTLED_MS));
	test_set_charger(true, false);
	k_sleep(K_MSEC(TEST_SETTLED_MS));

	test_expect_state(POWER_SOURCE_BATTERY, POWER_CHARGE_STATE_NONE);
	zassert_equal(atomic_get(&test_publications), 0);
}

ZTEST(power, test_sampling_stops_when_vbus_goes)
{
	test_report_vbus(true);
	test_report_vbus(false);
	(void)atomic_set(&test_publications, 0);

	test_set_charger(true, true);
	k_sleep(K_MSEC(TEST_SETTLED_MS));

	zassert_equal(atomic_get(&test_publications), 0);
}

ZTEST(power, test_vbus_without_power_good_has_no_charge)
{
	/* VBUS present, but the charger has no good input supply (input overvoltage, or sleep). */
	test_set_charger(false, true);
	test_report_vbus(true);
	k_sleep(K_MSEC(TEST_SETTLED_MS));

	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_NONE);
}

ZTEST(power, test_without_charger_the_power_source_follows_vbus)
{
	Z_TEST_SKIP_IFDEF(CONFIG_CHARGER);

	/* The outputs say charging, but the service has no charger to read. */
	test_set_charger(true, true);
	test_report_vbus(true);
	k_sleep(K_MSEC(TEST_SETTLED_MS));
	test_expect_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_NONE);

	test_report_vbus(false);
	test_expect_state(POWER_SOURCE_BATTERY, POWER_CHARGE_STATE_NONE);
}
