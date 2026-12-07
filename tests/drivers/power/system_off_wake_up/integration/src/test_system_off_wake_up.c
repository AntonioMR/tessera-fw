/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the System OFF wake-up driver: the lines of the board on the GPIO emulator
 * (app.overlay), BOOT active low and the GPO of the ST25DV active high.
 *
 * An armed line is a level interrupt at its active level: the tests watch it with a callback on
 * the port, which disables the interrupt of each line that fired (a level interrupt fires again
 * as long as the line stays active). The GPIO emulator also calls the callbacks of a pin when it
 * is configured, which the driver does before it arms the lines: test_arm() forgets those calls.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/system_off_wake_up.h>

#define TEST_WAKE_UP_NODE DT_NODELABEL(system_off_wake_up)

/** Driver instance under test. */
static const struct device *const test_device = DEVICE_DT_GET(TEST_WAKE_UP_NODE);

/** BOOT line, active low. */
static const struct gpio_dt_spec test_boot =
	GPIO_DT_SPEC_GET_BY_IDX(TEST_WAKE_UP_NODE, wake_up_gpios, 0);

/** GPO line of the ST25DV, active high. */
static const struct gpio_dt_spec test_gpo =
	GPIO_DT_SPEC_GET_BY_IDX(TEST_WAKE_UP_NODE, wake_up_gpios, 1);

/** Callback on the port of the lines. */
static struct gpio_callback test_callback;

/** Pins whose interrupt fired since the last reset. */
static gpio_port_pins_t test_fired_pins;

/**
 * @brief Record the lines that fired, and disable their interrupt.
 *
 * @param port GPIO port.
 * @param callback Callback (unused).
 * @param pins Pins that fired.
 */
static void test_on_interrupt(const struct device *port, struct gpio_callback *callback,
			      gpio_port_pins_t pins)
{
	ARG_UNUSED(callback);

	test_fired_pins |= pins;

	for (gpio_pin_t pin = 0; pin < 32; pin++) {
		if ((pins & BIT(pin)) != 0U) {
			(void)gpio_pin_interrupt_configure(port, pin, GPIO_INT_DISABLE);
		}
	}
}

/**
 * @brief Drive a wake-up line.
 *
 * @param line Wake-up line.
 * @param active True to drive it at its active level.
 */
static void test_drive(const struct gpio_dt_spec *line, bool active)
{
	bool active_low = (line->dt_flags & GPIO_ACTIVE_LOW) != 0U;

	zassert_ok(gpio_emul_input_set_dt(line, (active != active_low) ? 1 : 0));
}

/**
 * @brief Arm the lines, then forget the callbacks of their configuration.
 *
 * @return Result of system_off_wake_up_arm().
 */
static int test_arm(void)
{
	int result = system_off_wake_up_arm(test_device);

	test_fired_pins = 0U;

	return result;
}

/**
 * @brief Suite setup: the lines are inputs owned by their devices, as on the board.
 *
 * @return No fixture.
 */
static void *test_setup(void)
{
	zassert_ok(gpio_pin_configure_dt(&test_boot, GPIO_INPUT));
	zassert_ok(gpio_pin_configure_dt(&test_gpo, GPIO_INPUT));

	gpio_init_callback(&test_callback, test_on_interrupt,
			   BIT(test_boot.pin) | BIT(test_gpo.pin));
	zassert_ok(gpio_add_callback(test_boot.port, &test_callback));

	return NULL;
}

/**
 * @brief Before each test: lines inactive and not armed, nothing fired.
 *
 * @param fixture Unused.
 */
static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	zassert_ok(gpio_pin_interrupt_configure_dt(&test_boot, GPIO_INT_DISABLE));
	zassert_ok(gpio_pin_interrupt_configure_dt(&test_gpo, GPIO_INT_DISABLE));
	test_drive(&test_boot, false);
	test_drive(&test_gpo, false);
	test_fired_pins = 0U;
}

ZTEST_SUITE(system_off_wake_up, NULL, test_setup, test_before, NULL, NULL);

ZTEST(system_off_wake_up, test_device_is_ready)
{
	zassert_true(device_is_ready(test_device));
}

/** @verifies FW-10 */
ZTEST(system_off_wake_up, test_armed_lines_fire_at_their_active_level)
{
	zassert_ok(test_arm());
	zassert_equal(test_fired_pins, 0U, "fired while inactive");

	test_drive(&test_boot, true);
	zassert_equal(test_fired_pins, BIT(test_boot.pin), "BOOT pressed (low)");

	test_drive(&test_gpo, true);
	zassert_equal(test_fired_pins, BIT(test_boot.pin) | BIT(test_gpo.pin), "GPO high");
}

ZTEST(system_off_wake_up, test_inactive_levels_do_not_fire)
{
	zassert_ok(test_arm());

	/* Toggle each line to its inactive level again: no interrupt. */
	test_drive(&test_boot, false);
	test_drive(&test_gpo, false);

	zassert_equal(test_fired_pins, 0U);
}

/** @verifies FW-10 */
ZTEST(system_off_wake_up, test_active_line_arms_nothing)
{
	test_drive(&test_boot, true);

	zassert_equal(test_arm(), -EBUSY);

	/* Neither line is armed: the other line becoming active does not fire. */
	test_drive(&test_boot, false);
	test_drive(&test_gpo, true);
	zassert_equal(test_fired_pins, 0U);
}

ZTEST(system_off_wake_up, test_active_second_line_arms_nothing)
{
	test_drive(&test_gpo, true);

	zassert_equal(test_arm(), -EBUSY);

	test_drive(&test_gpo, false);
	test_drive(&test_boot, true);
	zassert_equal(test_fired_pins, 0U);
}

ZTEST(system_off_wake_up, test_lines_are_inputs_after_arming)
{
	gpio_flags_t flags;

	/* A line left disconnected by its owner (a suspended device) is made an input again. */
	zassert_ok(gpio_pin_configure_dt(&test_gpo, GPIO_DISCONNECTED));

	zassert_ok(test_arm());

	zassert_ok(gpio_emul_flags_get(test_gpo.port, test_gpo.pin, &flags));
	zassert_true((flags & GPIO_INPUT) != 0U);
	zassert_ok(gpio_emul_flags_get(test_boot.port, test_boot.pin, &flags));
	zassert_true((flags & GPIO_INPUT) != 0U);
}
