/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the version module: hardware-revision straps and the revision of the last read.
 *
 * The straps are on the fake GPIO controller, at the board pins: HW_VER_0 = 29,
 * HW_VER_1 = 28, HW_VER_2 = 30. The image is built for revision 0.
 */

#include <errno.h>

#include <zephyr/drivers/gpio.h>
#include <zephyr/ztest.h>

#include <tessera/test/fake_gpio.h>
#include <tessera/version.h>

#define HW_VER_0_PIN 29
#define HW_VER_1_PIN 28
#define HW_VER_2_PIN 30

static const struct device *const strap_port = DEVICE_DT_GET(DT_NODELABEL(fake_gpio));

ZTEST(version_hardware_revision, test_all_straps_low_read_as_revision_zero)
{
	uint8_t revision = 0xff;

	zassert_ok(version_hardware_revision_read(&revision));
	zassert_equal(revision, 0);
}

ZTEST(version_hardware_revision, test_each_strap_sets_its_revision_bit)
{
	const struct {
		uint32_t pin;
		uint8_t revision;
	} cases[] = {
		{HW_VER_0_PIN, BIT(0)},
		{HW_VER_1_PIN, BIT(1)},
		{HW_VER_2_PIN, BIT(2)},
	};

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		uint8_t revision;

		fake_gpio_set_input(strap_port, BIT(cases[index].pin));

		zassert_ok(version_hardware_revision_read(&revision));
		zassert_equal(revision, cases[index].revision, "pin %u", cases[index].pin);
	}
}

ZTEST(version_hardware_revision, test_all_straps_high_read_as_revision_seven)
{
	uint8_t revision;

	fake_gpio_set_input(strap_port, BIT(HW_VER_0_PIN) | BIT(HW_VER_1_PIN) | BIT(HW_VER_2_PIN));

	zassert_ok(version_hardware_revision_read(&revision));
	zassert_equal(revision, 7);
}

/**
 * @brief Check that a configuration call disconnected a strap pin.
 *
 * @param call Index of the call of the pin configuration fake.
 * @param pin Expected pin.
 */
static void test_expect_disconnected(size_t call, gpio_pin_t pin)
{
	zassert_equal(fake_gpio_pin_configure_fake.arg1_history[call], pin, "call %zu", call);
	zassert_equal(fake_gpio_pin_configure_fake.arg2_history[call] & (GPIO_INPUT | GPIO_OUTPUT),
		      0, "call %zu: pin %u not disconnected", call, pin);
}

ZTEST(version_hardware_revision, test_straps_are_inputs_only_while_read)
{
	const gpio_pin_t expected_pins[] = {HW_VER_0_PIN, HW_VER_1_PIN, HW_VER_2_PIN};
	const size_t count = ARRAY_SIZE(expected_pins);
	uint8_t revision;

	zassert_ok(version_hardware_revision_read(&revision));

	/* Each strap an input for the read, then each disconnected. */
	zassert_equal(fake_gpio_pin_configure_fake.call_count, 2 * count);
	for (size_t index = 0; index < count; index++) {
		zassert_equal(fake_gpio_pin_configure_fake.arg1_history[index],
			      expected_pins[index]);
		zassert_true(fake_gpio_pin_configure_fake.arg2_history[index] & GPIO_INPUT);
		test_expect_disconnected(count + index, expected_pins[index]);
	}
}

ZTEST(version_hardware_revision, test_straps_are_disconnected_after_a_read_error)
{
	const gpio_pin_t expected_pins[] = {HW_VER_0_PIN, HW_VER_1_PIN, HW_VER_2_PIN};
	uint8_t revision;

	fake_gpio_port_get_raw_fake.return_val = -EIO;

	zassert_equal(version_hardware_revision_read(&revision), -EIO);

	/* HW_VER_0 an input, its read failed, then every strap disconnected. */
	zassert_equal(fake_gpio_pin_configure_fake.call_count, 1 + ARRAY_SIZE(expected_pins));
	for (size_t index = 0; index < ARRAY_SIZE(expected_pins); index++) {
		test_expect_disconnected(1 + index, expected_pins[index]);
	}
}

ZTEST(version_hardware_revision, test_read_error_is_reported)
{
	uint8_t revision = 0xff;

	fake_gpio_port_get_raw_fake.return_val = -EIO;

	zassert_equal(version_hardware_revision_read(&revision), -EIO);
	zassert_equal(revision, 0xff, "revision must not change on error");
}

ZTEST(version_hardware_revision, test_configuration_error_is_reported)
{
	uint8_t revision = 0xff;

	fake_gpio_pin_configure_fake.return_val = -ENOTSUP;

	zassert_equal(version_hardware_revision_read(&revision), -ENOTSUP);
	zassert_equal(revision, 0xff, "revision must not change on error");
}

/** @verifies FW-14 */
ZTEST(version_hardware_revision, test_check_passes_on_matching_revision)
{
	zassert_ok(version_hardware_revision_check());
}

/** @verifies FW-14 */
ZTEST(version_hardware_revision, test_check_fails_on_mismatching_revision)
{
	fake_gpio_set_input(strap_port, BIT(HW_VER_0_PIN));

	zassert_equal(version_hardware_revision_check(), -ENOTSUP);
}

/** @verifies FW-14 */
ZTEST(version_hardware_revision, test_check_fails_when_straps_cannot_be_read)
{
	fake_gpio_port_get_raw_fake.return_val = -EIO;

	zassert_equal(version_hardware_revision_check(), -EIO);
}

ZTEST(version_hardware_revision, test_revision_of_the_last_read_is_kept)
{
	uint8_t revision;

	fake_gpio_set_input(strap_port, BIT(HW_VER_0_PIN) | BIT(HW_VER_2_PIN));
	zassert_ok(version_hardware_revision_read(&revision));

	zassert_ok(version_hardware_revision_get(&revision));
	zassert_equal(revision, 5);

	fake_gpio_set_input(strap_port, 0);
	fake_gpio_port_get_raw_fake.return_val = -EIO;
	zassert_equal(version_hardware_revision_read(&revision), -EIO);

	zassert_ok(version_hardware_revision_get(&revision));
	zassert_equal(revision, 5, "a failed read keeps the revision of the last read");
}

ZTEST_SUITE(version_hardware_revision, NULL, NULL, NULL, NULL, NULL);
