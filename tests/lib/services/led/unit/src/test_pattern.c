/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the LED service: patterns of LED-2 and their timing.
 *
 * The expected steps are the timings of the LED indication scheme (docs/led_indication_scheme.md),
 * written out here rather than taken from the constants of the module.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "led_pattern.h"

#define TEST_START_MS 10000

/** Most steps of an expected pattern without an error code. */
#define TEST_STEPS_MAX 10

/** Error codes of the application: 1 to 9. */
#define TEST_ERROR_CODE_MAX 9

/** Expected steps of a pattern. */
struct test_expected_pattern {
	enum led_pattern_identifier identifier;
	bool repeats;
	size_t step_count;
	struct led_pattern_step steps[TEST_STEPS_MAX];
};

/** Expected steps of every pattern but the error-code pattern. */
static const struct test_expected_pattern test_expected_patterns[] = {
	{LED_PATTERN_OFF, true, 1, {{false, 0}}},
	{LED_PATTERN_BOOTLOADER, true, 2, {{true, 500}, {false, 1500}}},
	{LED_PATTERN_ACCEPTED, false, 1, {{true, 500}}},
	{LED_PATTERN_REFUSED, false, 4, {{true, 100}, {false, 100}, {true, 100}, {false, 100}}},
	{LED_PATTERN_BUTTON_HELD_OFF, true, 1, {{false, 0}}},
	{LED_PATTERN_BUTTON_HELD_ON, true, 1, {{true, 0}}},
	{LED_PATTERN_WAITING_FOR_CONFIRMATION, true, 2, {{true, 100}, {false, 400}}},
	{LED_PATTERN_CRYPTO_OPERATION, true, 2, {{true, 200}, {false, 200}}},
	{LED_PATTERN_CHARGING, true, 2, {{true, 1000}, {false, 1000}}},
	{LED_PATTERN_CHARGE_COMPLETE, true, 1, {{true, 0}}},
	{LED_PATTERN_CHARGER_FAULT, true, 2, {{true, 500}, {false, 500}}},
	{LED_PATTERN_APPLICATION_START,
	 false,
	 6,
	 {{true, 50}, {false, 200}, {true, 50}, {false, 200}, {true, 50}, {false, 200}}},
	{LED_PATTERN_NFC_EVENT,
	 false,
	 10,
	 {{true, 50},
	  {false, 50},
	  {true, 50},
	  {false, 50},
	  {true, 50},
	  {false, 50},
	  {true, 50},
	  {false, 50},
	  {true, 50},
	  {false, 50}}},
	{LED_PATTERN_BLE_CONNECTED, true, 4, {{true, 20}, {false, 200}, {true, 20}, {false, 1760}}},
	{LED_PATTERN_BLE_ADVERTISING, true, 2, {{true, 20}, {false, 1980}}},
};

/**
 * @brief Check the level and the next step of a pattern at a time.
 *
 * @param pattern Pattern.
 * @param start_ms Start of the pattern.
 * @param now_ms Time.
 * @param on Expected level.
 * @param next_step_ms Expected start of the next step.
 */
static void test_assert_position(struct led_pattern pattern, int64_t start_ms, int64_t now_ms,
				 bool on, int64_t next_step_ms)
{
	struct led_pattern_position position;

	led_pattern_position_get(pattern, start_ms, now_ms, &position);
	zassert_equal(position.on, on, "%s at +%lld: level %d",
		      led_pattern_name(pattern.identifier), (long long)(now_ms - start_ms),
		      position.on);
	zassert_equal(position.next_step_ms, next_step_ms, "%s at +%lld: next step %lld",
		      led_pattern_name(pattern.identifier), (long long)(now_ms - start_ms),
		      (long long)position.next_step_ms);
	zassert_false(position.ended);
}

/** @verifies FR-07 */
ZTEST(led_pattern, test_every_pattern_has_the_steps_of_the_scheme)
{
	zassert_equal(ARRAY_SIZE(test_expected_patterns), LED_PATTERN_COUNT - 1,
		      "every pattern but the error-code pattern is listed");

	for (size_t pattern_index = 0; pattern_index < ARRAY_SIZE(test_expected_patterns);
	     pattern_index++) {
		const struct test_expected_pattern *expected =
			&test_expected_patterns[pattern_index];
		const struct led_pattern pattern = led_pattern_make(expected->identifier);
		uint32_t duration_ms = 0U;

		zassert_equal(led_pattern_step_count(pattern), expected->step_count, "%s",
			      led_pattern_name(expected->identifier));
		zassert_equal(led_pattern_repeats(pattern), expected->repeats, "%s",
			      led_pattern_name(expected->identifier));

		for (size_t index = 0; index < expected->step_count; index++) {
			const struct led_pattern_step step = led_pattern_step_get(pattern, index);

			zassert_equal(step.on, expected->steps[index].on, "%s step %zu",
				      led_pattern_name(expected->identifier), index);
			zassert_equal(step.duration_ms, expected->steps[index].duration_ms,
				      "%s step %zu", led_pattern_name(expected->identifier), index);
			duration_ms += expected->steps[index].duration_ms;
		}

		zassert_equal(led_pattern_duration_ms(pattern), duration_ms, "%s",
			      led_pattern_name(expected->identifier));
	}
}

/** @verifies FW-08 */
ZTEST(led_pattern, test_error_pattern_shows_the_burst_then_the_code)
{
	for (uint8_t error_code = 1U; error_code <= TEST_ERROR_CODE_MAX; error_code++) {
		const struct led_pattern pattern = led_pattern_make_error(error_code);
		const size_t step_count = 20U + 1U + (2U * error_code) + 1U;
		size_t index = 0U;
		struct led_pattern_step step;

		zassert_equal(led_pattern_step_count(pattern), step_count, "N=%u", error_code);
		zassert_true(led_pattern_repeats(pattern));
		zassert_equal(led_pattern_duration_ms(pattern), 5000U + (600U * error_code), "N=%u",
			      error_code);

		/* Burst: 100 ms on, 100 ms off, for 2 s. */
		for (; index < 20U; index++) {
			step = led_pattern_step_get(pattern, index);
			zassert_equal(step.on, (index % 2U) == 0U, "N=%u step %zu", error_code,
				      index);
			zassert_equal(step.duration_ms, 100U, "N=%u step %zu", error_code, index);
		}

		/* Pause of 1 s. */
		step = led_pattern_step_get(pattern, index++);
		zassert_false(step.on);
		zassert_equal(step.duration_ms, 1000U);

		/* N blinks of 300 ms on, 300 ms off. */
		for (uint8_t blink = 0U; blink < error_code; blink++) {
			step = led_pattern_step_get(pattern, index++);
			zassert_true(step.on, "N=%u blink %u", error_code, blink);
			zassert_equal(step.duration_ms, 300U);
			step = led_pattern_step_get(pattern, index++);
			zassert_false(step.on, "N=%u blink %u", error_code, blink);
			zassert_equal(step.duration_ms, 300U);
		}

		/* Pause of 2 s before the pattern repeats. */
		step = led_pattern_step_get(pattern, index++);
		zassert_false(step.on);
		zassert_equal(step.duration_ms, 2000U);
		zassert_equal(index, step_count);
	}
}

ZTEST(led_pattern, test_patterns_with_another_error_code_differ)
{
	zassert_true(led_pattern_equal(led_pattern_make_error(5U), led_pattern_make_error(5U)));
	zassert_false(led_pattern_equal(led_pattern_make_error(5U), led_pattern_make_error(3U)));
	zassert_false(led_pattern_equal(led_pattern_make(LED_PATTERN_CHARGING),
					led_pattern_make(LED_PATTERN_CHARGER_FAULT)));
	zassert_equal(led_pattern_make(LED_PATTERN_CHARGING).error_code, 0U);
}

ZTEST(led_pattern, test_steady_pattern_holds_its_level)
{
	const struct led_pattern pattern = led_pattern_make(LED_PATTERN_CHARGE_COMPLETE);

	zassert_equal(led_pattern_duration_ms(pattern), 0U);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS, true, LED_PATTERN_NO_NEXT_STEP);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 100000, true,
			     LED_PATTERN_NO_NEXT_STEP);
	test_assert_position(led_pattern_make(LED_PATTERN_OFF), TEST_START_MS, TEST_START_MS, false,
			     LED_PATTERN_NO_NEXT_STEP);
}

ZTEST(led_pattern, test_step_boundaries_start_the_next_step)
{
	const struct led_pattern pattern = led_pattern_make(LED_PATTERN_WAITING_FOR_CONFIRMATION);

	test_assert_position(pattern, TEST_START_MS, TEST_START_MS, true, TEST_START_MS + 100);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 99, true, TEST_START_MS + 100);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 100, false,
			     TEST_START_MS + 500);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 499, false,
			     TEST_START_MS + 500);
}

ZTEST(led_pattern, test_repeated_pattern_wraps_without_drift)
{
	const struct led_pattern pattern = led_pattern_make(LED_PATTERN_BLE_CONNECTED);

	/* Cycle 1000: the steps are where they were in the first cycle, 2000 ms later each. */
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 2000000, true,
			     TEST_START_MS + 2000020);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 2000020, false,
			     TEST_START_MS + 2000220);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 2000230, true,
			     TEST_START_MS + 2000240);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 2001999, false,
			     TEST_START_MS + 2002000);
}

ZTEST(led_pattern, test_error_pattern_repeats_after_its_last_pause)
{
	const struct led_pattern pattern = led_pattern_make_error(2U);

	/* 2 s burst, 1 s pause, 2 x 600 ms, 2 s pause: a cycle of 6200 ms. */
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 2000, false,
			     TEST_START_MS + 3000);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 3000, true,
			     TEST_START_MS + 3300);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 4200, false,
			     TEST_START_MS + 6200);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 6200, true,
			     TEST_START_MS + 6300);
}

ZTEST(led_pattern, test_one_shot_ends_off)
{
	const struct led_pattern pattern = led_pattern_make(LED_PATTERN_APPLICATION_START);
	struct led_pattern_position position;

	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 500, true,
			     TEST_START_MS + 550);
	test_assert_position(pattern, TEST_START_MS, TEST_START_MS + 749, false,
			     TEST_START_MS + 750);

	led_pattern_position_get(pattern, TEST_START_MS, TEST_START_MS + 750, &position);
	zassert_false(position.on);
	zassert_true(position.ended);
	zassert_equal(position.next_step_ms, LED_PATTERN_NO_NEXT_STEP);
}

ZTEST(led_pattern, test_time_before_the_start_counts_as_the_start)
{
	test_assert_position(led_pattern_make(LED_PATTERN_CHARGING), TEST_START_MS,
			     TEST_START_MS - 5, true, TEST_START_MS + 1000);
}

ZTEST(led_pattern, test_every_pattern_has_a_name)
{
	for (int identifier = 0; identifier < LED_PATTERN_COUNT; identifier++) {
		const char *name = led_pattern_name((enum led_pattern_identifier)identifier);

		zassert_not_null(name);
		zassert_not_equal(strcmp(name, "unknown"), 0, "pattern %d", identifier);
	}

	zassert_str_equal(led_pattern_name(LED_PATTERN_COUNT), "unknown");
}

ZTEST_SUITE(led_pattern, NULL, NULL, NULL, NULL, NULL);
