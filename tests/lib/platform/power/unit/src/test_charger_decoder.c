/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the power service: charge state decoder.
 *
 * The tests pass samples of the charger outputs as the module does, every TEST_PERIOD_MS, or at
 * chosen times for the edges of the rules. The settle time is the default of the service.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/ztest.h>

#include <tessera/power.h>

#include "power_charger_decoder.h"

/** Settle time: the default of CONFIG_TESSERA_POWER_CHARGER_SETTLE_MS. */
#define TEST_SETTLE_MS            1500
/** Sample period: the default of CONFIG_TESSERA_POWER_CHARGER_SAMPLE_PERIOD_MS. */
#define TEST_PERIOD_MS            250
/** Half period of the 1 Hz blink of the status output on a fault. */
#define TEST_BLINK_HALF_PERIOD_MS 500
/** Time of the first sample. */
#define TEST_START_MS             10000

/** Decoder under test. */
static struct power_charger_decoder test_decoder;

/** Time of the next sample. */
static int64_t test_time_ms;

/**
 * @brief Pass one sample at the current time, then advance the time by one period.
 *
 * @param power_good The power good output is asserted.
 * @param charging The status output is asserted.
 *
 * @return Charge state after the sample.
 */
static enum power_charge_state test_sample(bool power_good, bool charging)
{
	enum power_charge_state charge =
		power_charger_decoder_sample(&test_decoder, test_time_ms, power_good, charging);

	test_time_ms += TEST_PERIOD_MS;

	return charge;
}

/**
 * @brief Pass samples with steady outputs for a duration, and check the charge state after each.
 *
 * @param duration_ms Duration of the samples, from the current time.
 * @param power_good The power good output is asserted.
 * @param charging The status output is asserted.
 * @param expected Expected charge state after every sample.
 */
static void test_hold(int64_t duration_ms, bool power_good, bool charging,
		      enum power_charge_state expected)
{
	const int64_t end_ms = test_time_ms + duration_ms;

	while (test_time_ms < end_ms) {
		int64_t time_ms = test_time_ms;
		enum power_charge_state charge = test_sample(power_good, charging);

		zassert_equal(charge, expected, "charge %d at %lld ms, expected %d", charge,
			      (long long)(time_ms - TEST_START_MS), expected);
	}
}

/**
 * @brief Bring the decoder to a settled charge state with a good input supply.
 *
 * @param charging The status output is asserted.
 */
static void test_settle(bool charging)
{
	test_hold(TEST_SETTLE_MS, true, charging, POWER_CHARGE_STATE_NONE);
	zassert_equal(test_sample(true, charging),
		      charging ? POWER_CHARGE_STATE_CHARGING : POWER_CHARGE_STATE_COMPLETE);
}

/**
 * @brief Suite setup before each test: a new decoder, at the start time.
 *
 * @param fixture Unused.
 */
static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	power_charger_decoder_init(&test_decoder, TEST_SETTLE_MS);
	test_time_ms = TEST_START_MS;
}

ZTEST_SUITE(power_charger_decoder, NULL, NULL, test_before, NULL, NULL);

ZTEST(power_charger_decoder, test_without_power_good_there_is_no_charge)
{
	test_hold(5 * TEST_SETTLE_MS, false, false, POWER_CHARGE_STATE_NONE);
	test_hold(5 * TEST_SETTLE_MS, false, true, POWER_CHARGE_STATE_NONE);
}

/** @verifies FR-12 */
ZTEST(power_charger_decoder, test_charging_applies_after_the_settle_time)
{
	/* Samples up to the settle time keep the charge state none: the edge is inclusive. */
	test_hold(TEST_SETTLE_MS, true, true, POWER_CHARGE_STATE_NONE);
	zassert_equal(test_sample(true, true), POWER_CHARGE_STATE_CHARGING);
	test_hold(5 * TEST_SETTLE_MS, true, true, POWER_CHARGE_STATE_CHARGING);
}

/** @verifies FR-12 */
ZTEST(power_charger_decoder, test_complete_applies_after_the_settle_time)
{
	test_hold(TEST_SETTLE_MS, true, false, POWER_CHARGE_STATE_NONE);
	zassert_equal(test_sample(true, false), POWER_CHARGE_STATE_COMPLETE);
}

/** @verifies FR-12 */
ZTEST(power_charger_decoder, test_end_of_charge_applies_after_the_settle_time)
{
	test_settle(true);

	test_hold(TEST_SETTLE_MS, true, false, POWER_CHARGE_STATE_CHARGING);
	zassert_equal(test_sample(true, false), POWER_CHARGE_STATE_COMPLETE);
}

ZTEST(power_charger_decoder, test_recharge_applies_after_the_settle_time)
{
	test_settle(false);

	test_hold(TEST_SETTLE_MS, true, true, POWER_CHARGE_STATE_COMPLETE);
	zassert_equal(test_sample(true, true), POWER_CHARGE_STATE_CHARGING);
}

/** @verifies FR-12 */
ZTEST(power_charger_decoder, test_blinking_status_is_a_fault)
{
	bool charging = true;

	test_settle(true);

	/* 1 Hz blink: the third change, 1 s after the first, is a fault. */
	charging = false;
	test_hold(TEST_BLINK_HALF_PERIOD_MS, true, charging, POWER_CHARGE_STATE_CHARGING);
	charging = true;
	test_hold(TEST_BLINK_HALF_PERIOD_MS, true, charging, POWER_CHARGE_STATE_CHARGING);
	charging = false;
	zassert_equal(test_sample(true, charging), POWER_CHARGE_STATE_FAULT);

	/* The fault lasts while the output blinks. */
	for (int half_period = 0; half_period < 10; half_period++) {
		test_hold(TEST_BLINK_HALF_PERIOD_MS - TEST_PERIOD_MS, true, charging,
			  POWER_CHARGE_STATE_FAULT);
		charging = !charging;
		test_hold(TEST_PERIOD_MS, true, charging, POWER_CHARGE_STATE_FAULT);
	}
}

ZTEST(power_charger_decoder, test_fault_ends_when_the_status_settles)
{
	bool charging = true;

	test_settle(true);
	for (int change = 0; change < 3; change++) {
		charging = !charging;
		test_hold(TEST_BLINK_HALF_PERIOD_MS, true, charging,
			  (change < 2) ? POWER_CHARGE_STATE_CHARGING : POWER_CHARGE_STATE_FAULT);
	}

	/* The output stops blinking, not asserted: complete once settled. */
	test_hold(TEST_SETTLE_MS - TEST_BLINK_HALF_PERIOD_MS, true, charging,
		  POWER_CHARGE_STATE_FAULT);
	zassert_equal(test_sample(true, charging), POWER_CHARGE_STATE_COMPLETE);
}

ZTEST(power_charger_decoder, test_blinking_from_power_up_is_a_fault)
{
	bool charging = false;

	/* Power good with the output already blinking: no state settles, then the fault. */
	test_hold(TEST_BLINK_HALF_PERIOD_MS, true, charging, POWER_CHARGE_STATE_NONE);
	charging = true;
	test_hold(TEST_BLINK_HALF_PERIOD_MS, true, charging, POWER_CHARGE_STATE_NONE);
	charging = false;
	test_hold(TEST_BLINK_HALF_PERIOD_MS, true, charging, POWER_CHARGE_STATE_NONE);
	charging = true;
	zassert_equal(test_sample(true, charging), POWER_CHARGE_STATE_FAULT);
}

ZTEST(power_charger_decoder, test_short_charge_is_not_a_fault)
{
	/* A charge that starts and ends at once: two changes of the status output. */
	test_hold(TEST_PERIOD_MS, true, false, POWER_CHARGE_STATE_NONE);
	test_hold(TEST_BLINK_HALF_PERIOD_MS, true, true, POWER_CHARGE_STATE_NONE);
	test_hold(TEST_SETTLE_MS, true, false, POWER_CHARGE_STATE_NONE);
	zassert_equal(test_sample(true, false), POWER_CHARGE_STATE_COMPLETE);
}

ZTEST(power_charger_decoder, test_three_changes_within_the_settle_time_are_a_fault)
{
	const int64_t start_ms = TEST_START_MS;

	test_settle(false);
	test_time_ms = start_ms + 10 * TEST_SETTLE_MS;

	/* Changes at 0, half and all of the settle time: the window is inclusive. */
	zassert_equal(power_charger_decoder_sample(&test_decoder, test_time_ms, true, true),
		      POWER_CHARGE_STATE_COMPLETE);
	zassert_equal(power_charger_decoder_sample(
			      &test_decoder, test_time_ms + (TEST_SETTLE_MS / 2), true, false),
		      POWER_CHARGE_STATE_COMPLETE);
	zassert_equal(power_charger_decoder_sample(&test_decoder, test_time_ms + TEST_SETTLE_MS,
						   true, true),
		      POWER_CHARGE_STATE_FAULT);
}

ZTEST(power_charger_decoder, test_three_changes_beyond_the_settle_time_are_no_fault)
{
	test_settle(false);
	test_time_ms += 10 * TEST_SETTLE_MS;

	zassert_equal(power_charger_decoder_sample(&test_decoder, test_time_ms, true, true),
		      POWER_CHARGE_STATE_COMPLETE);
	zassert_equal(power_charger_decoder_sample(
			      &test_decoder, test_time_ms + (TEST_SETTLE_MS / 2), true, false),
		      POWER_CHARGE_STATE_COMPLETE);
	zassert_equal(power_charger_decoder_sample(&test_decoder, test_time_ms + TEST_SETTLE_MS + 1,
						   true, true),
		      POWER_CHARGE_STATE_COMPLETE);
}

ZTEST(power_charger_decoder, test_losing_power_good_ends_the_charge_at_once)
{
	test_settle(true);

	zassert_equal(test_sample(false, true), POWER_CHARGE_STATE_NONE);

	/* The input supply comes back: the settle time starts again. */
	test_hold(TEST_SETTLE_MS, true, true, POWER_CHARGE_STATE_NONE);
	zassert_equal(test_sample(true, true), POWER_CHARGE_STATE_CHARGING);
}

ZTEST(power_charger_decoder, test_reset_forgets_the_samples)
{
	test_settle(true);

	power_charger_decoder_reset(&test_decoder);

	test_hold(TEST_SETTLE_MS, true, true, POWER_CHARGE_STATE_NONE);
	zassert_equal(test_sample(true, true), POWER_CHARGE_STATE_CHARGING);
}
