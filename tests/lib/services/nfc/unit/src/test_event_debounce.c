/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the NFC content service: debounce of the RF field events.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "nfc_event_debounce.h"

/** Quiet time of the tests, the default of the service. */
#define NFC_TEST_QUIET_TIME_MS 1000U

/** Time of the first pulse: any uptime. */
#define NFC_TEST_START_MS 5000

/** Debounce state under test. */
static struct nfc_event_debounce nfc_test_debounce;

/**
 * @brief Record a pulse at a time after the start, with the quiet time of the tests.
 *
 * @param offset_ms Time of the pulse after NFC_TEST_START_MS.
 *
 * @return Result of nfc_event_debounce_accept().
 */
static bool nfc_test_pulse(int64_t offset_ms)
{
	return nfc_event_debounce_accept(&nfc_test_debounce, NFC_TEST_START_MS + offset_ms,
					 NFC_TEST_QUIET_TIME_MS);
}

/**
 * @brief Suite setup before each test: no pulse seen.
 *
 * @param fixture Unused.
 */
static void nfc_test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	nfc_test_debounce = (struct nfc_event_debounce){0};
}

ZTEST_SUITE(nfc_event_debounce, NULL, NULL, nfc_test_before, NULL, NULL);

/** @verifies SW-08 */
ZTEST(nfc_event_debounce, test_first_pulse_gives_an_event)
{
	zassert_true(nfc_test_pulse(0));
}

/** @verifies SW-08 */
ZTEST(nfc_event_debounce, test_pulse_within_the_quiet_time_gives_no_event)
{
	zassert_true(nfc_test_pulse(0));
	zassert_false(nfc_test_pulse(NFC_TEST_QUIET_TIME_MS - 1));
}

ZTEST(nfc_event_debounce, test_pulse_after_the_quiet_time_gives_an_event)
{
	zassert_true(nfc_test_pulse(0));
	zassert_true(nfc_test_pulse(NFC_TEST_QUIET_TIME_MS));
}

/** @verifies SW-08 */
ZTEST(nfc_event_debounce, test_every_pulse_starts_the_quiet_time_again)
{
	zassert_true(nfc_test_pulse(0));
	zassert_false(nfc_test_pulse(900));
	zassert_false(nfc_test_pulse(1800));
	zassert_true(nfc_test_pulse(2800));
}

ZTEST(nfc_event_debounce, test_trembling_tap_gives_two_events)
{
	static const struct {
		int64_t offset_ms;
		bool event;
	} pulses[] = {
		{0, true}, {150, false}, {400, false}, {1300, false}, {2600, true},
	};

	for (size_t index = 0; index < ARRAY_SIZE(pulses); index++) {
		zassert_equal(nfc_test_pulse(pulses[index].offset_ms), pulses[index].event,
			      "pulse at %lld ms", (long long)pulses[index].offset_ms);
	}
}

ZTEST(nfc_event_debounce, test_zero_quiet_time_makes_every_pulse_an_event)
{
	for (int64_t offset_ms = 0; offset_ms < 3; offset_ms++) {
		zassert_true(nfc_event_debounce_accept(&nfc_test_debounce,
						       NFC_TEST_START_MS + offset_ms, 0U));
	}
}
