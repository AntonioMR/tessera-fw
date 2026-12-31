/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the LED service: the pattern that LED-2 shows for the system state.
 *
 * The tests send the messages of the observed channels with their time, in milliseconds, and run
 * the deadlines of the indication as the module timer does: test_run_until() calls
 * led_indication_advance() at each deadline. Every change of level is recorded with its time, so
 * that a test checks the edges of LED-2 as the Renode suite does.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/ble_transport.h>
#include <tessera/crypto.h>
#include <tessera/input_service.h>
#include <tessera/nfc.h>
#include <tessera/power.h>

#include "led_indication.h"
#include "led_pattern.h"

#define TEST_START_MS 10000

#define TEST_EDGES_MAX         64
#define TEST_DEADLINE_RUNS_MAX 256

/** An edge of LED-2: its time and the new level. */
struct test_edge {
	int64_t time_ms;
	bool on;
};

/** A fact of the system state, with its priority (lower is higher) for the priority tests. */
enum test_fact {
	TEST_FACT_ERROR,
	TEST_FACT_UPLOAD_WINDOW,
	TEST_FACT_ACCEPTED,
	TEST_FACT_BUTTON_HELD,
	TEST_FACT_WAITING,
	TEST_FACT_APPLICATION_START,
	TEST_FACT_CRYPTO,
	TEST_FACT_CHARGING,
	TEST_FACT_NFC_EVENT,
	TEST_FACT_BLE_CONNECTED,
	TEST_FACT_BLE_ADVERTISING,
	TEST_FACT_COUNT,
};

/** Pattern of each fact when it is the highest. */
static const enum led_pattern_identifier test_fact_patterns[TEST_FACT_COUNT] = {
	[TEST_FACT_ERROR] = LED_PATTERN_ERROR,
	[TEST_FACT_UPLOAD_WINDOW] = LED_PATTERN_BOOTLOADER,
	[TEST_FACT_ACCEPTED] = LED_PATTERN_ACCEPTED,
	[TEST_FACT_BUTTON_HELD] = LED_PATTERN_BUTTON_HELD_ON,
	[TEST_FACT_WAITING] = LED_PATTERN_WAITING_FOR_CONFIRMATION,
	[TEST_FACT_APPLICATION_START] = LED_PATTERN_APPLICATION_START,
	[TEST_FACT_CRYPTO] = LED_PATTERN_CRYPTO_OPERATION,
	[TEST_FACT_CHARGING] = LED_PATTERN_CHARGING,
	[TEST_FACT_NFC_EVENT] = LED_PATTERN_NFC_EVENT,
	[TEST_FACT_BLE_CONNECTED] = LED_PATTERN_BLE_CONNECTED,
	[TEST_FACT_BLE_ADVERTISING] = LED_PATTERN_BLE_ADVERTISING,
};

static struct led_indication indication;
static struct led_indication_output output;
static struct application_state_message application_state;
static struct test_edge edges[TEST_EDGES_MAX];
static size_t edge_count;
static bool level;

/**
 * @brief Record the edge of a call, if the level changed.
 *
 * @param time_ms Time passed to the call.
 */
static void test_record(int64_t time_ms)
{
	if (output.on != level) {
		zassert_true(edge_count < ARRAY_SIZE(edges), "too many edges");
		edges[edge_count].time_ms = time_ms;
		edges[edge_count].on = output.on;
		edge_count++;
		level = output.on;
	}
}

/**
 * @brief Run the deadlines up to a time, included.
 *
 * @param time_ms Time.
 */
static void test_run_until(int64_t time_ms)
{
	for (int run = 0; run < TEST_DEADLINE_RUNS_MAX; run++) {
		const int64_t deadline = output.next_deadline_ms;

		if (deadline > time_ms) {
			return;
		}

		led_indication_advance(&indication, deadline, &output);
		test_record(deadline);
	}

	zassert_unreachable("the deadline does not move forward");
}

/** @brief Forget the recorded edges, keeping the level. */
static void test_clear_edges(void)
{
	edge_count = 0U;
}

/**
 * @brief Check the recorded edges.
 *
 * @param expected Expected edges, times relative to the base.
 * @param count Number of expected edges.
 * @param base_ms Base of the expected times.
 */
static void test_assert_edges(const struct test_edge *expected, size_t count, int64_t base_ms)
{
	zassert_equal(edge_count, count, "%zu edges, expected %zu", edge_count, count);

	for (size_t index = 0; index < count; index++) {
		zassert_equal(edges[index].time_ms - base_ms, expected[index].time_ms,
			      "edge %zu at +%lld, expected +%lld", index,
			      (long long)(edges[index].time_ms - base_ms),
			      (long long)expected[index].time_ms);
		zassert_equal(edges[index].on, expected[index].on, "edge %zu level", index);
	}
}

/**
 * @brief Check the pattern shown.
 *
 * @param identifier Expected pattern.
 */
static void test_assert_pattern(enum led_pattern_identifier identifier)
{
	zassert_equal(output.pattern.identifier, identifier, "pattern %s, expected %s",
		      led_pattern_name(output.pattern.identifier), led_pattern_name(identifier));
}

/**
 * @brief Run the deadlines before a time, then send the application state.
 *
 * @param time_ms Time of the message.
 */
static void test_send_application_state(int64_t time_ms)
{
	test_run_until(time_ms);
	led_indication_on_application_state(&indication, time_ms, &application_state, &output);
	test_record(time_ms);
}

/**
 * @brief Run the deadlines before a time, then send an application event.
 *
 * @param time_ms Time of the message.
 * @param type Type of the event.
 */
static void test_send_application_event(int64_t time_ms, enum application_event_type type)
{
	const struct application_event_message message = {.type = type};

	test_run_until(time_ms);
	led_indication_on_application_event(&indication, time_ms, &message, &output);
	test_record(time_ms);
}

/**
 * @brief Run the deadlines before a time, then send a press phase.
 *
 * @param time_ms Time of the message.
 * @param button Button.
 * @param phase Phase of the press.
 */
static void test_send_press_phase(int64_t time_ms, enum input_service_button button,
				  enum input_service_press_phase phase)
{
	const struct input_service_event_message message = {
		.button = button,
		.type = INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE,
		.phase = phase,
	};

	test_run_until(time_ms);
	led_indication_on_input_event(&indication, time_ms, &message, &output);
	test_record(time_ms);
}

/**
 * @brief Run the deadlines before a time, then send the charger state.
 *
 * @param time_ms Time of the message.
 * @param charge Charger state.
 */
static void test_send_charge(int64_t time_ms, enum power_charge_state charge)
{
	const struct power_state_message message = {
		.source = POWER_SOURCE_USB,
		.charge = charge,
	};

	test_run_until(time_ms);
	led_indication_on_power_state(&indication, time_ms, &message, &output);
	test_record(time_ms);
}

/**
 * @brief Run the deadlines before a time, then send the crypto activity.
 *
 * @param time_ms Time of the message.
 * @param busy A crypto operation is in progress.
 */
static void test_send_crypto(int64_t time_ms, bool busy)
{
	const struct crypto_state_message message = {
		.activity = busy ? CRYPTO_ACTIVITY_BUSY : CRYPTO_ACTIVITY_IDLE,
		.healthy = true,
	};

	test_run_until(time_ms);
	led_indication_on_crypto_state(&indication, time_ms, &message, &output);
	test_record(time_ms);
}

/**
 * @brief Run the deadlines before a time, then send the BLE state.
 *
 * @param time_ms Time of the message.
 * @param state BLE transport state.
 */
static void test_send_ble(int64_t time_ms, enum ble_transport_state state)
{
	const struct ble_transport_state_message message = {
		.state = state,
		.healthy = true,
	};

	test_run_until(time_ms);
	led_indication_on_ble_state(&indication, time_ms, &message, &output);
	test_record(time_ms);
}

/**
 * @brief Run the deadlines before a time, then send an NFC event.
 *
 * @param time_ms Time of the message.
 * @param event NFC event.
 */
static void test_send_nfc_event(int64_t time_ms, enum nfc_event event)
{
	const struct nfc_event_message message = {.event = event};

	test_run_until(time_ms);
	led_indication_on_nfc_event(&indication, time_ms, &message, &output);
	test_record(time_ms);
}

/**
 * @brief Enter Run from Init at a time, and let the application start one-shot end.
 *
 * @param time_ms Time of the entry into Run.
 */
static void test_enter_run(int64_t time_ms)
{
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	application_state.run_substate = APPLICATION_RUN_SUBSTATE_USB_POWERED;
	test_send_application_state(time_ms);
	test_run_until(time_ms + 750);
	test_clear_edges();
}

/**
 * @brief Make a fact true.
 *
 * @param time_ms Time of the message.
 * @param fact Fact.
 */
static void test_apply_fact(int64_t time_ms, enum test_fact fact)
{
	switch (fact) {
	case TEST_FACT_ERROR:
		application_state.error_code = APPLICATION_ERROR_CODE_NFC;
		test_send_application_state(time_ms);
		break;
	case TEST_FACT_UPLOAD_WINDOW:
		application_state.upload_window_open = true;
		test_send_application_state(time_ms);
		break;
	case TEST_FACT_ACCEPTED:
		test_send_application_event(time_ms, APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED);
		break;
	case TEST_FACT_BUTTON_HELD:
		test_send_press_phase(time_ms, INPUT_SERVICE_BUTTON_BOOT,
				      INPUT_SERVICE_PRESS_PHASE_PRESSED);
		test_send_press_phase(time_ms, INPUT_SERVICE_BUTTON_BOOT,
				      INPUT_SERVICE_PRESS_PHASE_LONG);
		break;
	case TEST_FACT_WAITING:
		application_state.confirmation_requester =
			APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY;
		application_state.confirmation_request =
			APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE;
		test_send_application_state(time_ms);
		break;
	case TEST_FACT_APPLICATION_START:
		/* Back to Init, then into Run: the facts of the application state stay. */
		application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT;
		test_send_application_state(time_ms);
		application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
		test_send_application_state(time_ms);
		break;
	case TEST_FACT_CRYPTO:
		test_send_crypto(time_ms, true);
		break;
	case TEST_FACT_CHARGING:
		test_send_charge(time_ms, POWER_CHARGE_STATE_CHARGING);
		break;
	case TEST_FACT_NFC_EVENT:
		test_send_nfc_event(time_ms, NFC_EVENT_RF_FIELD_DETECTED);
		break;
	case TEST_FACT_BLE_CONNECTED:
		test_send_ble(time_ms, BLE_TRANSPORT_STATE_CONNECTED);
		break;
	default:
		test_send_ble(time_ms, BLE_TRANSPORT_STATE_ADVERTISING);
		break;
	}
}

/**
 * @brief Start every test with a new indication and the application in Init.
 *
 * @param fixture Unused.
 */
static void indication_before(void *fixture)
{
	ARG_UNUSED(fixture);

	led_indication_init(&indication);
	output = (struct led_indication_output){
		.on = false,
		.next_deadline_ms = LED_INDICATION_NO_DEADLINE,
		.pattern = led_pattern_make(LED_PATTERN_OFF),
	};
	application_state = (struct application_state_message){
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.error_code = APPLICATION_ERROR_CODE_NONE,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
	};
	edge_count = 0U;
	level = false;
}

ZTEST(led_indication, test_init_shows_nothing)
{
	test_send_charge(TEST_START_MS, POWER_CHARGE_STATE_COMPLETE);
	test_send_ble(TEST_START_MS, BLE_TRANSPORT_STATE_ADVERTISING);

	test_assert_pattern(LED_PATTERN_OFF);
	zassert_false(output.on);
	zassert_false(output.quiesced);
	zassert_equal(output.next_deadline_ms, LED_INDICATION_NO_DEADLINE);
}

/** @verifies FR-07 */
ZTEST(led_indication, test_entry_into_run_shows_the_application_start)
{
	static const struct test_edge expected[] = {
		{0, true}, {50, false}, {250, true}, {300, false}, {500, true}, {550, false},
	};

	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS);
	test_assert_pattern(LED_PATTERN_APPLICATION_START);

	test_run_until(TEST_START_MS + 10000);
	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS);
	test_assert_pattern(LED_PATTERN_OFF);
	zassert_equal(output.next_deadline_ms, LED_INDICATION_NO_DEADLINE, "idle: no timer");

	/* A change of Run substate is not a new start. */
	application_state.run_substate = APPLICATION_RUN_SUBSTATE_BATTERY;
	test_send_application_state(TEST_START_MS + 20000);
	test_assert_pattern(LED_PATTERN_OFF);
}

/** @verifies SW-11, FW-08 */
ZTEST(led_indication, test_higher_priority_fact_wins)
{
	for (int higher = 0; higher < TEST_FACT_COUNT; higher++) {
		for (int lower = higher + 1; lower < TEST_FACT_COUNT; lower++) {
			for (int higher_first = 0; higher_first <= 1; higher_first++) {
				/*
				 * A one-shot of priority 3 that starts before the upload window
				 * ends first: test_outcome_ends_before_the_bootloader_pattern.
				 */
				if (!higher_first && (higher == TEST_FACT_UPLOAD_WINDOW) &&
				    (lower == TEST_FACT_ACCEPTED)) {
					continue;
				}

				/*
				 * Init drops a one-shot: an outcome cannot come before the entry
				 * into Run, which only follows Init.
				 */
				if (higher_first && (higher == TEST_FACT_ACCEPTED) &&
				    (lower == TEST_FACT_APPLICATION_START)) {
					continue;
				}

				/* Connected and advertising are two values of one BLE state. */
				if ((higher == TEST_FACT_BLE_CONNECTED) &&
				    (lower == TEST_FACT_BLE_ADVERTISING)) {
					continue;
				}

				indication_before(NULL);
				test_enter_run(TEST_START_MS);
				test_apply_fact(TEST_START_MS + 1000,
						higher_first ? (enum test_fact)higher
							     : (enum test_fact)lower);
				test_apply_fact(TEST_START_MS + 1010,
						higher_first ? (enum test_fact)lower
							     : (enum test_fact)higher);

				zassert_equal(output.pattern.identifier, test_fact_patterns[higher],
					      "facts %d over %d (%s first): %s", higher, lower,
					      higher_first ? "higher" : "lower",
					      led_pattern_name(output.pattern.identifier));
			}
		}
	}
}

ZTEST(led_indication, test_other_charger_states)
{
	test_enter_run(TEST_START_MS);

	test_send_charge(TEST_START_MS + 1000, POWER_CHARGE_STATE_COMPLETE);
	test_assert_pattern(LED_PATTERN_CHARGE_COMPLETE);
	zassert_true(output.on);
	zassert_equal(output.next_deadline_ms, LED_INDICATION_NO_DEADLINE);

	test_send_charge(TEST_START_MS + 2000, POWER_CHARGE_STATE_FAULT);
	test_assert_pattern(LED_PATTERN_CHARGER_FAULT);
	zassert_true(output.on);
	zassert_equal(output.next_deadline_ms, TEST_START_MS + 2500);

	test_send_charge(TEST_START_MS + 3000, POWER_CHARGE_STATE_NONE);
	test_assert_pattern(LED_PATTERN_OFF);

	test_send_ble(TEST_START_MS + 4000, BLE_TRANSPORT_STATE_SCANNING);
	test_assert_pattern(LED_PATTERN_OFF);
}

/** @verifies FR-06 */
ZTEST(led_indication, test_nfc_event_interrupts_ble_which_resumes_from_its_start)
{
	static const struct test_edge expected[] = {
		{0, true},     {20, false},   {1000, true},  {1050, false}, {1100, true},
		{1150, false}, {1200, true},  {1250, false}, {1300, true},  {1350, false},
		{1400, true},  {1450, false}, {1500, true},  {1520, false}, {3500, true},
	};

	test_enter_run(TEST_START_MS);
	test_send_ble(TEST_START_MS + 1000, BLE_TRANSPORT_STATE_ADVERTISING);
	test_send_nfc_event(TEST_START_MS + 2000, NFC_EVENT_RF_FIELD_DETECTED);
	test_assert_pattern(LED_PATTERN_NFC_EVENT);
	test_run_until(TEST_START_MS + 4500);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 1000);
	test_assert_pattern(LED_PATTERN_BLE_ADVERTISING);
}

/** @verifies FR-06 */
ZTEST(led_indication, test_new_nfc_event_restarts_the_one_shot)
{
	static const struct test_edge expected[] = {
		{0, true},
		{50, false},
		{70, true},
		{120, false},
	};

	test_enter_run(TEST_START_MS);
	test_send_nfc_event(TEST_START_MS + 1000, NFC_EVENT_RF_FIELD_DETECTED);
	test_send_nfc_event(TEST_START_MS + 1070, NFC_EVENT_RF_FIELD_DETECTED);
	test_run_until(TEST_START_MS + 1120);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 1000);
	zassert_equal(output.next_deadline_ms, TEST_START_MS + 1170);
}

ZTEST(led_indication, test_hidden_nfc_event_is_dropped)
{
	test_enter_run(TEST_START_MS);

	/* An NFC event during a charge is not shown, now or later. */
	test_send_charge(TEST_START_MS + 1000, POWER_CHARGE_STATE_CHARGING);
	test_send_nfc_event(TEST_START_MS + 1100, NFC_EVENT_RF_FIELD_DETECTED);
	test_assert_pattern(LED_PATTERN_CHARGING);
	test_send_charge(TEST_START_MS + 1200, POWER_CHARGE_STATE_NONE);
	test_assert_pattern(LED_PATTERN_OFF);

	/* An NFC event that a charge interrupts does not come back after it. */
	test_send_ble(TEST_START_MS + 2000, BLE_TRANSPORT_STATE_CONNECTED);
	test_send_nfc_event(TEST_START_MS + 2100, NFC_EVENT_RF_FIELD_DETECTED);
	test_send_charge(TEST_START_MS + 2200, POWER_CHARGE_STATE_COMPLETE);
	test_send_charge(TEST_START_MS + 2300, POWER_CHARGE_STATE_NONE);
	test_assert_pattern(LED_PATTERN_BLE_CONNECTED);
}

/** @verifies SW-11 */
ZTEST(led_indication, test_application_start_shows_over_a_charge)
{
	/* The charge complete pattern (on) follows the start. */
	static const struct test_edge expected[] = {
		{0, true},   {50, false},  {250, true}, {300, false},
		{500, true}, {550, false}, {750, true},
	};

	test_send_charge(TEST_START_MS, POWER_CHARGE_STATE_COMPLETE);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS + 100);
	test_assert_pattern(LED_PATTERN_APPLICATION_START);
	test_run_until(TEST_START_MS + 5000);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 100);
	test_assert_pattern(LED_PATTERN_CHARGE_COMPLETE);
}

/** @verifies SW-11 */
ZTEST(led_indication, test_crypto_during_the_application_start_shows_only_if_still_busy)
{
	static const struct test_edge start[] = {
		{0, true}, {50, false}, {250, true}, {300, false}, {500, true}, {550, false},
	};
	/* Still busy at the end of the start: the crypto pattern from 750 ms, to its period. */
	static const struct test_edge still_busy[] = {
		{0, true},   {50, false},  {250, true}, {300, false},
		{500, true}, {550, false}, {750, true}, {950, false},
	};

	/* The services read the secure element right after the entry into Run. */
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS);
	test_send_crypto(TEST_START_MS + 1, true);
	test_send_crypto(TEST_START_MS + 190, false);
	test_assert_pattern(LED_PATTERN_APPLICATION_START);
	test_run_until(TEST_START_MS + 5000);
	test_assert_edges(start, ARRAY_SIZE(start), TEST_START_MS);
	test_assert_pattern(LED_PATTERN_OFF);

	indication_before(NULL);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS);
	test_send_crypto(TEST_START_MS + 1, true);
	test_run_until(TEST_START_MS + 1000);
	test_send_crypto(TEST_START_MS + 1000, false);
	test_run_until(TEST_START_MS + 5000);
	test_assert_edges(still_busy, ARRAY_SIZE(still_busy), TEST_START_MS);
	test_assert_pattern(LED_PATTERN_OFF);
}

/** @verifies SW-11 */
ZTEST(led_indication, test_crypto_pattern_ends_with_its_period)
{
	static const struct test_edge expected[] = {
		{0, true}, {200, false}, {1000, true}, {1200, false}, {1400, true}, {1600, false},
	};

	test_enter_run(TEST_START_MS);

	/* An operation of 50 ms shows one whole period. */
	test_send_crypto(TEST_START_MS + 1000, true);
	test_send_crypto(TEST_START_MS + 1050, false);
	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);
	zassert_equal(output.next_deadline_ms, TEST_START_MS + 1200);
	test_run_until(TEST_START_MS + 1400);
	test_assert_pattern(LED_PATTERN_OFF);

	/* An operation of 450 ms ends at 800 ms, with the second period. */
	test_send_crypto(TEST_START_MS + 2000, true);
	test_send_crypto(TEST_START_MS + 2450, false);
	test_run_until(TEST_START_MS + 2799);
	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);
	test_run_until(TEST_START_MS + 2800);
	test_assert_pattern(LED_PATTERN_OFF);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 1000);
}

ZTEST(led_indication, test_crypto_operation_without_duration_shows_one_period)
{
	test_enter_run(TEST_START_MS);
	test_send_crypto(TEST_START_MS + 1000, true);
	test_send_crypto(TEST_START_MS + 1000, false);

	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);
	test_run_until(TEST_START_MS + 1399);
	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);
	test_run_until(TEST_START_MS + 1400);
	test_assert_pattern(LED_PATTERN_OFF);
}

ZTEST(led_indication, test_next_crypto_operation_continues_the_pattern)
{
	static const struct test_edge expected[] = {
		{0, true},
		{200, false},
		{400, true},
		{600, false},
	};

	test_enter_run(TEST_START_MS);
	test_send_crypto(TEST_START_MS + 1000, true);
	test_send_crypto(TEST_START_MS + 1100, false);
	test_send_crypto(TEST_START_MS + 1300, true);
	test_send_crypto(TEST_START_MS + 1500, false);
	test_send_crypto(TEST_START_MS + 1500, false);
	test_run_until(TEST_START_MS + 3000);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 1000);
	test_assert_pattern(LED_PATTERN_OFF);
}

ZTEST(led_indication, test_hidden_crypto_pattern_has_no_end_to_show)
{
	test_enter_run(TEST_START_MS);

	/* The end of an operation hidden by the waiting pattern shows nothing. */
	test_apply_fact(TEST_START_MS + 1000, TEST_FACT_WAITING);
	test_send_crypto(TEST_START_MS + 1010, true);
	test_send_crypto(TEST_START_MS + 1020, false);
	application_state.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE;
	test_send_application_state(TEST_START_MS + 1030);
	test_assert_pattern(LED_PATTERN_OFF);

	/* An end hidden by a confirmation that comes and goes is dropped. */
	test_send_crypto(TEST_START_MS + 2000, true);
	test_send_crypto(TEST_START_MS + 2010, false);
	test_apply_fact(TEST_START_MS + 2020, TEST_FACT_WAITING);
	application_state.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE;
	test_send_application_state(TEST_START_MS + 2030);
	test_assert_pattern(LED_PATTERN_OFF);
}

ZTEST(led_indication, test_pattern_keeps_its_timing_under_other_changes)
{
	static const struct test_edge expected[] = {
		{0, true}, {100, false}, {500, true}, {600, false}, {1000, true}, {1100, false},
	};

	test_enter_run(TEST_START_MS);
	test_apply_fact(TEST_START_MS + 1000, TEST_FACT_WAITING);
	test_send_crypto(TEST_START_MS + 1300, true);
	test_send_charge(TEST_START_MS + 1400, POWER_CHARGE_STATE_CHARGING);
	test_send_crypto(TEST_START_MS + 1450, false);
	test_send_application_state(TEST_START_MS + 1700);
	test_run_until(TEST_START_MS + 2499);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 1000);
}

/** @verifies SW-11 */
ZTEST(led_indication, test_button_held_follows_the_press_phases)
{
	test_enter_run(TEST_START_MS);
	test_send_charge(TEST_START_MS + 500, POWER_CHARGE_STATE_COMPLETE);
	zassert_true(output.on);

	test_send_press_phase(TEST_START_MS + 1000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_assert_pattern(LED_PATTERN_BUTTON_HELD_OFF);
	zassert_false(output.on);

	test_send_press_phase(TEST_START_MS + 2000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_LONG);
	test_assert_pattern(LED_PATTERN_BUTTON_HELD_ON);
	zassert_true(output.on);

	test_send_press_phase(TEST_START_MS + 4000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_DISCARDED);
	test_assert_pattern(LED_PATTERN_BUTTON_HELD_OFF);

	test_send_press_phase(TEST_START_MS + 6000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG);
	test_assert_pattern(LED_PATTERN_BUTTON_HELD_OFF);

	test_send_press_phase(TEST_START_MS + 7000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_assert_pattern(LED_PATTERN_CHARGE_COMPLETE);
	zassert_true(output.on);
}

ZTEST(led_indication, test_two_buttons_held)
{
	test_enter_run(TEST_START_MS);

	test_send_press_phase(TEST_START_MS + 1000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_send_press_phase(TEST_START_MS + 2000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_LONG);
	test_assert_pattern(LED_PATTERN_BUTTON_HELD_ON);

	/* The button pressed last counts. */
	test_send_press_phase(TEST_START_MS + 2100, INPUT_SERVICE_BUTTON_USER,
			      INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_assert_pattern(LED_PATTERN_BUTTON_HELD_OFF);

	/* Released, it leaves the press of the other button. */
	test_send_press_phase(TEST_START_MS + 2200, INPUT_SERVICE_BUTTON_USER,
			      INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_assert_pattern(LED_PATTERN_BUTTON_HELD_ON);

	test_send_press_phase(TEST_START_MS + 2300, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_assert_pattern(LED_PATTERN_OFF);
}

ZTEST(led_indication, test_gestures_and_unknown_buttons_are_ignored)
{
	const struct input_service_event_message gesture = {
		.button = INPUT_SERVICE_BUTTON_BOOT,
		.type = INPUT_SERVICE_EVENT_TYPE_GESTURE,
		.phase = INPUT_SERVICE_PRESS_PHASE_PRESSED,
		.gesture = INPUT_SERVICE_GESTURE_SHORT_PRESS,
	};

	test_enter_run(TEST_START_MS);

	led_indication_on_input_event(&indication, TEST_START_MS + 1000, &gesture, &output);
	test_assert_pattern(LED_PATTERN_OFF);

	test_send_press_phase(TEST_START_MS + 1100, INPUT_SERVICE_BUTTON_COUNT,
			      INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_assert_pattern(LED_PATTERN_OFF);
}

/** @verifies SW-11 */
ZTEST(led_indication, test_gesture_outcomes_and_confirmation_outcomes)
{
	static const struct test_edge expected[] = {
		{0, true},    {500, false},  {1000, true}, {1100, false},
		{1200, true}, {1300, false}, {2000, true}, {2500, false},
		{3000, true}, {3100, false}, {3200, true}, {3300, false},
	};

	test_enter_run(TEST_START_MS);
	test_send_application_event(TEST_START_MS + 1000, APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED);
	test_assert_pattern(LED_PATTERN_ACCEPTED);
	test_send_application_event(TEST_START_MS + 2000, APPLICATION_EVENT_TYPE_GESTURE_REFUSED);
	test_assert_pattern(LED_PATTERN_REFUSED);
	test_send_application_event(TEST_START_MS + 3000,
				    APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	test_assert_pattern(LED_PATTERN_ACCEPTED);
	test_send_application_event(TEST_START_MS + 4000,
				    APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);
	test_assert_pattern(LED_PATTERN_REFUSED);
	test_run_until(TEST_START_MS + 5000);

	/* Timed out, cancelled and busy show nothing. */
	test_send_application_event(TEST_START_MS + 5000,
				    APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT);
	test_send_application_event(TEST_START_MS + 5100,
				    APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED);
	test_send_application_event(TEST_START_MS + 5200, APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY);
	test_assert_pattern(LED_PATTERN_OFF);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 1000);
}

ZTEST(led_indication, test_outcome_shows_over_the_button_held)
{
	test_enter_run(TEST_START_MS);
	test_send_press_phase(TEST_START_MS + 1000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_send_press_phase(TEST_START_MS + 6000, INPUT_SERVICE_BUTTON_BOOT,
			      INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG);
	test_send_application_event(TEST_START_MS + 6000, APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED);
	test_assert_pattern(LED_PATTERN_ACCEPTED);
	zassert_true(output.on);

	test_run_until(TEST_START_MS + 6500);
	test_assert_pattern(LED_PATTERN_BUTTON_HELD_OFF);
}

/** @verifies SW-11 */
ZTEST(led_indication, test_outcome_ends_before_the_bootloader_pattern)
{
	/* "Accepted" (500 ms on) runs into the first step of the bootloader pattern (500 ms on). */
	static const struct test_edge expected[] = {
		{0, true}, {1000, false}, {2500, true}, {3000, false}, {4500, true},
	};

	test_enter_run(TEST_START_MS);
	test_apply_fact(TEST_START_MS + 1000, TEST_FACT_WAITING);
	test_run_until(TEST_START_MS + 1999);
	test_clear_edges();

	/* The application announces the outcome, then opens the window. */
	test_send_application_event(TEST_START_MS + 2000,
				    APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	application_state.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE;
	application_state.upload_window_open = true;
	test_send_application_state(TEST_START_MS + 2000);
	test_assert_pattern(LED_PATTERN_ACCEPTED);

	test_run_until(TEST_START_MS + 2500);
	test_assert_pattern(LED_PATTERN_BOOTLOADER);

	/* With the window open, an outcome is hidden and dropped. */
	test_send_application_event(TEST_START_MS + 3000, APPLICATION_EVENT_TYPE_GESTURE_REFUSED);
	test_assert_pattern(LED_PATTERN_BOOTLOADER);
	test_run_until(TEST_START_MS + 6500);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 2000);
}

/** @verifies SW-11 */
ZTEST(led_indication, test_update_reverted_shows_refused_after_the_application_start)
{
	static const struct test_edge expected[] = {
		{0, true},    {50, false}, {250, true},  {300, false}, {500, true},
		{550, false}, {750, true}, {850, false}, {950, true},  {1050, false},
	};

	test_send_application_event(TEST_START_MS, APPLICATION_EVENT_TYPE_UPDATE_REVERTED);
	test_assert_pattern(LED_PATTERN_OFF);

	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS + 100);
	zassert_equal(output.next_deadline_ms, TEST_START_MS + 150);
	test_run_until(TEST_START_MS + 5000);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 100);
	test_assert_pattern(LED_PATTERN_OFF);
}

ZTEST(led_indication, test_update_reverted_shows_over_a_charge)
{
	/* The start, refused from 750 ms, then the charge complete pattern (on). */
	static const struct test_edge expected[] = {
		{50, false}, {250, true},  {300, false}, {500, true},   {550, false},
		{750, true}, {850, false}, {950, true},  {1050, false}, {1150, true},
	};

	test_send_charge(TEST_START_MS, POWER_CHARGE_STATE_COMPLETE);
	test_send_application_event(TEST_START_MS, APPLICATION_EVENT_TYPE_UPDATE_REVERTED);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS + 100);
	test_clear_edges();

	test_assert_pattern(LED_PATTERN_APPLICATION_START);
	zassert_equal(output.next_deadline_ms, TEST_START_MS + 150);
	test_run_until(TEST_START_MS + 5000);

	test_assert_edges(expected, ARRAY_SIZE(expected), TEST_START_MS + 100);
	test_assert_pattern(LED_PATTERN_CHARGE_COMPLETE);
}

ZTEST(led_indication, test_update_reverted_reported_in_run_shows_at_once)
{
	test_enter_run(TEST_START_MS);
	test_send_application_event(TEST_START_MS + 1000, APPLICATION_EVENT_TYPE_UPDATE_REVERTED);

	test_assert_pattern(LED_PATTERN_REFUSED);
	zassert_true(output.on);
}

ZTEST(led_indication, test_late_deadline_gives_the_same_result)
{
	test_send_application_event(TEST_START_MS, APPLICATION_EVENT_TYPE_UPDATE_REVERTED);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS);

	/* Long after the start and the end of both one-shots. */
	led_indication_advance(&indication, TEST_START_MS + 60000, &output);
	test_assert_pattern(LED_PATTERN_OFF);
	zassert_equal(output.next_deadline_ms, LED_INDICATION_NO_DEADLINE);

	/* In the middle of the refused one-shot, started on time. */
	indication_before(NULL);
	test_send_application_event(TEST_START_MS, APPLICATION_EVENT_TYPE_UPDATE_REVERTED);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS);
	led_indication_advance(&indication, TEST_START_MS + 960, &output);
	test_assert_pattern(LED_PATTERN_REFUSED);
	zassert_true(output.on, "second blink, from 950 ms");
	zassert_equal(output.next_deadline_ms, TEST_START_MS + 1050);
}

/** @verifies FW-08 */
ZTEST(led_indication, test_error_code_pattern_in_error_and_in_degraded_run)
{
	test_enter_run(TEST_START_MS);

	application_state.error_code = APPLICATION_ERROR_CODE_NFC;
	test_send_application_state(TEST_START_MS + 1000);
	zassert_true(led_pattern_equal(output.pattern, led_pattern_make_error(5U)));

	/* Other facts keep the timing of the pattern. */
	test_send_charge(TEST_START_MS + 1500, POWER_CHARGE_STATE_CHARGING);
	zassert_equal(output.next_deadline_ms, TEST_START_MS + 1600);

	/* Another code starts the pattern again. */
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERROR;
	application_state.error_code = APPLICATION_ERROR_CODE_UNATTRIBUTABLE;
	test_send_application_state(TEST_START_MS + 1550);
	zassert_true(led_pattern_equal(output.pattern, led_pattern_make_error(3U)));
	zassert_equal(output.next_deadline_ms, TEST_START_MS + 1650);

	/* Error without a code shows the other facts. */
	application_state.error_code = APPLICATION_ERROR_CODE_NONE;
	test_send_application_state(TEST_START_MS + 2000);
	test_assert_pattern(LED_PATTERN_CHARGING);
}

ZTEST(led_indication, test_error_from_init_hides_the_update_reverted)
{
	test_send_application_event(TEST_START_MS, APPLICATION_EVENT_TYPE_UPDATE_REVERTED);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERROR;
	application_state.error_code = APPLICATION_ERROR_CODE_UNATTRIBUTABLE;
	test_send_application_state(TEST_START_MS + 100);
	test_run_until(TEST_START_MS + 5000);

	zassert_true(led_pattern_equal(output.pattern, led_pattern_make_error(3U)));
}

/** @verifies SW-11 */
ZTEST(led_indication, test_transient_state_ends_the_outcome_then_quiesces)
{
	test_enter_run(TEST_START_MS);
	test_send_charge(TEST_START_MS + 500, POWER_CHARGE_STATE_CHARGING);

	/* Deep sleep: "gesture accepted" is published before the state change. */
	test_send_application_event(TEST_START_MS + 1000, APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF;
	application_state.run_substate = APPLICATION_RUN_SUBSTATE_NONE;
	test_send_application_state(TEST_START_MS + 1001);
	test_assert_pattern(LED_PATTERN_ACCEPTED);
	zassert_true(output.on);
	zassert_false(output.quiesced);

	test_run_until(TEST_START_MS + 1500);
	test_assert_pattern(LED_PATTERN_OFF);
	zassert_false(output.on);
	zassert_true(output.quiesced);
	zassert_equal(output.next_deadline_ms, LED_INDICATION_NO_DEADLINE);
}

ZTEST(led_indication, test_transient_state_without_outcome_quiesces_at_once)
{
	static const enum application_lifecycle_state transient_states[] = {
		APPLICATION_LIFECYCLE_STATE_REVERT,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
		APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
		APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
	};

	for (size_t index = 0; index < ARRAY_SIZE(transient_states); index++) {
		indication_before(NULL);
		test_enter_run(TEST_START_MS);
		test_send_charge(TEST_START_MS + 1000, POWER_CHARGE_STATE_COMPLETE);
		test_send_nfc_event(TEST_START_MS + 1100, NFC_EVENT_RF_FIELD_DETECTED);
		application_state.error_code = APPLICATION_ERROR_CODE_BLE;
		application_state.lifecycle_state = transient_states[index];
		test_send_application_state(TEST_START_MS + 1200);

		test_assert_pattern(LED_PATTERN_OFF);
		zassert_false(output.on);
		zassert_true(output.quiesced, "transient state %d", transient_states[index]);
	}
}

ZTEST(led_indication, test_outcome_hidden_by_an_error_does_not_delay_the_quiesce)
{
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERROR;
	application_state.error_code = APPLICATION_ERROR_CODE_UNATTRIBUTABLE;
	test_send_application_state(TEST_START_MS);
	test_send_application_event(TEST_START_MS + 1000, APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF;
	test_send_application_state(TEST_START_MS + 1001);

	zassert_true(output.quiesced);
}

/** @verifies REG-08, FW-26, FR-07 */
ZTEST(led_indication, test_erase_shows_the_crypto_pattern_after_the_accepted_one)
{
	static const struct test_edge expected[] = {
		/* Accepted for 500 ms, then the first lit step of the crypto pattern. */
		{.time_ms = 0, .on = true},    {.time_ms = 700, .on = false},
		{.time_ms = 900, .on = true},  {.time_ms = 1100, .on = false},
		{.time_ms = 1300, .on = true}, {.time_ms = 1500, .on = false},
		{.time_ms = 1700, .on = true}, {.time_ms = 1900, .on = false},
	};
	const int64_t confirmed_ms = TEST_START_MS + 2000;

	test_enter_run(TEST_START_MS);
	test_run_until(confirmed_ms - 1);
	test_clear_edges();

	test_send_application_event(confirmed_ms, APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE;
	test_send_application_state(confirmed_ms + 1);
	test_assert_pattern(LED_PATTERN_ACCEPTED);

	/* The activity of the secure element and the other facts change nothing. */
	test_send_crypto(confirmed_ms + 600, true);
	test_send_crypto(confirmed_ms + 750, false);
	test_send_charge(confirmed_ms + 1000, POWER_CHARGE_STATE_CHARGING);
	test_send_nfc_event(confirmed_ms + 1200, NFC_EVENT_RF_FIELD_DETECTED);
	test_run_until(confirmed_ms + 2000);
	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);
	zassert_false(output.quiesced);
	test_assert_edges(expected, ARRAY_SIZE(expected), confirmed_ms);

	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_REBOOT;
	test_send_application_state(confirmed_ms + 2150);
	zassert_false(output.on);
	zassert_true(output.quiesced);
}

/** @verifies FW-08 */
ZTEST(led_indication, test_error_shows_over_the_erase)
{
	test_enter_run(TEST_START_MS);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE;
	test_send_application_state(TEST_START_MS + 2000);
	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);

	application_state.error_code = APPLICATION_ERROR_CODE_NFC;
	test_send_application_state(TEST_START_MS + 3000);
	test_assert_pattern(LED_PATTERN_ERROR);

	application_state.error_code = APPLICATION_ERROR_CODE_NONE;
	test_send_application_state(TEST_START_MS + 4000);
	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);
}

/** @verifies REG-08, FW-26, FR-07 */
ZTEST(led_indication, test_failed_erase_returns_to_the_facts_of_run)
{
	test_enter_run(TEST_START_MS);
	test_send_charge(TEST_START_MS + 1000, POWER_CHARGE_STATE_CHARGING);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE;
	test_send_application_state(TEST_START_MS + 2000);
	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);

	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS + 5000);
	test_assert_pattern(LED_PATTERN_CHARGING);
}

/** @verifies REG-08, FW-26, FR-07 */
ZTEST(led_indication, test_erase_resumed_at_the_start_shows_then_the_application_starts)
{
	test_send_application_event(TEST_START_MS, APPLICATION_EVENT_TYPE_UPDATE_REVERTED);
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE;
	test_send_application_state(TEST_START_MS + 100);
	test_assert_pattern(LED_PATTERN_CRYPTO_OPERATION);
	zassert_true(output.on);

	/* A part failed: the first entry into Run, with what the start-up had to show. */
	application_state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	test_send_application_state(TEST_START_MS + 5000);
	test_assert_pattern(LED_PATTERN_APPLICATION_START);
	test_run_until(TEST_START_MS + 5750);
	test_assert_pattern(LED_PATTERN_REFUSED);
}

ZTEST_SUITE(led_indication, NULL, NULL, indication_before, NULL, NULL);
