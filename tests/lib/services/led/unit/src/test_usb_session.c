/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the LED service: the level of LED-3 USB Session for the USB session.
 *
 * The tests send the facts of the observed channels with their time, in milliseconds, and run the
 * deadlines as the module timer does: test_usb_run_until() calls led_usb_session_advance() at
 * each deadline. Every change of level is recorded with its time.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/settings_service.h>
#include <tessera/usb_transport.h>

#include "led_indication.h"
#include "led_usb_session.h"

#define TEST_USB_EDGES_MAX         32
#define TEST_USB_DEADLINE_RUNS_MAX 64

/** An edge of LED-3: its time and the new level. */
struct test_usb_edge {
	int64_t time_ms;
	bool on;
};

/** Every state of the USB device. */
static const enum usb_transport_state test_usb_states[] = {
	USB_TRANSPORT_STATE_DETACHED,   USB_TRANSPORT_STATE_ATTACHED,
	USB_TRANSPORT_STATE_CONFIGURED, USB_TRANSPORT_STATE_SESSION_OPEN,
	USB_TRANSPORT_STATE_SUSPENDED,
};

/** Every lifecycle state of the application. */
static const enum application_lifecycle_state test_usb_lifecycle_states[] = {
	APPLICATION_LIFECYCLE_STATE_INIT,       APPLICATION_LIFECYCLE_STATE_RUN,
	APPLICATION_LIFECYCLE_STATE_ERROR,      APPLICATION_LIFECYCLE_STATE_REVERT,
	APPLICATION_LIFECYCLE_STATE_REBOOT,     APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
	APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF, APPLICATION_LIFECYCLE_STATE_ERASE,
};

static struct led_usb_session usb_session;
static struct led_usb_session_output usb_output;
static struct test_usb_edge usb_edges[TEST_USB_EDGES_MAX];
static size_t usb_edge_count;
static bool usb_level;

/**
 * @brief Record the edge of a call, if the level changed.
 *
 * @param time_ms Time passed to the call.
 */
static void test_usb_record(int64_t time_ms)
{
	if (usb_output.on != usb_level) {
		zassert_true(usb_edge_count < ARRAY_SIZE(usb_edges), "too many edges");
		usb_edges[usb_edge_count].time_ms = time_ms;
		usb_edges[usb_edge_count].on = usb_output.on;
		usb_edge_count++;
		usb_level = usb_output.on;
	}
}

/**
 * @brief Run the deadlines up to a time, included.
 *
 * @param time_ms Time.
 */
static void test_usb_run_until(int64_t time_ms)
{
	for (int run = 0; run < TEST_USB_DEADLINE_RUNS_MAX; run++) {
		const int64_t deadline = usb_output.next_deadline_ms;

		if (deadline > time_ms) {
			return;
		}

		led_usb_session_advance(&usb_session, deadline, &usb_output);
		test_usb_record(deadline);
	}

	zassert_unreachable("the deadline does not move forward");
}

/**
 * @brief Send a state of the USB device.
 *
 * @param time_ms Time of the message.
 * @param state State of the USB device.
 */
static void test_usb_state(int64_t time_ms, enum usb_transport_state state)
{
	const struct usb_transport_state_message message = {
		.state = state,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
	};

	test_usb_run_until(time_ms);
	led_usb_session_on_usb_state(&usb_session, time_ms, &message, &usb_output);
	test_usb_record(time_ms);
}

/**
 * @brief Send a lifecycle state of the application.
 *
 * @param time_ms Time of the message.
 * @param lifecycle_state Lifecycle state.
 */
static void test_usb_lifecycle(int64_t time_ms, enum application_lifecycle_state lifecycle_state)
{
	const struct application_state_message message = {.lifecycle_state = lifecycle_state};

	test_usb_run_until(time_ms);
	led_usb_session_on_application_state(&usb_session, time_ms, &message, &usb_output);
	test_usb_record(time_ms);
}

/**
 * @brief Send the crypto activity.
 *
 * @param time_ms Time of the message.
 * @param busy A crypto operation is in progress.
 */
static void test_usb_crypto(int64_t time_ms, bool busy)
{
	const struct crypto_state_message message = {
		.activity = busy ? CRYPTO_ACTIVITY_BUSY : CRYPTO_ACTIVITY_IDLE,
		.healthy = true,
	};

	test_usb_run_until(time_ms);
	led_usb_session_on_crypto_state(&usb_session, time_ms, &message, &usb_output);
	test_usb_record(time_ms);
}

/**
 * @brief Send the state of Settings.
 *
 * @param time_ms Time of the message.
 * @param writes_pending Changes wait to be written.
 * @param healthy The storage can keep the values.
 */
static void test_usb_settings(int64_t time_ms, bool writes_pending, bool healthy)
{
	const struct settings_state_message message = {
		.healthy = healthy,
		.storage = SETTINGS_SERVICE_STORAGE_LOADED,
		.writes_pending = writes_pending,
	};

	test_usb_run_until(time_ms);
	led_usb_session_on_settings_state(&usb_session, time_ms, &message, &usb_output);
	test_usb_record(time_ms);
}

/**
 * @brief Send a transfer of the host.
 *
 * @param time_ms Time of the transfer.
 */
static void test_usb_transfer(int64_t time_ms)
{
	test_usb_run_until(time_ms);
	led_usb_session_on_transfer(&usb_session, time_ms, &usb_output);
	test_usb_record(time_ms);
}

/**
 * @brief Open a session in Run: the application runs, the host configures the device and powers
 * the card on.
 *
 * @param time_ms Time of the messages.
 */
static void test_usb_open_session(int64_t time_ms)
{
	test_usb_lifecycle(time_ms, APPLICATION_LIFECYCLE_STATE_RUN);
	test_usb_state(time_ms, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_state(time_ms, USB_TRANSPORT_STATE_SESSION_OPEN);
}

/**
 * @brief Check the recorded edges.
 *
 * @param expected Expected edges.
 * @param count Number of expected edges.
 */
static void test_usb_expect_edges(const struct test_usb_edge *expected, size_t count)
{
	zassert_equal(usb_edge_count, count, "%zu edges, %zu expected", usb_edge_count, count);
	for (size_t index = 0U; index < count; index++) {
		zassert_equal(usb_edges[index].time_ms, expected[index].time_ms,
			      "edge %zu at %lld ms, %lld expected", index,
			      (long long)usb_edges[index].time_ms,
			      (long long)expected[index].time_ms);
		zassert_equal(usb_edges[index].on, expected[index].on, "edge %zu level", index);
	}
}

/**
 * @brief Check the level, the lit state and the quiesce state of the last output.
 *
 * @param lit Expected lit state, also the expected level: no pulse runs.
 * @param context Text of the case, for the failure message.
 * @param state State of the USB device of the case.
 * @param lifecycle_state Lifecycle state of the case.
 */
static void test_usb_expect_lit(bool lit, const char *context, enum usb_transport_state state,
				enum application_lifecycle_state lifecycle_state)
{
	const bool quiesced = led_indication_is_transient(lifecycle_state) && !lit;

	zassert_equal(usb_output.lit, lit, "%s: USB state %d, lifecycle %d", context, (int)state,
		      (int)lifecycle_state);
	zassert_equal(usb_output.on, lit, "%s: level", context);
	zassert_equal(usb_output.quiesced, quiesced, "%s: quiesced", context);
	zassert_equal(usb_output.next_deadline_ms, LED_USB_SESSION_NO_DEADLINE, "%s: deadline",
		      context);
}

/**
 * @brief Before each test: LED-3 initialised and off, no edge recorded.
 *
 * @param fixture Unused.
 */
static void test_usb_before(void *fixture)
{
	ARG_UNUSED(fixture);

	led_usb_session_init(&usb_session);
	usb_output = (struct led_usb_session_output){
		.next_deadline_ms = LED_USB_SESSION_NO_DEADLINE,
	};
	usb_edge_count = 0U;
	usb_level = false;
}

ZTEST_SUITE(led_usb_session, NULL, NULL, test_usb_before, NULL, NULL);

ZTEST(led_usb_session, test_init_is_off_with_nothing_due)
{
	led_usb_session_advance(&usb_session, 0, &usb_output);

	zassert_false(usb_output.on);
	zassert_false(usb_output.lit);
	zassert_false(usb_output.quiesced);
	zassert_equal(usb_output.next_deadline_ms, LED_USB_SESSION_NO_DEADLINE);
}

/** @verifies SW-11, FR-07 */
ZTEST(led_usb_session, test_only_a_session_in_run_lights_led_3)
{
	ARRAY_FOR_EACH(test_usb_lifecycle_states, lifecycle_index) {
		ARRAY_FOR_EACH(test_usb_states, state_index) {
			const enum application_lifecycle_state lifecycle_state =
				test_usb_lifecycle_states[lifecycle_index];
			const enum usb_transport_state state = test_usb_states[state_index];

			test_usb_before(NULL);
			test_usb_lifecycle(0, lifecycle_state);
			test_usb_state(0, state);

			test_usb_expect_lit(
				(state == USB_TRANSPORT_STATE_SESSION_OPEN) &&
					(lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN),
				"from off", state, lifecycle_state);
		}
	}
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_wait_keeps_led_3_lit_while_usb_power_is_present)
{
	ARRAY_FOR_EACH(test_usb_lifecycle_states, lifecycle_index) {
		ARRAY_FOR_EACH(test_usb_states, state_index) {
			const enum application_lifecycle_state lifecycle_state =
				test_usb_lifecycle_states[lifecycle_index];
			const enum usb_transport_state state = test_usb_states[state_index];

			test_usb_before(NULL);
			test_usb_open_session(0);
			test_usb_crypto(0, true);
			test_usb_lifecycle(0, lifecycle_state);
			test_usb_state(0, state);

			test_usb_expect_lit(state != USB_TRANSPORT_STATE_DETACHED, "waiting", state,
					    lifecycle_state);

			test_usb_crypto(0, false);

			test_usb_expect_lit(
				(state == USB_TRANSPORT_STATE_SESSION_OPEN) &&
					(lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN),
				"after the wait", state, lifecycle_state);
		}
	}
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_without_wait_led_3_follows_the_session)
{
	ARRAY_FOR_EACH(test_usb_lifecycle_states, lifecycle_index) {
		ARRAY_FOR_EACH(test_usb_states, state_index) {
			const enum application_lifecycle_state lifecycle_state =
				test_usb_lifecycle_states[lifecycle_index];
			const enum usb_transport_state state = test_usb_states[state_index];

			test_usb_before(NULL);
			test_usb_open_session(0);
			test_usb_lifecycle(0, lifecycle_state);
			test_usb_state(0, state);

			test_usb_expect_lit(
				(state == USB_TRANSPORT_STATE_SESSION_OPEN) &&
					(lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN),
				"no wait", state, lifecycle_state);
		}
	}
}

/** @verifies SW-11, FR-07 */
ZTEST(led_usb_session, test_plug_in_with_pcscd_lights_led_3_while_the_card_is_powered)
{
	static const struct test_usb_edge expected[] = {{400, true}, {5400, false}};

	test_usb_lifecycle(0, APPLICATION_LIFECYCLE_STATE_RUN);
	test_usb_state(0, USB_TRANSPORT_STATE_ATTACHED);
	test_usb_state(150, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_state(400, USB_TRANSPORT_STATE_SESSION_OPEN);
	test_usb_state(5400, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_state(6000, USB_TRANSPORT_STATE_DETACHED);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_session_end_waits_for_the_pending_writes)
{
	static const struct test_usb_edge expected[] = {{0, true}, {2090, false}};

	test_usb_open_session(0);
	test_usb_settings(1000, true, true);
	test_usb_state(1300, USB_TRANSPORT_STATE_CONFIGURED);
	zassert_true(usb_output.on);
	test_usb_settings(2090, false, true);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_failed_write_does_not_hold_led_3)
{
	static const struct test_usb_edge expected[] = {
		{0, true}, {300, false}, {1000, true}, {1500, false}};

	/* A write failed before the end of the session. */
	test_usb_open_session(0);
	test_usb_settings(200, true, false);
	test_usb_state(300, USB_TRANSPORT_STATE_CONFIGURED);

	/* The write fails during the wait. */
	test_usb_state(1000, USB_TRANSPORT_STATE_SESSION_OPEN);
	test_usb_settings(1100, true, true);
	test_usb_state(1200, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_settings(1500, true, false);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_host_reset_during_a_crypto_operation_waits_for_its_end)
{
	static const struct test_usb_edge expected[] = {{0, true}, {1037, false}};

	test_usb_open_session(0);
	test_usb_crypto(1000, true);
	test_usb_state(1010, USB_TRANSPORT_STATE_ATTACHED);
	zassert_true(usb_output.on);
	test_usb_crypto(1037, false);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies SW-11, FR-07 */
ZTEST(led_usb_session, test_usb_power_lost_turns_led_3_off_at_once)
{
	static const struct test_usb_edge expected[] = {{0, true}, {1010, false}};

	test_usb_open_session(0);
	test_usb_crypto(1000, true);
	test_usb_settings(1000, true, true);
	test_usb_state(1010, USB_TRANSPORT_STATE_DETACHED);
	test_usb_crypto(1037, false);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_suspend_turns_led_3_off_until_the_resume)
{
	static const struct test_usb_edge expected[] = {
		{0, true}, {1000, false}, {5000, true}, {6040, false}};

	test_usb_open_session(0);
	test_usb_state(1000, USB_TRANSPORT_STATE_SUSPENDED);
	test_usb_state(5000, USB_TRANSPORT_STATE_SESSION_OPEN);

	/* A suspend during a crypto operation waits for its end. */
	test_usb_crypto(6000, true);
	test_usb_state(6010, USB_TRANSPORT_STATE_SUSPENDED);
	test_usb_crypto(6040, false);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_reboot_keeps_led_3_lit_until_the_quiesce_write_ends)
{
	static const struct test_usb_edge expected[] = {{0, true}, {1090, false}};

	test_usb_open_session(0);
	test_usb_settings(500, true, true);
	test_usb_lifecycle(1000, APPLICATION_LIFECYCLE_STATE_REBOOT);
	zassert_true(usb_output.on);
	zassert_false(usb_output.quiesced);
	test_usb_settings(1090, false, true);
	zassert_true(usb_output.quiesced);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_error_ends_the_session_after_the_wait)
{
	static const struct test_usb_edge expected[] = {{0, true}, {1050, false}};

	test_usb_open_session(0);
	test_usb_crypto(1000, true);
	test_usb_lifecycle(1010, APPLICATION_LIFECYCLE_STATE_ERROR);
	test_usb_state(1020, USB_TRANSPORT_STATE_CONFIGURED);
	zassert_true(usb_output.on);
	test_usb_crypto(1050, false);
	zassert_false(usb_output.quiesced);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies SW-11 */
ZTEST(led_usb_session, test_wait_never_lights_led_3)
{
	static const struct test_usb_edge expected[] = {{1000, true}, {3000, false}};

	test_usb_lifecycle(0, APPLICATION_LIFECYCLE_STATE_RUN);
	test_usb_state(0, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_crypto(100, true);
	test_usb_settings(200, true, true);

	test_usb_state(1000, USB_TRANSPORT_STATE_SESSION_OPEN);
	test_usb_state(2000, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_crypto(2500, false);
	test_usb_settings(3000, false, true);

	/* The wait has ended: a new operation does not light LED-3 again. */
	test_usb_crypto(4000, true);
	test_usb_settings(4100, true, true);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies FR-07 */
ZTEST(led_usb_session, test_transfer_turns_led_3_off_for_a_pulse)
{
	static const struct test_usb_edge expected[] = {
		{0, true}, {1000, false}, {1000 + LED_USB_SESSION_PULSE_OFF_MS, true}};

	test_usb_open_session(0);
	test_usb_transfer(1000);
	zassert_equal(usb_output.next_deadline_ms, 1000 + LED_USB_SESSION_PULSE_OFF_MS);
	zassert_true(usb_output.lit);

	/* A call before the end keeps the pulse. */
	test_usb_crypto(1020, true);
	zassert_false(usb_output.on);
	zassert_equal(usb_output.next_deadline_ms, 1000 + LED_USB_SESSION_PULSE_OFF_MS);

	test_usb_run_until(2000);
	zassert_equal(usb_output.next_deadline_ms, LED_USB_SESSION_NO_DEADLINE);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies FR-07 */
ZTEST(led_usb_session, test_transfers_pulse_at_most_once_per_period)
{
	static const struct test_usb_edge expected[] = {
		{0, true},    {1000, false}, {1050, true}, {1100, false},
		{1150, true}, {1200, false}, {1250, true},
	};

	test_usb_open_session(0);
	for (int64_t time_ms = 1000; time_ms < 1300; time_ms += 10) {
		test_usb_transfer(time_ms);
	}
	test_usb_run_until(2000);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies FR-07 */
ZTEST(led_usb_session, test_transfer_out_of_the_session_shows_no_pulse)
{
	static const struct test_usb_edge expected[] = {{1000, true}};

	/* LED-3 off: a transfer before the card is powered on. */
	test_usb_lifecycle(0, APPLICATION_LIFECYCLE_STATE_RUN);
	test_usb_state(0, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_transfer(500);
	zassert_equal(usb_output.next_deadline_ms, LED_USB_SESSION_NO_DEADLINE);

	/* LED-3 lit by the wait only. */
	test_usb_state(1000, USB_TRANSPORT_STATE_SESSION_OPEN);
	test_usb_crypto(1100, true);
	test_usb_state(1200, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_transfer(1300);
	zassert_true(usb_output.on);
	zassert_equal(usb_output.next_deadline_ms, LED_USB_SESSION_NO_DEADLINE);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies FR-07 */
ZTEST(led_usb_session, test_session_end_cancels_the_pulse)
{
	static const struct test_usb_edge expected[] = {
		{0, true}, {1000, false}, {2000, true}, {3000, false}, {3010, true}};

	/* Without a wait LED-3 stays off. */
	test_usb_open_session(0);
	test_usb_transfer(1000);
	test_usb_state(1010, USB_TRANSPORT_STATE_CONFIGURED);
	zassert_equal(usb_output.next_deadline_ms, LED_USB_SESSION_NO_DEADLINE);

	/* With a wait LED-3 is lit at once, without the rest of the pulse. */
	test_usb_state(2000, USB_TRANSPORT_STATE_SESSION_OPEN);
	test_usb_transfer(3000);
	test_usb_crypto(3005, true);
	test_usb_state(3010, USB_TRANSPORT_STATE_SUSPENDED);
	zassert_equal(usb_output.next_deadline_ms, LED_USB_SESSION_NO_DEADLINE);
	test_usb_run_until(4000);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}

/** @verifies FR-07 */
ZTEST(led_usb_session, test_new_session_pulses_at_once)
{
	static const struct test_usb_edge expected[] = {
		{0, true},
		{1000, false},
		{1020, true},
		{1030, false},
		{1030 + LED_USB_SESSION_PULSE_OFF_MS, true},
	};

	test_usb_open_session(0);
	test_usb_transfer(1000);
	test_usb_state(1010, USB_TRANSPORT_STATE_CONFIGURED);
	test_usb_state(1020, USB_TRANSPORT_STATE_SESSION_OPEN);
	test_usb_transfer(1030);
	test_usb_run_until(2000);

	test_usb_expect_edges(expected, ARRAY_SIZE(expected));
}
