/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the input service: gesture recogniser.
 *
 * The tests drive one recogniser with press and release times, in milliseconds, and run its
 * deadlines as the module timer does: test_press() and test_release() first run every deadline
 * before their time. The *_late variants run none, as when the timer is late. Every event is
 * recorded with the time of the call that returned it.
 *
 * The timing edges follow the Kconfig thresholds of the suite, the defaults: long press 1 s,
 * discarded press 3 s, extra-long press 5 s, sequence gap 400 ms, password pause 1.5 s.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/input_service.h>

#include "input_service_recogniser.h"

#define TEST_START_MS      10000
#define TEST_LONG_MS       CONFIG_TESSERA_INPUT_SERVICE_LONG_PRESS_MS
#define TEST_DISCARDED_MS  CONFIG_TESSERA_INPUT_SERVICE_DISCARDED_PRESS_MS
#define TEST_EXTRA_LONG_MS CONFIG_TESSERA_INPUT_SERVICE_EXTRA_LONG_PRESS_MS
#define TEST_GAP_MS        CONFIG_TESSERA_INPUT_SERVICE_SEQUENCE_GAP_MS
#define TEST_PAUSE_MS      CONFIG_TESSERA_INPUT_SERVICE_PASSWORD_PAUSE_MS

/* Durations of a short and of a long press, away from the thresholds. */
#define TEST_SHORT_HELD_MS 100
#define TEST_LONG_HELD_MS  (TEST_LONG_MS + 500)

#define TEST_RECORDED_EVENTS_MAX 48
#define TEST_PRESSES_MAX         6
#define TEST_GESTURES_MAX        3
#define TEST_DEADLINE_RUNS_MAX   16

/* A short press and a long press that start a gap after the previous release. */
#define TEST_SHORT_PRESS_AFTER(gap) {(gap), TEST_SHORT_HELD_MS}
#define TEST_LONG_PRESS_AFTER(gap)  {(gap), TEST_LONG_HELD_MS}

/** An event and the time of the call that returned it. */
struct test_recorded_event {
	int64_t time_ms;
	struct input_service_event_message message;
};

/** A press of a test sequence. */
struct test_press {
	/** Time from the previous release to the press. Ignored for the first press. */
	int64_t gap_ms;
	/** Time from the press to the release. */
	int64_t held_ms;
};

/** A sequence of presses and the gestures it gives. */
struct test_sequence {
	const char *name;
	struct test_press presses[TEST_PRESSES_MAX];
	size_t press_count;
	enum input_service_gesture gestures[TEST_GESTURES_MAX];
	size_t gesture_count;
};

static struct input_service_recogniser recogniser;
static struct test_recorded_event recorded_events[TEST_RECORDED_EVENTS_MAX];
static size_t recorded_event_count;

/**
 * @brief Record the events of a call.
 *
 * @param time_ms Time passed to the call.
 * @param output Events returned by the call.
 */
static void test_record(int64_t time_ms, const struct input_service_recogniser_output *output)
{
	zassert_true(output->count <= INPUT_SERVICE_RECOGNISER_EVENTS_MAX);

	for (size_t index = 0; index < output->count; index++) {
		zassert_true(recorded_event_count < ARRAY_SIZE(recorded_events), "too many events");
		recorded_events[recorded_event_count].time_ms = time_ms;
		recorded_events[recorded_event_count].message = output->events[index];
		recorded_event_count++;
	}
}

/**
 * @brief Reset the recogniser and the recorded events.
 *
 * @param button Button of the recogniser.
 */
static void test_reset(enum input_service_button button)
{
	input_service_recogniser_init(&recogniser, button);
	recorded_event_count = 0;
}

/**
 * @brief Run the deadlines due before a time, as the module timer does.
 *
 * @param time_ms Time: deadlines strictly before it run.
 */
static void test_run_deadlines_before(int64_t time_ms)
{
	struct input_service_recogniser_output output;

	for (int run = 0; run < TEST_DEADLINE_RUNS_MAX; run++) {
		const int64_t deadline = input_service_recogniser_next_deadline(&recogniser);

		if (deadline >= time_ms) {
			return;
		}

		input_service_recogniser_advance(&recogniser, deadline, &output);
		test_record(deadline, &output);
	}

	zassert_unreachable("the deadline does not move forward");
}

/** @brief Run every pending deadline. */
static void test_run_all_deadlines(void)
{
	test_run_deadlines_before(INPUT_SERVICE_RECOGNISER_NO_DEADLINE);
}

/**
 * @brief Press the button without running the deadlines before.
 *
 * @param time_ms Time of the press.
 */
static void test_press_late(int64_t time_ms)
{
	struct input_service_recogniser_output output;

	input_service_recogniser_press(&recogniser, time_ms, &output);
	test_record(time_ms, &output);
}

/**
 * @brief Release the button without running the deadlines before.
 *
 * @param time_ms Time of the release.
 */
static void test_release_late(int64_t time_ms)
{
	struct input_service_recogniser_output output;

	input_service_recogniser_release(&recogniser, time_ms, &output);
	test_record(time_ms, &output);
}

/**
 * @brief Run the deadlines before a time, then press the button.
 *
 * @param time_ms Time of the press.
 */
static void test_press(int64_t time_ms)
{
	test_run_deadlines_before(time_ms);
	test_press_late(time_ms);
}

/**
 * @brief Run the deadlines before a time, then release the button.
 *
 * @param time_ms Time of the release.
 */
static void test_release(int64_t time_ms)
{
	test_run_deadlines_before(time_ms);
	test_release_late(time_ms);
}

/**
 * @brief Press and release the button.
 *
 * @param press_time_ms Time of the press.
 * @param held_ms Time from the press to the release.
 *
 * @return Time of the release.
 */
static int64_t test_click(int64_t press_time_ms, int64_t held_ms)
{
	test_press(press_time_ms);
	test_release(press_time_ms + held_ms);

	return press_time_ms + held_ms;
}

/**
 * @brief Number of recorded gesture events.
 *
 * @return Gesture count.
 */
static size_t test_gesture_count(void)
{
	size_t count = 0;

	for (size_t index = 0; index < recorded_event_count; index++) {
		if (recorded_events[index].message.type == INPUT_SERVICE_EVENT_TYPE_GESTURE) {
			count++;
		}
	}

	return count;
}

/**
 * @brief Find a recorded gesture event.
 *
 * @param position Position among the gesture events, from 0.
 *
 * @return The recorded event.
 */
static const struct test_recorded_event *test_gesture_event(size_t position)
{
	size_t found = 0;

	for (size_t index = 0; index < recorded_event_count; index++) {
		if (recorded_events[index].message.type != INPUT_SERVICE_EVENT_TYPE_GESTURE) {
			continue;
		}
		if (found == position) {
			return &recorded_events[index];
		}
		found++;
	}

	zassert_unreachable("gesture %zu not recorded", position);

	return NULL;
}

/**
 * @brief Check the only recorded gesture and the time it was recognised.
 *
 * @param gesture Expected gesture.
 * @param time_ms Expected time.
 */
static void test_assert_single_gesture(enum input_service_gesture gesture, int64_t time_ms)
{
	const struct test_recorded_event *event;

	zassert_equal(test_gesture_count(), 1, "%zu gestures recorded", test_gesture_count());
	event = test_gesture_event(0);
	zassert_equal(event->message.gesture, gesture, "gesture %d, expected %d",
		      event->message.gesture, gesture);
	zassert_equal(event->time_ms, time_ms, "recognised at %lld, expected %lld",
		      (long long)event->time_ms, (long long)time_ms);
}

/**
 * @brief Check the recorded press phases, in order.
 *
 * @param phases Expected phases.
 * @param count Number of expected phases.
 */
static void test_assert_phases(const enum input_service_press_phase *phases, size_t count)
{
	size_t found = 0;

	for (size_t index = 0; index < recorded_event_count; index++) {
		const struct input_service_event_message *message = &recorded_events[index].message;

		if (message->type != INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE) {
			continue;
		}
		zassert_true(found < count, "more phases than expected");
		zassert_equal(message->phase, phases[found], "phase %zu is %d, expected %d", found,
			      message->phase, phases[found]);
		found++;
	}

	zassert_equal(found, count, "%zu phases, expected %zu", found, count);
}

/**
 * @brief Run a sequence of presses to its end and check its gestures.
 *
 * @param sequence Sequence.
 */
static void test_run_sequence(const struct test_sequence *sequence)
{
	int64_t time_ms = TEST_START_MS;

	test_reset(INPUT_SERVICE_BUTTON_BOOT);

	for (size_t index = 0; index < sequence->press_count; index++) {
		const struct test_press *press = &sequence->presses[index];

		if (index > 0) {
			time_ms += press->gap_ms;
		}
		time_ms = test_click(time_ms, press->held_ms);
	}
	test_run_all_deadlines();

	zassert_equal(test_gesture_count(), sequence->gesture_count,
		      "%s: %zu gestures, expected %zu", sequence->name, test_gesture_count(),
		      sequence->gesture_count);
	for (size_t index = 0; index < sequence->gesture_count; index++) {
		zassert_equal(test_gesture_event(index)->message.gesture, sequence->gestures[index],
			      "%s: gesture %zu is %d, expected %d", sequence->name, index,
			      test_gesture_event(index)->message.gesture,
			      sequence->gestures[index]);
	}
}

/**
 * @brief Run every sequence of a table.
 *
 * @param sequences Sequences.
 * @param count Number of sequences.
 */
static void test_run_sequences(const struct test_sequence *sequences, size_t count)
{
	for (size_t index = 0; index < count; index++) {
		test_run_sequence(&sequences[index]);
	}
}

/**
 * @brief Before each test: a released recogniser of BOOT and no recorded event.
 *
 * @param fixture Unused.
 */
static void recogniser_before(void *fixture)
{
	ARG_UNUSED(fixture);
	test_reset(INPUT_SERVICE_BUTTON_BOOT);
}

ZTEST_SUITE(input_service_recogniser, NULL, NULL, recogniser_before, NULL, NULL);

/** @verifies SW-10 */
ZTEST(input_service_recogniser, test_every_gesture_is_recognised)
{
	static const struct test_sequence sequences[] = {
		{"short press",
		 {TEST_SHORT_PRESS_AFTER(0)},
		 1,
		 {INPUT_SERVICE_GESTURE_SHORT_PRESS},
		 1},
		{"double press",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 2,
		 {INPUT_SERVICE_GESTURE_DOUBLE_PRESS},
		 1},
		{"long press",
		 {TEST_LONG_PRESS_AFTER(0)},
		 1,
		 {INPUT_SERVICE_GESTURE_LONG_PRESS},
		 1},
		{"extra-long press",
		 {{0, TEST_EXTRA_LONG_MS + 100}},
		 1,
		 {INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS},
		 1},
		{"password gesture",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 300)},
		 3,
		 {INPUT_SERVICE_GESTURE_PASSWORD},
		 1},
		{"second password gesture",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 300), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 4,
		 {INPUT_SERVICE_GESTURE_SECOND_PASSWORD},
		 1},
		{"short then long press",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_LONG_PRESS_AFTER(TEST_GAP_MS)},
		 2,
		 {INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS},
		 1},
		{"multiple press of three",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 3,
		 {INPUT_SERVICE_GESTURE_MULTIPLE_PRESS},
		 1},
		{"multiple press of five",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(100), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 5,
		 {INPUT_SERVICE_GESTURE_MULTIPLE_PRESS},
		 1},
	};

	test_run_sequences(sequences, ARRAY_SIZE(sequences));
}

/** @verifies SW-10 */
ZTEST(input_service_recogniser, test_sequences_without_a_gesture_are_discarded_whole)
{
	static const struct test_sequence sequences[] = {
		{"discarded press", {{0, TEST_DISCARDED_MS + 500}}, 1, {0}, 0},
		{"long press, then a short press",
		 {TEST_LONG_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 2,
		 {0},
		 0},
		{"long press, then a long press",
		 {TEST_LONG_PRESS_AFTER(0), TEST_LONG_PRESS_AFTER(TEST_GAP_MS)},
		 2,
		 {0},
		 0},
		{"double press, then a long press",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_LONG_PRESS_AFTER(100)},
		 3,
		 {0},
		 0},
		{"double press, a pause, then a long press",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_LONG_PRESS_AFTER(TEST_GAP_MS + 300)},
		 3,
		 {0},
		 0},
		{"short press, then an extra-long press",
		 {TEST_SHORT_PRESS_AFTER(0), {TEST_GAP_MS, TEST_EXTRA_LONG_MS + 100}},
		 2,
		 {0},
		 0},
		{"short then long press, then a short press",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_LONG_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(100)},
		 3,
		 {0},
		 0},
		{"second password gesture, then a short press",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 300), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 5,
		 {0},
		 0},
		{"password gesture, then a long press",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 300), TEST_LONG_PRESS_AFTER(100)},
		 4,
		 {0},
		 0},
		{"multiple press, then a long press",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(100), TEST_LONG_PRESS_AFTER(100)},
		 4,
		 {0},
		 0},
		{"discarded press, then a short press",
		 {{0, TEST_DISCARDED_MS + 500}, TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 2,
		 {0},
		 0},
	};

	test_run_sequences(sequences, ARRAY_SIZE(sequences));
}

/** @verifies SW-10 */
ZTEST(input_service_recogniser, test_press_class_follows_the_held_time_thresholds)
{
	static const struct test_sequence sequences[] = {
		{"just below the long press threshold",
		 {{0, TEST_LONG_MS - 1}},
		 1,
		 {INPUT_SERVICE_GESTURE_SHORT_PRESS},
		 1},
		{"at the long press threshold",
		 {{0, TEST_LONG_MS}},
		 1,
		 {INPUT_SERVICE_GESTURE_LONG_PRESS},
		 1},
		{"just below the discarded press threshold",
		 {{0, TEST_DISCARDED_MS - 1}},
		 1,
		 {INPUT_SERVICE_GESTURE_LONG_PRESS},
		 1},
		{"at the discarded press threshold", {{0, TEST_DISCARDED_MS}}, 1, {0}, 0},
		{"just below the extra-long press threshold",
		 {{0, TEST_EXTRA_LONG_MS - 1}},
		 1,
		 {0},
		 0},
		{"at the extra-long press threshold",
		 {{0, TEST_EXTRA_LONG_MS}},
		 1,
		 {INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS},
		 1},
	};

	test_run_sequences(sequences, ARRAY_SIZE(sequences));
}

/** @verifies SW-10 */
ZTEST(input_service_recogniser, test_sequence_gap_boundary)
{
	static const struct test_sequence sequences[] = {
		{"second press at the gap",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 2,
		 {INPUT_SERVICE_GESTURE_DOUBLE_PRESS},
		 1},
		{"second press just after the gap",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 1)},
		 2,
		 {INPUT_SERVICE_GESTURE_SHORT_PRESS, INPUT_SERVICE_GESTURE_SHORT_PRESS},
		 2},
		{"long press after a short press, just after the gap",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_LONG_PRESS_AFTER(TEST_GAP_MS + 1)},
		 2,
		 {INPUT_SERVICE_GESTURE_SHORT_PRESS, INPUT_SERVICE_GESTURE_LONG_PRESS},
		 2},
		{"short press just after the gap that follows a long press",
		 {TEST_LONG_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 1)},
		 2,
		 {INPUT_SERVICE_GESTURE_LONG_PRESS, INPUT_SERVICE_GESTURE_SHORT_PRESS},
		 2},
	};

	test_run_sequences(sequences, ARRAY_SIZE(sequences));
}

/** @verifies SW-10 */
ZTEST(input_service_recogniser, test_password_pause_boundaries)
{
	static const struct test_sequence sequences[] = {
		{"third press at the gap",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS)},
		 3,
		 {INPUT_SERVICE_GESTURE_MULTIPLE_PRESS},
		 1},
		{"third press just after the gap",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 1)},
		 3,
		 {INPUT_SERVICE_GESTURE_PASSWORD},
		 1},
		{"third press at the longest pause",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_PAUSE_MS)},
		 3,
		 {INPUT_SERVICE_GESTURE_PASSWORD},
		 1},
		{"third press just after the longest pause",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_PAUSE_MS + 1)},
		 3,
		 {INPUT_SERVICE_GESTURE_DOUBLE_PRESS, INPUT_SERVICE_GESTURE_SHORT_PRESS},
		 2},
		{"fourth press just after the gap: two gestures",
		 {TEST_SHORT_PRESS_AFTER(0), TEST_SHORT_PRESS_AFTER(100),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 300),
		  TEST_SHORT_PRESS_AFTER(TEST_GAP_MS + 1)},
		 4,
		 {INPUT_SERVICE_GESTURE_PASSWORD, INPUT_SERVICE_GESTURE_SHORT_PRESS},
		 2},
		{"third press of a password gesture held long",
		 {TEST_SHORT_PRESS_AFTER(0),
		  TEST_SHORT_PRESS_AFTER(100),
		  {TEST_GAP_MS + 300, TEST_LONG_MS}},
		 3,
		 {0},
		 0},
	};

	test_run_sequences(sequences, ARRAY_SIZE(sequences));
}

/** @verifies SW-10 */
ZTEST(input_service_recogniser, test_gestures_are_recognised_at_the_end_of_the_sequence)
{
	int64_t release_ms = test_click(TEST_START_MS, TEST_SHORT_HELD_MS);

	test_run_deadlines_before(release_ms + TEST_GAP_MS + 1);
	zassert_equal(test_gesture_count(), 0, "short press recognised before the end of the gap");
	test_run_all_deadlines();
	test_assert_single_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS, release_ms + TEST_GAP_MS + 1);

	/* A double press waits for the longest pause of the password gesture. */
	test_reset(INPUT_SERVICE_BUTTON_BOOT);
	release_ms = test_click(TEST_START_MS, TEST_SHORT_HELD_MS);
	release_ms = test_click(release_ms + TEST_GAP_MS, TEST_SHORT_HELD_MS);
	test_run_deadlines_before(release_ms + TEST_PAUSE_MS + 1);
	zassert_equal(test_gesture_count(), 0, "double press recognised before the longest pause");
	test_run_all_deadlines();
	test_assert_single_gesture(INPUT_SERVICE_GESTURE_DOUBLE_PRESS,
				   release_ms + TEST_PAUSE_MS + 1);
}

/** @verifies SW-10 */
ZTEST(input_service_recogniser, test_extra_long_press_is_recognised_while_held)
{
	static const enum input_service_press_phase phases[] = {
		INPUT_SERVICE_PRESS_PHASE_PRESSED,   INPUT_SERVICE_PRESS_PHASE_LONG,
		INPUT_SERVICE_PRESS_PHASE_DISCARDED, INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG,
		INPUT_SERVICE_PRESS_PHASE_RELEASED,
	};
	const int64_t release_ms = TEST_START_MS + TEST_EXTRA_LONG_MS + 2000;

	test_press(TEST_START_MS);
	test_run_deadlines_before(TEST_START_MS + TEST_EXTRA_LONG_MS);
	zassert_equal(test_gesture_count(), 0, "extra-long press recognised too early");
	test_run_deadlines_before(TEST_START_MS + TEST_EXTRA_LONG_MS + 1);
	test_assert_single_gesture(INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS,
				   TEST_START_MS + TEST_EXTRA_LONG_MS);
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      INPUT_SERVICE_RECOGNISER_NO_DEADLINE);

	/* The release ends nothing more, and a press within the gap starts a new sequence. */
	test_release(release_ms);
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      INPUT_SERVICE_RECOGNISER_NO_DEADLINE);
	test_assert_phases(phases, ARRAY_SIZE(phases));

	(void)test_click(release_ms + 100, TEST_SHORT_HELD_MS);
	test_run_all_deadlines();
	zassert_equal(test_gesture_count(), 2);
	zassert_equal(test_gesture_event(1)->message.gesture, INPUT_SERVICE_GESTURE_SHORT_PRESS);
}

ZTEST(input_service_recogniser, test_press_phases_follow_the_held_time)
{
	static const enum input_service_press_phase phases[] = {
		INPUT_SERVICE_PRESS_PHASE_PRESSED,
		INPUT_SERVICE_PRESS_PHASE_LONG,
		INPUT_SERVICE_PRESS_PHASE_DISCARDED,
		INPUT_SERVICE_PRESS_PHASE_RELEASED,
	};

	(void)test_click(TEST_START_MS, TEST_DISCARDED_MS + 500);
	test_run_all_deadlines();

	test_assert_phases(phases, ARRAY_SIZE(phases));
	zassert_equal(recorded_events[1].time_ms, TEST_START_MS + TEST_LONG_MS);
	zassert_equal(recorded_events[2].time_ms, TEST_START_MS + TEST_DISCARDED_MS);
	zassert_equal(test_gesture_count(), 0);
}

ZTEST(input_service_recogniser, test_release_without_a_known_press_gives_no_event)
{
	/* A press that was already active when the service started. */
	test_release(TEST_START_MS);
	zassert_equal(recorded_event_count, 0);
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      INPUT_SERVICE_RECOGNISER_NO_DEADLINE);

	(void)test_click(TEST_START_MS + 100, TEST_SHORT_HELD_MS);
	test_run_all_deadlines();
	test_assert_single_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS,
				   TEST_START_MS + 100 + TEST_SHORT_HELD_MS + TEST_GAP_MS + 1);
}

ZTEST(input_service_recogniser, test_press_while_held_gives_no_event)
{
	test_press(TEST_START_MS);
	test_press(TEST_START_MS + 50);
	zassert_equal(recorded_event_count, 1);

	test_release(TEST_START_MS + TEST_SHORT_HELD_MS);
	test_run_all_deadlines();
	test_assert_single_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS,
				   TEST_START_MS + TEST_SHORT_HELD_MS + TEST_GAP_MS + 1);
}

/** @verifies SW-10 */
ZTEST(input_service_recogniser, test_late_deadlines_give_the_same_events)
{
	static const enum input_service_press_phase phases[] = {
		INPUT_SERVICE_PRESS_PHASE_PRESSED,   INPUT_SERVICE_PRESS_PHASE_LONG,
		INPUT_SERVICE_PRESS_PHASE_DISCARDED, INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG,
		INPUT_SERVICE_PRESS_PHASE_RELEASED,
	};
	struct input_service_recogniser_output output;
	int64_t release_ms = TEST_START_MS + TEST_EXTRA_LONG_MS + 10;

	/* Every threshold and the gesture come with the release: the largest output. */
	test_press_late(TEST_START_MS);
	input_service_recogniser_release(&recogniser, release_ms, &output);
	zassert_equal(output.count, INPUT_SERVICE_RECOGNISER_EVENTS_MAX);
	test_record(release_ms, &output);
	test_assert_phases(phases, ARRAY_SIZE(phases));
	test_assert_single_gesture(INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, release_ms);

	/* The end of a sequence comes with the next press, before its pressed phase. */
	test_reset(INPUT_SERVICE_BUTTON_BOOT);
	test_press_late(TEST_START_MS);
	release_ms = TEST_START_MS + TEST_LONG_HELD_MS;
	test_release_late(release_ms);
	input_service_recogniser_press(&recogniser, release_ms + TEST_GAP_MS + 1, &output);
	zassert_equal(output.count, 2);
	zassert_equal(output.events[0].type, INPUT_SERVICE_EVENT_TYPE_GESTURE);
	zassert_equal(output.events[0].gesture, INPUT_SERVICE_GESTURE_LONG_PRESS);
	zassert_equal(output.events[1].type, INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE);
	zassert_equal(output.events[1].phase, INPUT_SERVICE_PRESS_PHASE_PRESSED);
}

ZTEST(input_service_recogniser, test_next_deadline_follows_the_press_and_the_sequence)
{
	int64_t release_ms;

	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      INPUT_SERVICE_RECOGNISER_NO_DEADLINE);

	test_press(TEST_START_MS);
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      TEST_START_MS + TEST_LONG_MS);
	test_run_deadlines_before(TEST_START_MS + TEST_LONG_MS + 1);
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      TEST_START_MS + TEST_DISCARDED_MS);
	test_run_deadlines_before(TEST_START_MS + TEST_DISCARDED_MS + 1);
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      TEST_START_MS + TEST_EXTRA_LONG_MS);

	test_reset(INPUT_SERVICE_BUTTON_BOOT);
	release_ms = test_click(TEST_START_MS, TEST_SHORT_HELD_MS);
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      release_ms + TEST_GAP_MS + 1);
	release_ms = test_click(release_ms + 100, TEST_SHORT_HELD_MS);
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      release_ms + TEST_PAUSE_MS + 1);
	test_run_all_deadlines();
	zassert_equal(input_service_recogniser_next_deadline(&recogniser),
		      INPUT_SERVICE_RECOGNISER_NO_DEADLINE);
}

ZTEST(input_service_recogniser, test_events_carry_the_button_of_the_recogniser)
{
	test_reset(INPUT_SERVICE_BUTTON_USER);
	(void)test_click(TEST_START_MS, TEST_SHORT_HELD_MS);
	test_run_all_deadlines();

	zassert_equal(recorded_event_count, 3);
	for (size_t index = 0; index < recorded_event_count; index++) {
		zassert_equal(recorded_events[index].message.button, INPUT_SERVICE_BUTTON_USER);
	}
}
