/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup input_service
 * @brief Input service: gesture recogniser of one button.
 *
 * See input_service_recogniser.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <tessera/input_service.h>

#include "input_service_recogniser.h"

BUILD_ASSERT(CONFIG_TESSERA_INPUT_SERVICE_LONG_PRESS_MS <
		     CONFIG_TESSERA_INPUT_SERVICE_DISCARDED_PRESS_MS,
	     "The discarded press threshold must be above the long press threshold");
BUILD_ASSERT(CONFIG_TESSERA_INPUT_SERVICE_DISCARDED_PRESS_MS <
		     CONFIG_TESSERA_INPUT_SERVICE_EXTRA_LONG_PRESS_MS,
	     "The extra-long press threshold must be above the discarded press threshold");
BUILD_ASSERT(CONFIG_TESSERA_INPUT_SERVICE_SEQUENCE_GAP_MS <
		     CONFIG_TESSERA_INPUT_SERVICE_PASSWORD_PAUSE_MS,
	     "The password pause must be above the sequence gap");

/** Class of a press: the number of press thresholds it reached. */
enum input_service_recogniser_press_class {
	/** Released before the long press threshold. */
	INPUT_SERVICE_RECOGNISER_PRESS_CLASS_SHORT,
	/** Released between the long and the discarded press thresholds. */
	INPUT_SERVICE_RECOGNISER_PRESS_CLASS_LONG,
	/** Released between the discarded and the extra-long press thresholds. */
	INPUT_SERVICE_RECOGNISER_PRESS_CLASS_DISCARDED,
	/** Held up to the extra-long press threshold. */
	INPUT_SERVICE_RECOGNISER_PRESS_CLASS_EXTRA_LONG,
};

/** Number of press thresholds: a press that reached all of them is extra-long. */
#define INPUT_SERVICE_RECOGNISER_PRESS_THRESHOLD_COUNT 3U

/** A press threshold and the phase reported when a press reaches it. */
struct input_service_recogniser_press_threshold {
	/** Time from the press. */
	int64_t time_ms;
	/** Phase reported. */
	enum input_service_press_phase phase;
};

/** Press thresholds, in increasing order. */
static const struct input_service_recogniser_press_threshold
	input_service_recogniser_press_thresholds[] = {
		{CONFIG_TESSERA_INPUT_SERVICE_LONG_PRESS_MS, INPUT_SERVICE_PRESS_PHASE_LONG},
		{CONFIG_TESSERA_INPUT_SERVICE_DISCARDED_PRESS_MS,
		 INPUT_SERVICE_PRESS_PHASE_DISCARDED},
		{CONFIG_TESSERA_INPUT_SERVICE_EXTRA_LONG_PRESS_MS,
		 INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG},
};

BUILD_ASSERT(ARRAY_SIZE(input_service_recogniser_press_thresholds) ==
		     INPUT_SERVICE_RECOGNISER_PRESS_THRESHOLD_COUNT,
	     "One press threshold per press class above short");

/**
 * @brief Append an event to the output.
 *
 * @param recogniser Recogniser, for the button.
 * @param[in,out] output Output.
 * @param type Type of the event.
 * @param phase Phase, for a press phase event.
 * @param gesture Gesture, for a gesture event.
 */
static void input_service_recogniser_emit(const struct input_service_recogniser *recogniser,
					  struct input_service_recogniser_output *output,
					  enum input_service_event_type type,
					  enum input_service_press_phase phase,
					  enum input_service_gesture gesture)
{
	__ASSERT_NO_MSG(output->count < ARRAY_SIZE(output->events));

	output->events[output->count] = (struct input_service_event_message){
		.button = recogniser->button,
		.type = type,
		.phase = phase,
		.gesture = gesture,
	};
	output->count++;
}

/**
 * @brief Append a press phase event to the output.
 *
 * @param recogniser Recogniser.
 * @param[in,out] output Output.
 * @param phase Phase.
 */
static void input_service_recogniser_emit_phase(const struct input_service_recogniser *recogniser,
						struct input_service_recogniser_output *output,
						enum input_service_press_phase phase)
{
	input_service_recogniser_emit(recogniser, output, INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE,
				      phase, INPUT_SERVICE_GESTURE_SHORT_PRESS);
}

/**
 * @brief Append a gesture event to the output.
 *
 * @param recogniser Recogniser.
 * @param[in,out] output Output.
 * @param gesture Gesture.
 */
static void input_service_recogniser_emit_gesture(const struct input_service_recogniser *recogniser,
						  struct input_service_recogniser_output *output,
						  enum input_service_gesture gesture)
{
	input_service_recogniser_emit(recogniser, output, INPUT_SERVICE_EVENT_TYPE_GESTURE,
				      INPUT_SERVICE_PRESS_PHASE_PRESSED, gesture);
}

/**
 * @brief Gesture of a complete sequence.
 *
 * @param sequence Sequence.
 * @param[out] gesture Gesture of the sequence.
 *
 * @retval true  The sequence is a gesture.
 * @retval false The sequence matches no gesture.
 */
static bool
input_service_recogniser_sequence_gesture(enum input_service_recogniser_sequence sequence,
					  enum input_service_gesture *gesture)
{
	switch (sequence) {
	case INPUT_SERVICE_RECOGNISER_SEQUENCE_SHORT_PRESS:
		*gesture = INPUT_SERVICE_GESTURE_SHORT_PRESS;
		return true;
	case INPUT_SERVICE_RECOGNISER_SEQUENCE_DOUBLE_PRESS:
		*gesture = INPUT_SERVICE_GESTURE_DOUBLE_PRESS;
		return true;
	case INPUT_SERVICE_RECOGNISER_SEQUENCE_MULTIPLE_PRESS:
		*gesture = INPUT_SERVICE_GESTURE_MULTIPLE_PRESS;
		return true;
	case INPUT_SERVICE_RECOGNISER_SEQUENCE_PASSWORD:
		*gesture = INPUT_SERVICE_GESTURE_PASSWORD;
		return true;
	case INPUT_SERVICE_RECOGNISER_SEQUENCE_SECOND_PASSWORD:
		*gesture = INPUT_SERVICE_GESTURE_SECOND_PASSWORD;
		return true;
	case INPUT_SERVICE_RECOGNISER_SEQUENCE_LONG_PRESS:
		*gesture = INPUT_SERVICE_GESTURE_LONG_PRESS;
		return true;
	case INPUT_SERVICE_RECOGNISER_SEQUENCE_SHORT_THEN_LONG_PRESS:
		*gesture = INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS;
		return true;
	default:
		return false;
	}
}

/**
 * @brief Sequence after a released press.
 *
 * @param sequence Sequence before the press.
 * @param press_class Class of the press.
 * @param after_pause The press followed a double press after a pause.
 *
 * @return New sequence.
 */
static enum input_service_recogniser_sequence
input_service_recogniser_next_sequence(enum input_service_recogniser_sequence sequence,
				       enum input_service_recogniser_press_class press_class,
				       bool after_pause)
{
	if (press_class == INPUT_SERVICE_RECOGNISER_PRESS_CLASS_SHORT) {
		switch (sequence) {
		case INPUT_SERVICE_RECOGNISER_SEQUENCE_IDLE:
			return INPUT_SERVICE_RECOGNISER_SEQUENCE_SHORT_PRESS;
		case INPUT_SERVICE_RECOGNISER_SEQUENCE_SHORT_PRESS:
			return INPUT_SERVICE_RECOGNISER_SEQUENCE_DOUBLE_PRESS;
		case INPUT_SERVICE_RECOGNISER_SEQUENCE_DOUBLE_PRESS:
			return after_pause ? INPUT_SERVICE_RECOGNISER_SEQUENCE_PASSWORD
					   : INPUT_SERVICE_RECOGNISER_SEQUENCE_MULTIPLE_PRESS;
		case INPUT_SERVICE_RECOGNISER_SEQUENCE_MULTIPLE_PRESS:
			return INPUT_SERVICE_RECOGNISER_SEQUENCE_MULTIPLE_PRESS;
		case INPUT_SERVICE_RECOGNISER_SEQUENCE_PASSWORD:
			return INPUT_SERVICE_RECOGNISER_SEQUENCE_SECOND_PASSWORD;
		default:
			return INPUT_SERVICE_RECOGNISER_SEQUENCE_UNMATCHED;
		}
	}

	if (press_class == INPUT_SERVICE_RECOGNISER_PRESS_CLASS_LONG) {
		switch (sequence) {
		case INPUT_SERVICE_RECOGNISER_SEQUENCE_IDLE:
			return INPUT_SERVICE_RECOGNISER_SEQUENCE_LONG_PRESS;
		case INPUT_SERVICE_RECOGNISER_SEQUENCE_SHORT_PRESS:
			return INPUT_SERVICE_RECOGNISER_SEQUENCE_SHORT_THEN_LONG_PRESS;
		default:
			return INPUT_SERVICE_RECOGNISER_SEQUENCE_UNMATCHED;
		}
	}

	/* A discarded press, or an extra-long press that is not the first of its sequence. */
	return INPUT_SERVICE_RECOGNISER_SEQUENCE_UNMATCHED;
}

/**
 * @brief Time at which the current sequence ends, while the button is released.
 *
 * The sequence continues with a press that starts at most the sequence gap after the release, or
 * the password pause after a double press. It ends 1 ms later.
 *
 * @param recogniser Recogniser, released, with a sequence.
 *
 * @return End of the sequence.
 */
static int64_t
input_service_recogniser_sequence_end(const struct input_service_recogniser *recogniser)
{
	const int64_t longest_gap_ms =
		(recogniser->sequence == INPUT_SERVICE_RECOGNISER_SEQUENCE_DOUBLE_PRESS)
			? CONFIG_TESSERA_INPUT_SERVICE_PASSWORD_PAUSE_MS
			: CONFIG_TESSERA_INPUT_SERVICE_SEQUENCE_GAP_MS;

	return recogniser->release_time_ms + longest_gap_ms + 1;
}

/**
 * @brief Handle the deadlines due at a time, appending their events to the output.
 *
 * @param recogniser Recogniser.
 * @param now_ms Current time.
 * @param[in,out] output Output.
 */
static void input_service_recogniser_handle_due(struct input_service_recogniser *recogniser,
						int64_t now_ms,
						struct input_service_recogniser_output *output)
{
	enum input_service_gesture gesture;

	if (recogniser->pressed) {
		while (recogniser->reached_threshold_count <
		       INPUT_SERVICE_RECOGNISER_PRESS_THRESHOLD_COUNT) {
			const struct input_service_recogniser_press_threshold *threshold =
				&input_service_recogniser_press_thresholds
					[recogniser->reached_threshold_count];

			if ((now_ms - recogniser->press_time_ms) < threshold->time_ms) {
				break;
			}

			input_service_recogniser_emit_phase(recogniser, output, threshold->phase);
			recogniser->reached_threshold_count++;

			if ((recogniser->reached_threshold_count ==
			     INPUT_SERVICE_RECOGNISER_PRESS_THRESHOLD_COUNT) &&
			    recogniser->press_starts_sequence) {
				input_service_recogniser_emit_gesture(
					recogniser, output, INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS);
				recogniser->extra_long_press_recognised = true;
			}
		}
		return;
	}

	if ((recogniser->sequence == INPUT_SERVICE_RECOGNISER_SEQUENCE_IDLE) ||
	    (now_ms < input_service_recogniser_sequence_end(recogniser))) {
		return;
	}

	if (input_service_recogniser_sequence_gesture(recogniser->sequence, &gesture)) {
		input_service_recogniser_emit_gesture(recogniser, output, gesture);
	}
	recogniser->sequence = INPUT_SERVICE_RECOGNISER_SEQUENCE_IDLE;
}

/**
 * @brief Initialise a recogniser: released, no sequence.
 *
 * @param recogniser Recogniser.
 * @param button Button reported in the events.
 */
void input_service_recogniser_init(struct input_service_recogniser *recogniser,
				   enum input_service_button button)
{
	*recogniser = (struct input_service_recogniser){
		.button = button,
		.sequence = INPUT_SERVICE_RECOGNISER_SEQUENCE_IDLE,
	};
}

/**
 * @brief Handle a press of the button.
 *
 * A press while the button is already held gives no event.
 *
 * @param recogniser Recogniser.
 * @param now_ms Time of the press.
 * @param[out] output Events: the gesture of a sequence that has ended, then the pressed phase.
 */
void input_service_recogniser_press(struct input_service_recogniser *recogniser, int64_t now_ms,
				    struct input_service_recogniser_output *output)
{
	output->count = 0;

	if (recogniser->pressed) {
		return;
	}

	input_service_recogniser_handle_due(recogniser, now_ms, output);

	recogniser->press_starts_sequence =
		(recogniser->sequence == INPUT_SERVICE_RECOGNISER_SEQUENCE_IDLE);
	recogniser->press_after_pause =
		(recogniser->sequence == INPUT_SERVICE_RECOGNISER_SEQUENCE_DOUBLE_PRESS) &&
		((now_ms - recogniser->release_time_ms) >
		 CONFIG_TESSERA_INPUT_SERVICE_SEQUENCE_GAP_MS);
	recogniser->pressed = true;
	recogniser->press_time_ms = now_ms;
	recogniser->reached_threshold_count = 0U;
	recogniser->extra_long_press_recognised = false;

	input_service_recogniser_emit_phase(recogniser, output, INPUT_SERVICE_PRESS_PHASE_PRESSED);
}

/**
 * @brief Handle a release of the button.
 *
 * A release without a known press gives no event.
 *
 * @param recogniser Recogniser.
 * @param now_ms Time of the release.
 * @param[out] output Events: the phases reached by the press, the extra-long press gesture if it
 *                    is due, then the released phase.
 */
void input_service_recogniser_release(struct input_service_recogniser *recogniser, int64_t now_ms,
				      struct input_service_recogniser_output *output)
{
	output->count = 0;

	if (!recogniser->pressed) {
		return;
	}

	input_service_recogniser_handle_due(recogniser, now_ms, output);

	recogniser->pressed = false;
	input_service_recogniser_emit_phase(recogniser, output, INPUT_SERVICE_PRESS_PHASE_RELEASED);

	if (recogniser->extra_long_press_recognised) {
		/* The extra-long press was the whole sequence. */
		return;
	}

	recogniser->sequence = input_service_recogniser_next_sequence(
		recogniser->sequence,
		(enum input_service_recogniser_press_class)recogniser->reached_threshold_count,
		recogniser->press_after_pause);
	recogniser->release_time_ms = now_ms;
}

/**
 * @brief Handle the deadlines due at a time: press thresholds and end of the sequence.
 *
 * @param recogniser Recogniser.
 * @param now_ms Current time.
 * @param[out] output Events: the phases reached by the press and the extra-long press gesture,
 *                    or the gesture of a sequence that has ended. Empty when nothing is due.
 */
void input_service_recogniser_advance(struct input_service_recogniser *recogniser, int64_t now_ms,
				      struct input_service_recogniser_output *output)
{
	output->count = 0;
	input_service_recogniser_handle_due(recogniser, now_ms, output);
}

/**
 * @brief Time of the next deadline of a recogniser.
 *
 * @param recogniser Recogniser.
 *
 * @return Time at which input_service_recogniser_advance() must run next: the next press
 *         threshold while the button is held, or the end of the sequence while it is released.
 *         INPUT_SERVICE_RECOGNISER_NO_DEADLINE when nothing is pending.
 */
int64_t input_service_recogniser_next_deadline(const struct input_service_recogniser *recogniser)
{
	const uint8_t reached_threshold_count = recogniser->reached_threshold_count;

	if (recogniser->pressed) {
		if (reached_threshold_count >= INPUT_SERVICE_RECOGNISER_PRESS_THRESHOLD_COUNT) {
			return INPUT_SERVICE_RECOGNISER_NO_DEADLINE;
		}

		return recogniser->press_time_ms +
		       input_service_recogniser_press_thresholds[reached_threshold_count].time_ms;
	}

	if (recogniser->sequence == INPUT_SERVICE_RECOGNISER_SEQUENCE_IDLE) {
		return INPUT_SERVICE_RECOGNISER_NO_DEADLINE;
	}

	return input_service_recogniser_sequence_end(recogniser);
}
