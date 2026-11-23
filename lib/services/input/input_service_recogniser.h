/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup input_service
 * @brief Input service, internal: gesture recogniser of one button.
 *
 * A pure state machine: it reads no clock and starts no timer. The caller passes the time of each
 * press and release, in milliseconds of a monotonic clock, and calls
 * input_service_recogniser_advance() at the deadline that input_service_recogniser_next_deadline()
 * gives. Each call returns the events to publish, in order: press phases and gestures, with the
 * thresholds of <tessera/input_service.h>.
 *
 * Every call first handles the deadlines that are already due, as if
 * input_service_recogniser_advance() had run on time. The result therefore does not depend on how
 * late the caller runs a deadline, nor on whether it handles a deadline or a press first when both
 * are due.
 *
 * Sequences, with S a short press, L a long press and "pause" a gap longer than the sequence gap
 * and at most the password pause:
 *
 * | Presses      | Gesture                                         |
 * |--------------|-------------------------------------------------|
 * | S            | Short press                                     |
 * | S S          | Double press                                    |
 * | S S S...     | Multiple press                                  |
 * | S S pause S  | Password gesture                                |
 * | S S pause S S| Second password gesture                         |
 * | L            | Long press                                      |
 * | S L          | Short then long press                           |
 * | first press  | Extra-long press, at the extra-long threshold   |
 * | anything else| None: the sequence is discarded                 |
 *
 * A release without a known press, such as the release of a press that was already active when
 * the service started, gives no event.
 */

#ifndef TESSERA_INPUT_SERVICE_RECOGNISER_H_
#define TESSERA_INPUT_SERVICE_RECOGNISER_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/input_service.h>

/** Most events returned by one call: three press phases, a gesture and the release. */
#define INPUT_SERVICE_RECOGNISER_EVENTS_MAX 5U

/** Value of input_service_recogniser_next_deadline() when nothing is pending. */
#define INPUT_SERVICE_RECOGNISER_NO_DEADLINE INT64_MAX

/** Presses of the current sequence, as far as they match a gesture. */
enum input_service_recogniser_sequence {
	/** No sequence: the next press starts one. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_IDLE,
	/** One short press. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_SHORT_PRESS,
	/** Two short presses. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_DOUBLE_PRESS,
	/** Three or more short presses. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_MULTIPLE_PRESS,
	/** A double press, a pause and a short press. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_PASSWORD,
	/** A double press, a pause and a double press. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_SECOND_PASSWORD,
	/** One long press. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_LONG_PRESS,
	/** One short press, then one long press. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_SHORT_THEN_LONG_PRESS,
	/** Presses that match no gesture: discarded at the end of the sequence. */
	INPUT_SERVICE_RECOGNISER_SEQUENCE_UNMATCHED,
};

/** Recogniser of one button. Initialise it with input_service_recogniser_init(). */
struct input_service_recogniser {
	/** Button reported in the events. */
	enum input_service_button button;
	/** Presses of the current sequence, the current press excluded. */
	enum input_service_recogniser_sequence sequence;
	/** The button is held. */
	bool pressed;
	/** Time of the current press, or of the last press while released. */
	int64_t press_time_ms;
	/** Press thresholds reached by the current press: 0 (short) to 3 (extra-long). */
	uint8_t reached_threshold_count;
	/** The current press is the first of its sequence. */
	bool press_starts_sequence;
	/** The current press follows a double press after a pause: a password gesture candidate. */
	bool press_after_pause;
	/** The current press was recognised as an extra-long press. */
	bool extra_long_press_recognised;
	/** Time of the last release. */
	int64_t release_time_ms;
};

/** Events to publish, in order. */
struct input_service_recogniser_output {
	/** Events. */
	struct input_service_event_message events[INPUT_SERVICE_RECOGNISER_EVENTS_MAX];
	/** Number of events. */
	size_t count;
};

/**
 * @brief Initialise a recogniser: released, no sequence.
 *
 * @param recogniser Recogniser.
 * @param button Button reported in the events.
 */
void input_service_recogniser_init(struct input_service_recogniser *recogniser,
				   enum input_service_button button);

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
				    struct input_service_recogniser_output *output);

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
				      struct input_service_recogniser_output *output);

/**
 * @brief Handle the deadlines due at a time: press thresholds and end of the sequence.
 *
 * @param recogniser Recogniser.
 * @param now_ms Current time.
 * @param[out] output Events: the phases reached by the press and the extra-long press gesture,
 *                    or the gesture of a sequence that has ended. Empty when nothing is due.
 */
void input_service_recogniser_advance(struct input_service_recogniser *recogniser, int64_t now_ms,
				      struct input_service_recogniser_output *output);

/**
 * @brief Time of the next deadline of a recogniser.
 *
 * @param recogniser Recogniser.
 *
 * @return Time at which input_service_recogniser_advance() must run next: the next press
 *         threshold while the button is held, or the end of the sequence while it is released.
 *         INPUT_SERVICE_RECOGNISER_NO_DEADLINE when nothing is pending.
 */
int64_t input_service_recogniser_next_deadline(const struct input_service_recogniser *recogniser);

#endif /* TESSERA_INPUT_SERVICE_RECOGNISER_H_ */
