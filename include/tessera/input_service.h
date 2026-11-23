/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup input_service
 * @brief Input service: public interface.
 */

#ifndef TESSERA_INPUT_SERVICE_H_
#define TESSERA_INPUT_SERVICE_H_

#include <stddef.h>

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup input_service Input service
 * @ingroup services_layer
 * @brief Button presses and gestures, published on input_service_event_channel.
 *
 * The service publishes facts: the phases of each press and the gestures recognised on each
 * button. The application decides what a gesture does, with the power source and the user modes.
 *
 * A gesture is a sequence of presses on one button. Each press is classified by how long it is
 * held (thresholds in Kconfig, defaults in brackets):
 *
 * | Press      | Held                                                            |
 * |------------|-----------------------------------------------------------------|
 * | Short      | Less than CONFIG_TESSERA_INPUT_SERVICE_LONG_PRESS_MS (1 s)      |
 * | Long       | From the long press threshold to the discarded press threshold  |
 * | Discarded  | From CONFIG_TESSERA_INPUT_SERVICE_DISCARDED_PRESS_MS (3 s) to   |
 * |            | the extra-long press threshold: the sequence matches no gesture |
 * | Extra-long | CONFIG_TESSERA_INPUT_SERVICE_EXTRA_LONG_PRESS_MS (5 s) or more  |
 *
 * A press continues the sequence when it starts at most
 * CONFIG_TESSERA_INPUT_SERVICE_SEQUENCE_GAP_MS (400 ms) after the previous release. After a double
 * press, a press that starts later, up to CONFIG_TESSERA_INPUT_SERVICE_PASSWORD_PAUSE_MS (1.5 s)
 * after the release, is the third press of a password gesture: alone, it gives the password
 * gesture; followed by a fourth short press within the sequence gap, the second password
 * gesture. Every gesture except the
 * extra-long press is recognised at the end of its sequence. A sequence that matches no gesture is
 * discarded whole.
 * @{
 */

/** Button of the card. */
enum input_service_button {
	/** BOOT microswitch, also read by MCUboot. */
	INPUT_SERVICE_BUTTON_BOOT,
	/** Second user button, when the board has one. */
	INPUT_SERVICE_BUTTON_USER,
	/** Number of buttons. Not a button. */
	INPUT_SERVICE_BUTTON_COUNT,
};

/** Type of an event of input_service_event_channel. */
enum input_service_event_type {
	/** A phase of a press: the phase member is valid. */
	INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE,
	/** A recognised gesture: the gesture member is valid. */
	INPUT_SERVICE_EVENT_TYPE_GESTURE,
};

/** Phase of a press, reported while the button is held and at its release. */
enum input_service_press_phase {
	/** The button is pressed. */
	INPUT_SERVICE_PRESS_PHASE_PRESSED,
	/** The press reached the long press threshold: a release now is a long press. */
	INPUT_SERVICE_PRESS_PHASE_LONG,
	/** The press reached the discarded press threshold: a release now discards the sequence. */
	INPUT_SERVICE_PRESS_PHASE_DISCARDED,
	/** The press reached the extra-long press threshold. */
	INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG,
	/** The button is released. */
	INPUT_SERVICE_PRESS_PHASE_RELEASED,
};

/** Gesture on a button. */
enum input_service_gesture {
	/** One short press. */
	INPUT_SERVICE_GESTURE_SHORT_PRESS,
	/** Two short presses. */
	INPUT_SERVICE_GESTURE_DOUBLE_PRESS,
	/** One long press. */
	INPUT_SERVICE_GESTURE_LONG_PRESS,
	/** One press held up to the extra-long press threshold, the first of its sequence. */
	INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS,
	/** A double press, a pause, then a short press: the first password of the button. */
	INPUT_SERVICE_GESTURE_PASSWORD,
	/** A double press, a pause, then a double press: the second password of the button. */
	INPUT_SERVICE_GESTURE_SECOND_PASSWORD,
	/** One short press, then one long press. */
	INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS,
	/** Three or more short presses. */
	INPUT_SERVICE_GESTURE_MULTIPLE_PRESS,
	/** Number of gestures. Not a gesture. */
	INPUT_SERVICE_GESTURE_COUNT,
};

/** Message of input_service_event_channel. */
struct input_service_event_message {
	/** Button of the event. */
	enum input_service_button button;
	/** Type of the event: press phase or gesture. */
	enum input_service_event_type type;
	/** Phase of the press. Valid when type is INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE. */
	enum input_service_press_phase phase;
	/** Recognised gesture. Valid when type is INPUT_SERVICE_EVENT_TYPE_GESTURE. */
	enum input_service_gesture gesture;
};

/** Press phases and gestures of the buttons. Published by the input service only. */
ZBUS_CHAN_DECLARE(input_service_event_channel);

/**
 * @brief Number of buttons of the board.
 *
 * A constant of the devicetree: BOOT, and USER when the board has a user_button node.
 *
 * @return 1 (BOOT) or 2 (BOOT and USER).
 */
size_t input_service_button_count(void);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_INPUT_SERVICE_H_ */
