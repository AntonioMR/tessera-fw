/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Input service: button gestures, published on input_service_event_channel.
 *
 * The service publishes facts (which gesture on which button). The application decides what a
 * gesture means in each power source.
 *
 * Each press is reported once, as the longest gesture it reached.
 *
 * Provisional: the gesture vocabulary and its timing are defined by the operating modes and the
 * gesture map, and may change. Planned thresholds: long press above 800 ms, extra-long press
 * above 10 s.
 */

#ifndef TESSERA_INPUT_SERVICE_H_
#define TESSERA_INPUT_SERVICE_H_

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Button of the card. */
enum input_service_button {
	/** BOOT microswitch. */
	INPUT_SERVICE_BUTTON_BOOT,
};

/** Gesture on a button. */
enum input_service_gesture {
	/** Short press. */
	INPUT_SERVICE_GESTURE_SHORT_PRESS,
	/** Two short presses in a row. */
	INPUT_SERVICE_GESTURE_DOUBLE_PRESS,
	/** Long press. */
	INPUT_SERVICE_GESTURE_LONG_PRESS,
	/** Extra-long press. */
	INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS,
};

/** Message of input_service_event_channel. */
struct input_service_event_message {
	/** Button of the gesture. */
	enum input_service_button button;
	/** Detected gesture. */
	enum input_service_gesture gesture;
};

/** Button gestures. Published by the input service only. */
ZBUS_CHAN_DECLARE(input_service_event_channel);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_INPUT_SERVICE_H_ */
