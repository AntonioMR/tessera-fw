/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: gesture map, the action of each button gesture.
 *
 * A pure function of the button, the gesture and the facts of the application: the power source,
 * the lifecycle state and the user modes.
 *
 * BOOT:
 *
 * | Gesture               | USB power             | Battery               |
 * |-----------------------|-----------------------|-----------------------|
 * | Short press           | Confirm               | Confirm               |
 * | Double press          | -                     | -                     |
 * | Long press            | BLE advertising       | BLE advertising       |
 * | Extra-long press      | Bootloader            | -                     |
 * | Password gesture      | Type slot 0           | -                     |
 * | Second password       | Type slot 1           | -                     |
 * | Short then long press | BLE scanning          | -                     |
 * | Multiple press        | Reject                | Reject                |
 *
 * USER:
 *
 * | Gesture               | USB power             | Battery               |
 * |-----------------------|-----------------------|-----------------------|
 * | Short press           | Confirm               | Confirm               |
 * | Double press          | -                     | -                     |
 * | Long press            | -                     | -                     |
 * | Extra-long press      | -                     | Deep sleep            |
 * | Password gesture      | Type slot 2           | -                     |
 * | Second password       | Type slot 3           | -                     |
 * | Short then long press | -                     | -                     |
 * | Multiple press        | Reject                | Reject                |
 *
 * Rules over the tables:
 * - Confirm and reject act only while a confirmation is pending. Meanwhile every other gesture is
 *   ignored, except the extra-long press, which keeps its action.
 * - While a password is being typed, every gesture is ignored.
 * - The application refuses a password action whose slot the password keyboard service would
 *   not type: the map does not look at the slots.
 * - In Error, only the bootloader and deep sleep act. In the other states that are not Run, no
 *   gesture acts.
 */

#ifndef TESSERA_APPLICATION_GESTURE_MAP_H_
#define TESSERA_APPLICATION_GESTURE_MAP_H_

#include <stdbool.h>

#include <tessera/application.h>
#include <tessera/input_service.h>
#include <tessera/power.h>

/** Facts of the application that select the action of a gesture. */
struct application_gesture_map_context {
	/** Power source. */
	enum power_source power_source;
	/** Lifecycle state. */
	enum application_lifecycle_state lifecycle_state;
	/** A request waits for a confirmation on a button. */
	bool confirmation_pending;
	/** A password is being typed. */
	bool typing;
};

/**
 * @brief Action of a gesture.
 *
 * @param button Button of the gesture.
 * @param gesture Gesture.
 * @param context Facts of the application.
 *
 * @return Action, APPLICATION_GESTURE_ACTION_NONE when the gesture is ignored.
 */
enum application_gesture_action
application_gesture_map(enum input_service_button button, enum input_service_gesture gesture,
			const struct application_gesture_map_context *context);

#endif /* TESSERA_APPLICATION_GESTURE_MAP_H_ */
