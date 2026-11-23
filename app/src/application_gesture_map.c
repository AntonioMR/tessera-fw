/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: gesture map.
 *
 * See application_gesture_map.h.
 */

#include <stdbool.h>
#include <stddef.h>

#include <tessera/application.h>
#include <tessera/input_service.h>
#include <tessera/power.h>

#include "application_gesture_map.h"

/** Actions of a gesture with each power source. */
struct application_gesture_map_entry {
	/** Action on USB power. */
	enum application_gesture_action usb_power;
	/** Action on battery. */
	enum application_gesture_action battery;
};

/**
 * Entry of a gesture: its action on USB power and on battery.
 *
 * @param usb_action Action on USB power, without the APPLICATION_GESTURE_ACTION_ prefix.
 * @param battery_action Action on battery, without the APPLICATION_GESTURE_ACTION_ prefix.
 */
#define APPLICATION_GESTURE_MAP_ENTRY(usb_action, battery_action)                                  \
	{                                                                                          \
		.usb_power = APPLICATION_GESTURE_ACTION_##usb_action,                              \
		.battery = APPLICATION_GESTURE_ACTION_##battery_action,                            \
	}

/** Actions of the gestures of BOOT on a board with one button. */
static const struct application_gesture_map_entry
	application_gesture_map_one_button[INPUT_SERVICE_GESTURE_COUNT] = {
		[INPUT_SERVICE_GESTURE_SHORT_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(CONFIRM, CONFIRM),
		[INPUT_SERVICE_GESTURE_DOUBLE_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(NONE, DEEP_SLEEP),
		[INPUT_SERVICE_GESTURE_LONG_PRESS] = APPLICATION_GESTURE_MAP_ENTRY(
			BLE_ADVERTISING_TOGGLE, BLE_ADVERTISING_TOGGLE),
		[INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(BOOTLOADER, NONE),
		[INPUT_SERVICE_GESTURE_PASSWORD] =
			APPLICATION_GESTURE_MAP_ENTRY(TYPE_PASSWORD_SLOT_0, NONE),
		[INPUT_SERVICE_GESTURE_SECOND_PASSWORD] =
			APPLICATION_GESTURE_MAP_ENTRY(TYPE_PASSWORD_SLOT_1, NONE),
		[INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(BLE_SCANNING_TOGGLE, NONE),
		[INPUT_SERVICE_GESTURE_MULTIPLE_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(REJECT, REJECT),
};

/** Actions of the gestures of BOOT on a board with two buttons: deep sleep moves to USER. */
static const struct application_gesture_map_entry
	application_gesture_map_two_buttons_boot[INPUT_SERVICE_GESTURE_COUNT] = {
		[INPUT_SERVICE_GESTURE_SHORT_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(CONFIRM, CONFIRM),
		[INPUT_SERVICE_GESTURE_DOUBLE_PRESS] = APPLICATION_GESTURE_MAP_ENTRY(NONE, NONE),
		[INPUT_SERVICE_GESTURE_LONG_PRESS] = APPLICATION_GESTURE_MAP_ENTRY(
			BLE_ADVERTISING_TOGGLE, BLE_ADVERTISING_TOGGLE),
		[INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(BOOTLOADER, NONE),
		[INPUT_SERVICE_GESTURE_PASSWORD] =
			APPLICATION_GESTURE_MAP_ENTRY(TYPE_PASSWORD_SLOT_0, NONE),
		[INPUT_SERVICE_GESTURE_SECOND_PASSWORD] =
			APPLICATION_GESTURE_MAP_ENTRY(TYPE_PASSWORD_SLOT_1, NONE),
		[INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(BLE_SCANNING_TOGGLE, NONE),
		[INPUT_SERVICE_GESTURE_MULTIPLE_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(REJECT, REJECT),
};

/** Actions of the gestures of USER on a board with two buttons. */
static const struct application_gesture_map_entry
	application_gesture_map_two_buttons_user[INPUT_SERVICE_GESTURE_COUNT] = {
		[INPUT_SERVICE_GESTURE_SHORT_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(CONFIRM, CONFIRM),
		[INPUT_SERVICE_GESTURE_DOUBLE_PRESS] = APPLICATION_GESTURE_MAP_ENTRY(NONE, NONE),
		[INPUT_SERVICE_GESTURE_LONG_PRESS] = APPLICATION_GESTURE_MAP_ENTRY(NONE, NONE),
		[INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(NONE, DEEP_SLEEP),
		[INPUT_SERVICE_GESTURE_PASSWORD] =
			APPLICATION_GESTURE_MAP_ENTRY(TYPE_PASSWORD_SLOT_2, NONE),
		[INPUT_SERVICE_GESTURE_SECOND_PASSWORD] =
			APPLICATION_GESTURE_MAP_ENTRY(TYPE_PASSWORD_SLOT_3, NONE),
		[INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(NONE, NONE),
		[INPUT_SERVICE_GESTURE_MULTIPLE_PRESS] =
			APPLICATION_GESTURE_MAP_ENTRY(REJECT, REJECT),
};

/**
 * @brief Action of a gesture in the tables, before the rules of the lifecycle and user modes.
 *
 * @param button Button of the gesture.
 * @param gesture Gesture.
 * @param context Facts of the application.
 *
 * @return Action of the table, APPLICATION_GESTURE_ACTION_NONE for a button that the board does
 *         not have.
 */
static enum application_gesture_action
application_gesture_map_table_action(enum input_service_button button,
				     enum input_service_gesture gesture,
				     const struct application_gesture_map_context *context)
{
	const struct application_gesture_map_entry *table;
	const struct application_gesture_map_entry *entry;

	if (button == INPUT_SERVICE_BUTTON_BOOT) {
		table = (context->button_count >= 2U) ? application_gesture_map_two_buttons_boot
						      : application_gesture_map_one_button;
	} else if (context->button_count >= 2U) {
		table = application_gesture_map_two_buttons_user;
	} else {
		return APPLICATION_GESTURE_ACTION_NONE;
	}

	entry = &table[gesture];

	return (context->power_source == POWER_SOURCE_USB) ? entry->usb_power : entry->battery;
}

/**
 * @brief Action of a gesture.
 *
 * @param button Button of the gesture.
 * @param gesture Gesture.
 * @param context Facts of the application.
 *
 * @return Action, APPLICATION_GESTURE_ACTION_NONE when the gesture is ignored.
 *
 * @internal
 * Looks up the tables first, then applies the rules of the lifecycle and of the user modes.
 * @endinternal
 */
enum application_gesture_action
application_gesture_map(enum input_service_button button, enum input_service_gesture gesture,
			const struct application_gesture_map_context *context)
{
	enum application_gesture_action action;

	if (((unsigned int)button >= (unsigned int)INPUT_SERVICE_BUTTON_COUNT) ||
	    ((unsigned int)gesture >= (unsigned int)INPUT_SERVICE_GESTURE_COUNT) ||
	    context->typing) {
		return APPLICATION_GESTURE_ACTION_NONE;
	}

	action = application_gesture_map_table_action(button, gesture, context);

	switch (context->lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_RUN:
		break;
	case APPLICATION_LIFECYCLE_STATE_ERROR:
		if ((action != APPLICATION_GESTURE_ACTION_BOOTLOADER) &&
		    (action != APPLICATION_GESTURE_ACTION_DEEP_SLEEP)) {
			return APPLICATION_GESTURE_ACTION_NONE;
		}
		break;
	default:
		return APPLICATION_GESTURE_ACTION_NONE;
	}

	if ((action == APPLICATION_GESTURE_ACTION_CONFIRM) ||
	    (action == APPLICATION_GESTURE_ACTION_REJECT)) {
		return context->confirmation_pending ? action : APPLICATION_GESTURE_ACTION_NONE;
	}

	if (context->confirmation_pending && (gesture != INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS)) {
		return APPLICATION_GESTURE_ACTION_NONE;
	}

	return action;
}
