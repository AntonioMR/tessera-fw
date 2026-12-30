/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief LED service: the pattern that LED-2 shows for the system state.
 *
 * See led_indication.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <tessera/application.h>
#include <tessera/ble_transport.h>
#include <tessera/crypto.h>
#include <tessera/input_service.h>
#include <tessera/nfc.h>
#include <tessera/power.h>

#include "led_indication.h"
#include "led_pattern.h"

/** Pattern chosen for the state, and the one-shot it comes from. */
struct led_indication_choice {
	/** Pattern. */
	struct led_pattern pattern;
	/** One-shot of the pattern, NULL for a pattern that is not a one-shot. */
	struct led_indication_one_shot *one_shot;
};

/**
 * @brief Tell whether a lifecycle state is transient: quiescing before a reset or a power-off.
 *
 * @param lifecycle_state Lifecycle state.
 *
 * @retval true  Revert, Reboot, EnterBootloader or SystemOff.
 * @retval false Init, Run, Erase or Error.
 */
bool led_indication_is_transient(enum application_lifecycle_state lifecycle_state)
{
	return (lifecycle_state == APPLICATION_LIFECYCLE_STATE_REVERT) ||
	       (lifecycle_state == APPLICATION_LIFECYCLE_STATE_REBOOT) ||
	       (lifecycle_state == APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER) ||
	       (lifecycle_state == APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
}

/**
 * @brief Start a one-shot, replacing the one in its slot.
 *
 * @param one_shot Slot of the one-shot.
 * @param identifier Pattern of the one-shot.
 * @param now_ms Start of the one-shot.
 */
static void led_indication_one_shot_start(struct led_indication_one_shot *one_shot,
					  enum led_pattern_identifier identifier, int64_t now_ms)
{
	one_shot->identifier = identifier;
	one_shot->start_ms = now_ms;
}

/**
 * @brief Tell whether a slot holds a one-shot.
 *
 * @param one_shot Slot of the one-shot.
 *
 * @retval true  A one-shot is in the slot.
 * @retval false The slot is empty.
 */
static bool led_indication_one_shot_active(const struct led_indication_one_shot *one_shot)
{
	return one_shot->identifier != LED_PATTERN_OFF;
}

/**
 * @brief Empty the slot of a one-shot that has ended.
 *
 * @param one_shot Slot of the one-shot.
 * @param now_ms Current time.
 */
static void led_indication_one_shot_expire(struct led_indication_one_shot *one_shot, int64_t now_ms)
{
	const struct led_pattern pattern = led_pattern_make(one_shot->identifier);

	if (led_indication_one_shot_active(one_shot) &&
	    (now_ms >= (one_shot->start_ms + (int64_t)led_pattern_duration_ms(pattern)))) {
		one_shot->identifier = LED_PATTERN_OFF;
	}
}

/**
 * @brief Handle what is due at a time: the start of the update reverted one-shot, the end of the
 * one-shots and the end of the crypto pattern.
 *
 * @param indication Indication.
 * @param now_ms Current time.
 */
static void led_indication_handle_due(struct led_indication *indication, int64_t now_ms)
{
	if (now_ms >= indication->update_reverted_start_ms) {
		led_indication_one_shot_start(&indication->outcome, LED_PATTERN_REFUSED,
					      indication->update_reverted_start_ms);
		indication->update_reverted_start_ms = LED_INDICATION_NO_DEADLINE;
	}

	led_indication_one_shot_expire(&indication->outcome, now_ms);
	led_indication_one_shot_expire(&indication->application_start, now_ms);
	led_indication_one_shot_expire(&indication->nfc_event, now_ms);

	if (now_ms >= indication->crypto_end_ms) {
		indication->crypto_end_ms = LED_INDICATION_NO_DEADLINE;
	}
}

/**
 * @brief Choose a pattern that is not a one-shot.
 *
 * @param[out] choice Choice.
 * @param identifier Pattern.
 */
static void led_indication_choose(struct led_indication_choice *choice,
				  enum led_pattern_identifier identifier)
{
	choice->pattern = led_pattern_make(identifier);
	choice->one_shot = NULL;
}

/**
 * @brief Choose a one-shot.
 *
 * @param[out] choice Choice.
 * @param one_shot Slot of the one-shot.
 */
static void led_indication_choose_one_shot(struct led_indication_choice *choice,
					   struct led_indication_one_shot *one_shot)
{
	choice->pattern = led_pattern_make(one_shot->identifier);
	choice->one_shot = one_shot;
}

/**
 * @brief Pattern of the button feedback, while a button is held.
 *
 * The press of the button pressed last counts; if it is released, the press of another button
 * still held.
 *
 * @param indication Indication.
 * @param[out] identifier On while the press is between the long and the discarded press
 *                        thresholds, otherwise off.
 *
 * @retval true  A button is held.
 * @retval false No button is held.
 */
static bool led_indication_button_held_pattern(const struct led_indication *indication,
					       enum led_pattern_identifier *identifier)
{
	size_t button = (size_t)indication->last_pressed_button;

	if (!indication->button_held[button]) {
		button = 0U;
		while ((button < INPUT_SERVICE_BUTTON_COUNT) && !indication->button_held[button]) {
			button++;
		}

		if (button == INPUT_SERVICE_BUTTON_COUNT) {
			return false;
		}
	}

	*identifier = (indication->button_phase[button] == INPUT_SERVICE_PRESS_PHASE_LONG)
			      ? LED_PATTERN_BUTTON_HELD_ON
			      : LED_PATTERN_BUTTON_HELD_OFF;

	return true;
}

/**
 * @brief Pattern of the charger state.
 *
 * @param charge Charger state.
 * @param[out] identifier Charging, charge complete or charger fault.
 *
 * @retval true  The charger state has a pattern.
 * @retval false Not charging.
 */
static bool led_indication_charge_pattern(enum power_charge_state charge,
					  enum led_pattern_identifier *identifier)
{
	switch (charge) {
	case POWER_CHARGE_STATE_CHARGING:
		*identifier = LED_PATTERN_CHARGING;
		return true;
	case POWER_CHARGE_STATE_COMPLETE:
		*identifier = LED_PATTERN_CHARGE_COMPLETE;
		return true;
	case POWER_CHARGE_STATE_FAULT:
		*identifier = LED_PATTERN_CHARGER_FAULT;
		return true;
	default:
		return false;
	}
}

/**
 * @brief Choose the pattern of the facts of a running application, below the error and the
 * upload window: priorities 3 to 11.
 *
 * @param indication Indication.
 * @param[out] choice Choice.
 */
static void led_indication_select_normal(struct led_indication *indication,
					 struct led_indication_choice *choice)
{
	enum led_pattern_identifier identifier;

	if (led_indication_one_shot_active(&indication->outcome)) {
		led_indication_choose_one_shot(choice, &indication->outcome);
	} else if (led_indication_button_held_pattern(indication, &identifier)) {
		led_indication_choose(choice, identifier);
	} else if (indication->confirmation_pending) {
		led_indication_choose(choice, LED_PATTERN_WAITING_FOR_CONFIRMATION);
	} else if (led_indication_one_shot_active(&indication->application_start)) {
		led_indication_choose_one_shot(choice, &indication->application_start);
	} else if (indication->crypto_busy ||
		   (indication->crypto_end_ms != LED_INDICATION_NO_DEADLINE)) {
		led_indication_choose(choice, LED_PATTERN_CRYPTO_OPERATION);
	} else if (led_indication_charge_pattern(indication->charge, &identifier)) {
		led_indication_choose(choice, identifier);
	} else if (led_indication_one_shot_active(&indication->nfc_event)) {
		led_indication_choose_one_shot(choice, &indication->nfc_event);
	} else if (indication->ble_state == BLE_TRANSPORT_STATE_CONNECTED) {
		led_indication_choose(choice, LED_PATTERN_BLE_CONNECTED);
	} else if (indication->ble_state == BLE_TRANSPORT_STATE_ADVERTISING) {
		led_indication_choose(choice, LED_PATTERN_BLE_ADVERTISING);
	} else {
		led_indication_choose(choice, LED_PATTERN_OFF);
	}
}

/**
 * @brief Choose the pattern of the facts, by priority.
 *
 * @param indication Indication.
 * @param[out] choice Choice.
 */
static void led_indication_select(struct led_indication *indication,
				  struct led_indication_choice *choice)
{
	if (indication->lifecycle_state == APPLICATION_LIFECYCLE_STATE_INIT) {
		led_indication_choose(choice, LED_PATTERN_OFF);
	} else if (led_indication_is_transient(indication->lifecycle_state)) {
		/* A running accepted or refused one-shot ends before LED-2 turns off. */
		if (led_indication_one_shot_active(&indication->outcome)) {
			led_indication_choose_one_shot(choice, &indication->outcome);
		} else {
			led_indication_choose(choice, LED_PATTERN_OFF);
		}
	} else if (indication->error_code != APPLICATION_ERROR_CODE_NONE) {
		choice->pattern = led_pattern_make_error((uint8_t)indication->error_code);
		choice->one_shot = NULL;
	} else if (indication->lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERASE) {
		/* The outcome of its confirmation ends first. */
		if (led_indication_one_shot_active(&indication->outcome)) {
			led_indication_choose_one_shot(choice, &indication->outcome);
		} else {
			led_indication_choose(choice, LED_PATTERN_CRYPTO_OPERATION);
		}
	} else if (indication->upload_window_open) {
		/* An accepted or refused one-shot that started before the window ends first. */
		if (led_indication_one_shot_active(&indication->outcome) &&
		    (indication->outcome.start_ms <= indication->upload_window_open_ms)) {
			led_indication_choose_one_shot(choice, &indication->outcome);
		} else {
			led_indication_choose(choice, LED_PATTERN_BOOTLOADER);
		}
	} else {
		led_indication_select_normal(indication, choice);
	}
}

/**
 * @brief Choose the pattern at a time, start it if it changed, and give the result.
 *
 * @param indication Indication.
 * @param now_ms Current time.
 * @param[out] output Result.
 */
static void led_indication_refresh(struct led_indication *indication, int64_t now_ms,
				   struct led_indication_output *output)
{
	struct led_indication_choice choice;
	struct led_pattern_position position;
	int64_t start_ms = now_ms;

	led_indication_handle_due(indication, now_ms);
	led_indication_select(indication, &choice);

	/* A one-shot, or the end of the crypto pattern, that a higher pattern hides is dropped. */
	if (choice.one_shot != &indication->outcome) {
		indication->outcome.identifier = LED_PATTERN_OFF;
	}
	if (choice.one_shot != &indication->application_start) {
		indication->application_start.identifier = LED_PATTERN_OFF;
	}
	if (choice.one_shot != &indication->nfc_event) {
		indication->nfc_event.identifier = LED_PATTERN_OFF;
	}
	if (choice.pattern.identifier != LED_PATTERN_CRYPTO_OPERATION) {
		indication->crypto_end_ms = LED_INDICATION_NO_DEADLINE;
	}

	if (choice.one_shot != NULL) {
		start_ms = choice.one_shot->start_ms;
	}

	/* A one-shot started again restarts its pattern; another pattern keeps its timing. */
	if (!led_pattern_equal(choice.pattern, indication->shown) ||
	    ((choice.one_shot != NULL) && (start_ms != indication->shown_start_ms))) {
		indication->shown = choice.pattern;
		indication->shown_start_ms = start_ms;
	}

	led_pattern_position_get(indication->shown, indication->shown_start_ms, now_ms, &position);

	output->on = position.on;
	output->next_deadline_ms = MIN(position.next_step_ms, indication->update_reverted_start_ms);
	output->next_deadline_ms = MIN(output->next_deadline_ms, indication->crypto_end_ms);
	output->quiesced = led_indication_is_transient(indication->lifecycle_state) &&
			   (indication->shown.identifier == LED_PATTERN_OFF);
	output->pattern = indication->shown;
}

/**
 * @brief Initialise an indication: application in Init, no fact, LED-2 off.
 *
 * @param indication Indication.
 */
void led_indication_init(struct led_indication *indication)
{
	*indication = (struct led_indication){
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT,
		.error_code = APPLICATION_ERROR_CODE_NONE,
		.last_pressed_button = INPUT_SERVICE_BUTTON_BOOT,
		.crypto_end_ms = LED_INDICATION_NO_DEADLINE,
		.charge = POWER_CHARGE_STATE_NONE,
		.ble_state = BLE_TRANSPORT_STATE_OFF,
		.outcome = {.identifier = LED_PATTERN_OFF},
		.application_start = {.identifier = LED_PATTERN_OFF},
		.nfc_event = {.identifier = LED_PATTERN_OFF},
		.update_reverted_start_ms = LED_INDICATION_NO_DEADLINE,
		.shown = led_pattern_make(LED_PATTERN_OFF),
	};
}

/**
 * @brief Handle a message of application_state_channel.
 *
 * The first entry into Run, from Init or after an erase of the user data that a start-up resumed,
 * starts the application start one-shot, and schedules the update reverted one-shot when the
 * bootloader reverted an update.
 *
 * @param indication Indication.
 * @param now_ms Time of the message.
 * @param message Application state.
 * @param[out] output Result.
 */
void led_indication_on_application_state(struct led_indication *indication, int64_t now_ms,
					 const struct application_state_message *message,
					 struct led_indication_output *output)
{
	const bool first_run = !indication->run_entered &&
			       (message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN);

	if (message->upload_window_open && !indication->upload_window_open) {
		indication->upload_window_open_ms = now_ms;
	}

	if (message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_INIT) {
		indication->run_entered = false;
	}

	indication->lifecycle_state = message->lifecycle_state;
	indication->error_code = message->error_code;
	indication->upload_window_open = message->upload_window_open;
	indication->confirmation_pending =
		(message->confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_NONE);

	if (first_run) {
		indication->run_entered = true;
		led_indication_one_shot_start(&indication->application_start,
					      LED_PATTERN_APPLICATION_START, now_ms);
		if (indication->update_reverted_pending) {
			indication->update_reverted_pending = false;
			indication->update_reverted_start_ms =
				now_ms + led_pattern_duration_ms(
						 led_pattern_make(LED_PATTERN_APPLICATION_START));
		}
	}

	led_indication_refresh(indication, now_ms, output);
}

/**
 * @brief Handle a message of application_event_channel.
 *
 * A gesture accepted or a confirmation confirmed starts the accepted one-shot; a gesture refused
 * or a confirmation rejected starts the refused one-shot. A reverted update shows the refused
 * one-shot once the application start one-shot has had its time. The other events show nothing.
 *
 * @param indication Indication.
 * @param now_ms Time of the message.
 * @param message Application event.
 * @param[out] output Result.
 */
void led_indication_on_application_event(struct led_indication *indication, int64_t now_ms,
					 const struct application_event_message *message,
					 struct led_indication_output *output)
{
	switch (message->type) {
	case APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED:
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED:
		led_indication_one_shot_start(&indication->outcome, LED_PATTERN_ACCEPTED, now_ms);
		break;
	case APPLICATION_EVENT_TYPE_GESTURE_REFUSED:
	case APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED:
		led_indication_one_shot_start(&indication->outcome, LED_PATTERN_REFUSED, now_ms);
		break;
	case APPLICATION_EVENT_TYPE_UPDATE_REVERTED:
		/* Published in Init: shown after the time of the application start one-shot. */
		if (indication->lifecycle_state == APPLICATION_LIFECYCLE_STATE_INIT) {
			indication->update_reverted_pending = true;
		} else {
			indication->update_reverted_start_ms = now_ms;
		}
		break;
	default:
		/* Timed out, cancelled, busy: the waiting pattern ends with the state. */
		break;
	}

	led_indication_refresh(indication, now_ms, output);
}

/**
 * @brief Handle a message of input_service_event_channel: the press phases of the buttons.
 *
 * Gestures and events of an unknown button are ignored.
 *
 * @param indication Indication.
 * @param now_ms Time of the message.
 * @param message Input event.
 * @param[out] output Result.
 */
void led_indication_on_input_event(struct led_indication *indication, int64_t now_ms,
				   const struct input_service_event_message *message,
				   struct led_indication_output *output)
{
	const size_t button = (size_t)message->button;

	if ((message->type == INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE) &&
	    (button < INPUT_SERVICE_BUTTON_COUNT)) {
		if (message->phase == INPUT_SERVICE_PRESS_PHASE_PRESSED) {
			indication->button_held[button] = true;
			indication->last_pressed_button = message->button;
		} else if (message->phase == INPUT_SERVICE_PRESS_PHASE_RELEASED) {
			indication->button_held[button] = false;
		} else {
			/* Long, discarded, extra-long: the button stays held. */
		}
		indication->button_phase[button] = message->phase;
	}

	led_indication_refresh(indication, now_ms, output);
}

/**
 * @brief Handle a message of power_state_channel: the charger state.
 *
 * @param indication Indication.
 * @param now_ms Time of the message.
 * @param message Power state.
 * @param[out] output Result.
 */
void led_indication_on_power_state(struct led_indication *indication, int64_t now_ms,
				   const struct power_state_message *message,
				   struct led_indication_output *output)
{
	indication->charge = message->charge;
	led_indication_refresh(indication, now_ms, output);
}

/**
 * @brief Handle a message of crypto_state_channel: the crypto activity.
 *
 * At the end of an operation, a crypto pattern on show ends with its current period, at least one
 * whole period after it started.
 *
 * @param indication Indication.
 * @param now_ms Time of the message.
 * @param message Crypto state.
 * @param[out] output Result.
 */
void led_indication_on_crypto_state(struct led_indication *indication, int64_t now_ms,
				    const struct crypto_state_message *message,
				    struct led_indication_output *output)
{
	const bool busy = (message->activity == CRYPTO_ACTIVITY_BUSY);
	const int64_t period_ms =
		(int64_t)led_pattern_duration_ms(led_pattern_make(LED_PATTERN_CRYPTO_OPERATION));
	int64_t periods;

	if (busy) {
		indication->crypto_end_ms = LED_INDICATION_NO_DEADLINE;
	} else if (indication->crypto_busy &&
		   (indication->shown.identifier == LED_PATTERN_CRYPTO_OPERATION)) {
		periods = (now_ms - indication->shown_start_ms + period_ms - 1) / period_ms;
		indication->crypto_end_ms =
			indication->shown_start_ms + (MAX(periods, 1) * period_ms);
	} else {
		/* Still idle, or the crypto pattern was hidden: nothing to end. */
	}

	indication->crypto_busy = busy;
	led_indication_refresh(indication, now_ms, output);
}

/**
 * @brief Handle a message of ble_transport_state_channel: connected or advertising.
 *
 * @param indication Indication.
 * @param now_ms Time of the message.
 * @param message BLE transport state.
 * @param[out] output Result.
 */
void led_indication_on_ble_state(struct led_indication *indication, int64_t now_ms,
				 const struct ble_transport_state_message *message,
				 struct led_indication_output *output)
{
	indication->ble_state = message->state;
	led_indication_refresh(indication, now_ms, output);
}

/**
 * @brief Handle a message of nfc_event_channel: each event starts the NFC event one-shot.
 *
 * @param indication Indication.
 * @param now_ms Time of the message.
 * @param message NFC event.
 * @param[out] output Result.
 */
void led_indication_on_nfc_event(struct led_indication *indication, int64_t now_ms,
				 const struct nfc_event_message *message,
				 struct led_indication_output *output)
{
	ARG_UNUSED(message);

	led_indication_one_shot_start(&indication->nfc_event, LED_PATTERN_NFC_EVENT, now_ms);
	led_indication_refresh(indication, now_ms, output);
}

/**
 * @brief Handle the deadlines due at a time.
 *
 * @param indication Indication.
 * @param now_ms Current time.
 * @param[out] output Result.
 */
void led_indication_advance(struct led_indication *indication, int64_t now_ms,
			    struct led_indication_output *output)
{
	led_indication_refresh(indication, now_ms, output);
}
