/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief LED service, internal: the pattern that LED-2 shows for the system state.
 *
 * A pure state machine: it reads no clock and starts no timer. The caller passes each message of
 * the observed channels with its time, in milliseconds of a monotonic clock, and calls
 * led_indication_advance() at the deadline of the last output. Each call returns the level of
 * LED-2, the next deadline and whether the service is quiesced.
 *
 * The facts of the messages select the pattern of the highest priority (<tessera/led.h>). A
 * pattern that stays selected keeps its timing when other facts change; a pattern that is
 * selected anew starts from its first step at the time of the call, or a one-shot at its own
 * start.
 *
 * Every call first handles what is already due (the end of a one-shot, the start of the update
 * reverted one-shot, the end of the crypto pattern), as if led_indication_advance() had run on
 * time.
 */

#ifndef TESSERA_LED_INDICATION_H_
#define TESSERA_LED_INDICATION_H_

#include <stdbool.h>
#include <stdint.h>

#include <tessera/application.h>
#include <tessera/ble_transport.h>
#include <tessera/crypto.h>
#include <tessera/input_service.h>
#include <tessera/nfc.h>
#include <tessera/power.h>

#include "led_pattern.h"

/** Value of the next deadline when nothing is pending. */
#define LED_INDICATION_NO_DEADLINE INT64_MAX

/** A one-shot and the time it started. */
struct led_indication_one_shot {
	/** Pattern of the one-shot, LED_PATTERN_OFF when there is none. */
	enum led_pattern_identifier identifier;
	/** Time the one-shot started. */
	int64_t start_ms;
};

/** State of the indication. Initialise it with led_indication_init(). */
struct led_indication {
	/** Lifecycle state of the application. */
	enum application_lifecycle_state lifecycle_state;
	/** The application has entered Run since the start-up. */
	bool run_entered;
	/** Error code of the application state. */
	enum application_error_code error_code;
	/** The image upload window is open. */
	bool upload_window_open;
	/** Time the upload window opened, while it is open. */
	int64_t upload_window_open_ms;
	/** A user confirmation is pending. */
	bool confirmation_pending;
	/** Each button is held. */
	bool button_held[INPUT_SERVICE_BUTTON_COUNT];
	/** Last phase of the press of each button. */
	enum input_service_press_phase button_phase[INPUT_SERVICE_BUTTON_COUNT];
	/** Button pressed last. */
	enum input_service_button last_pressed_button;
	/** A crypto operation is in progress. */
	bool crypto_busy;
	/**
	 * After the end of a crypto operation, the crypto pattern shows until this time: the end of
	 * its current period. LED_INDICATION_NO_DEADLINE when it does not.
	 */
	int64_t crypto_end_ms;
	/** Charger state. */
	enum power_charge_state charge;
	/** State of the BLE transport. */
	enum ble_transport_state ble_state;
	/** One-shot of priority 3: accepted or refused. */
	struct led_indication_one_shot outcome;
	/** One-shot of priority 5: application start. */
	struct led_indication_one_shot application_start;
	/** One-shot of priority 8: NFC event. */
	struct led_indication_one_shot nfc_event;
	/** The bootloader reverted an update: shown once the application runs. */
	bool update_reverted_pending;
	/** Start of the update reverted one-shot, LED_INDICATION_NO_DEADLINE when not scheduled. */
	int64_t update_reverted_start_ms;
	/** Pattern shown. */
	struct led_pattern shown;
	/** Time the shown pattern started. */
	int64_t shown_start_ms;
};

/** Result of a call. */
struct led_indication_output {
	/** LED-2 is on. */
	bool on;
	/** Time of the next call of led_indication_advance(), LED_INDICATION_NO_DEADLINE if none.
	 */
	int64_t next_deadline_ms;
	/** In a transient state of the application, LED-2 is off with nothing left to show. */
	bool quiesced;
	/** Pattern shown. */
	struct led_pattern pattern;
};

/**
 * @brief Tell whether a lifecycle state is transient: quiescing before a reset or a power-off.
 *
 * @param lifecycle_state Lifecycle state.
 *
 * @retval true  Revert, Reboot, EnterBootloader or SystemOff.
 * @retval false Init, Run, Erase or Error.
 */
bool led_indication_is_transient(enum application_lifecycle_state lifecycle_state);

/**
 * @brief Initialise an indication: application in Init, no fact, LED-2 off.
 *
 * @param indication Indication.
 */
void led_indication_init(struct led_indication *indication);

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
					 struct led_indication_output *output);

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
					 struct led_indication_output *output);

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
				   struct led_indication_output *output);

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
				   struct led_indication_output *output);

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
				    struct led_indication_output *output);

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
				 struct led_indication_output *output);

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
				 struct led_indication_output *output);

/**
 * @brief Handle the deadlines due at a time.
 *
 * @param indication Indication.
 * @param now_ms Current time.
 * @param[out] output Result.
 */
void led_indication_advance(struct led_indication *indication, int64_t now_ms,
			    struct led_indication_output *output);

#endif /* TESSERA_LED_INDICATION_H_ */
