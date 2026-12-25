/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief LED service, internal: the level of LED-3 USB Session for the USB session.
 *
 * A pure state machine, like led_indication.h: it reads no clock and starts no timer. The caller
 * passes each message of the observed channels with its time, in milliseconds of a monotonic
 * clock, and calls led_usb_session_advance() at the deadline of the last output.
 *
 * - **Session.** LED-3 lights while the host has the card of the CCID interface powered on
 *   (USB_TRANSPORT_STATE_SESSION_OPEN) and the application is in Run, degraded or not.
 * - **Safe eject.** Once lit, LED-3 stays lit after the session while a crypto operation is in
 *   progress or Settings has changes waiting to be written. The wait only extends a lit LED-3:
 *   it never lights it. Pending changes count while Settings is healthy: after a failed write
 *   nothing is in flight, and the changes may stay pending for good. LED-3 lights only after the
 *   entry into Run, where Settings may write, so the changes that wait in Init (an image in test
 *   mode) never hold it.
 * - **USB power.** Without USB power (USB_TRANSPORT_STATE_DETACHED) LED-3 turns off at once.
 * - **Suspend and transient states.** A suspended bus or a transient state of the application
 *   ends the session: LED-3 stays lit for the wait only. In a transient state, an unlit LED-3 is
 *   quiesced.
 * - **Transfers.** During the session, each transfer of the host turns LED-3 off for
 *   LED_USB_SESSION_PULSE_OFF_MS, at most once every LED_USB_SESSION_PULSE_PERIOD_MS. The end of
 *   the session cancels the pulse.
 */

#ifndef TESSERA_LED_USB_SESSION_H_
#define TESSERA_LED_USB_SESSION_H_

#include <stdbool.h>
#include <stdint.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/settings_service.h>
#include <tessera/usb_transport.h>

/** Value of the next deadline when nothing is pending. */
#define LED_USB_SESSION_NO_DEADLINE INT64_MAX

/** Time LED-3 is off in the pulse of a transfer. */
#define LED_USB_SESSION_PULSE_OFF_MS 50

/** Shortest time between the starts of two pulses: the pulse and LED-3 lit after it. */
#define LED_USB_SESSION_PULSE_PERIOD_MS 100

/** State of LED-3. Initialise it with led_usb_session_init(). */
struct led_usb_session {
	/** State of the USB device. */
	enum usb_transport_state usb_state;
	/** Lifecycle state of the application. */
	enum application_lifecycle_state lifecycle_state;
	/** A crypto operation is in progress. */
	bool crypto_busy;
	/** Settings has changes waiting to be written. */
	bool writes_pending;
	/** Settings can keep the values: its last write did not fail. */
	bool settings_healthy;
	/** LED-3 is lit: the session, or the wait after it. */
	bool lit;
	/** End of the off step of the pulse, INT64_MIN when no pulse runs. */
	int64_t pulse_end_ms;
	/** Earliest start of the next pulse, INT64_MIN when a pulse may start at once. */
	int64_t next_pulse_ms;
};

/** Result of a call. */
struct led_usb_session_output {
	/** LED-3 is on: lit, and not in the off step of a pulse. */
	bool on;
	/** LED-3 is lit: the session, or the wait after it. */
	bool lit;
	/**
	 * Time of the next call of led_usb_session_advance(), LED_USB_SESSION_NO_DEADLINE if
	 * none.
	 */
	int64_t next_deadline_ms;
	/** In a transient state of the application, LED-3 is off. */
	bool quiesced;
};

/**
 * @brief Initialise LED-3: off, no USB power, application in Init, no crypto operation, nothing
 * to write.
 *
 * @param usb_session State of LED-3.
 */
void led_usb_session_init(struct led_usb_session *usb_session);

/**
 * @brief Handle a message of usb_transport_state_channel: the state of the USB device.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Time of the message.
 * @param message State of the USB device.
 * @param[out] output Result.
 */
void led_usb_session_on_usb_state(struct led_usb_session *usb_session, int64_t now_ms,
				  const struct usb_transport_state_message *message,
				  struct led_usb_session_output *output);

/**
 * @brief Handle a message of application_state_channel: the lifecycle state.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Time of the message.
 * @param message Application state.
 * @param[out] output Result.
 */
void led_usb_session_on_application_state(struct led_usb_session *usb_session, int64_t now_ms,
					  const struct application_state_message *message,
					  struct led_usb_session_output *output);

/**
 * @brief Handle a message of crypto_state_channel: the crypto activity.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Time of the message.
 * @param message Crypto state.
 * @param[out] output Result.
 */
void led_usb_session_on_crypto_state(struct led_usb_session *usb_session, int64_t now_ms,
				     const struct crypto_state_message *message,
				     struct led_usb_session_output *output);

/**
 * @brief Handle a message of settings_state_channel: the pending writes and the health.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Time of the message.
 * @param message Settings state.
 * @param[out] output Result.
 */
void led_usb_session_on_settings_state(struct led_usb_session *usb_session, int64_t now_ms,
				       const struct settings_state_message *message,
				       struct led_usb_session_output *output);

/**
 * @brief Handle a transfer of the host: the pulse, during the session, unless the previous pulse
 * started less than LED_USB_SESSION_PULSE_PERIOD_MS ago.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Time of the transfer.
 * @param[out] output Result.
 */
void led_usb_session_on_transfer(struct led_usb_session *usb_session, int64_t now_ms,
				 struct led_usb_session_output *output);

/**
 * @brief Handle the deadline due at a time: the end of the off step of a pulse.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Current time.
 * @param[out] output Result.
 */
void led_usb_session_advance(struct led_usb_session *usb_session, int64_t now_ms,
			     struct led_usb_session_output *output);

#endif /* TESSERA_LED_USB_SESSION_H_ */
