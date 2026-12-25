/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief LED service: the level of LED-3 USB Session for the USB session.
 *
 * See led_usb_session.h.
 */

#include <stdbool.h>
#include <stdint.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/settings_service.h>
#include <tessera/usb_transport.h>

#include "led_indication.h"
#include "led_usb_session.h"

/**
 * @brief Tell whether the session lights LED-3: the card is powered on and the application runs.
 *
 * @param usb_session State of LED-3.
 *
 * @retval true  Session open in Run.
 * @retval false No session, a suspended bus, or the application out of Run.
 */
static bool led_usb_session_is_open(const struct led_usb_session *usb_session)
{
	return (usb_session->usb_state == USB_TRANSPORT_STATE_SESSION_OPEN) &&
	       (usb_session->lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN);
}

/**
 * @brief Tell whether an operation or a write is in flight: a lit LED-3 waits for its end.
 *
 * @param usb_session State of LED-3.
 *
 * @retval true  A crypto operation is in progress, or a healthy Settings has changes to write.
 * @retval false Nothing to wait for.
 */
static bool led_usb_session_must_wait(const struct led_usb_session *usb_session)
{
	return usb_session->crypto_busy ||
	       (usb_session->writes_pending && usb_session->settings_healthy);
}

/**
 * @brief Update LED-3 from the facts, then write the result.
 *
 * Without USB power LED-3 is off. Otherwise it is lit by the session, and stays lit after it
 * while an operation or a write is in flight. Out of the session no pulse runs.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Current time.
 * @param[out] output Result.
 */
static void led_usb_session_update(struct led_usb_session *usb_session, int64_t now_ms,
				   struct led_usb_session_output *output)
{
	const bool open = led_usb_session_is_open(usb_session);
	bool pulse_off;

	usb_session->lit = (usb_session->usb_state != USB_TRANSPORT_STATE_DETACHED) &&
			   (open || (usb_session->lit && led_usb_session_must_wait(usb_session)));

	if (!open) {
		usb_session->pulse_end_ms = INT64_MIN;
		usb_session->next_pulse_ms = INT64_MIN;
	}

	pulse_off = now_ms < usb_session->pulse_end_ms;

	output->on = usb_session->lit && !pulse_off;
	output->lit = usb_session->lit;
	output->next_deadline_ms =
		pulse_off ? usb_session->pulse_end_ms : LED_USB_SESSION_NO_DEADLINE;
	output->quiesced =
		led_indication_is_transient(usb_session->lifecycle_state) && !usb_session->lit;
}

/**
 * @brief Initialise LED-3: off, no USB power, application in Init, no crypto operation, nothing
 * to write.
 *
 * @param usb_session State of LED-3.
 */
void led_usb_session_init(struct led_usb_session *usb_session)
{
	usb_session->usb_state = USB_TRANSPORT_STATE_DETACHED;
	usb_session->lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT;
	usb_session->crypto_busy = false;
	usb_session->writes_pending = false;
	usb_session->settings_healthy = true;
	usb_session->lit = false;
	usb_session->pulse_end_ms = INT64_MIN;
	usb_session->next_pulse_ms = INT64_MIN;
}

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
				  struct led_usb_session_output *output)
{
	usb_session->usb_state = message->state;
	led_usb_session_update(usb_session, now_ms, output);
}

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
					  struct led_usb_session_output *output)
{
	usb_session->lifecycle_state = message->lifecycle_state;
	led_usb_session_update(usb_session, now_ms, output);
}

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
				     struct led_usb_session_output *output)
{
	usb_session->crypto_busy = (message->activity == CRYPTO_ACTIVITY_BUSY);
	led_usb_session_update(usb_session, now_ms, output);
}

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
				       struct led_usb_session_output *output)
{
	usb_session->writes_pending = message->writes_pending;
	usb_session->settings_healthy = message->healthy;
	led_usb_session_update(usb_session, now_ms, output);
}

/**
 * @brief Handle a transfer of the host: the pulse, during the session, unless the previous pulse
 * started less than LED_USB_SESSION_PULSE_PERIOD_MS ago.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Time of the transfer.
 * @param[out] output Result.
 */
void led_usb_session_on_transfer(struct led_usb_session *usb_session, int64_t now_ms,
				 struct led_usb_session_output *output)
{
	if (led_usb_session_is_open(usb_session) && (now_ms >= usb_session->next_pulse_ms)) {
		usb_session->pulse_end_ms = now_ms + LED_USB_SESSION_PULSE_OFF_MS;
		usb_session->next_pulse_ms = now_ms + LED_USB_SESSION_PULSE_PERIOD_MS;
	}

	led_usb_session_update(usb_session, now_ms, output);
}

/**
 * @brief Handle the deadline due at a time: the end of the off step of a pulse.
 *
 * @param usb_session State of LED-3.
 * @param now_ms Current time.
 * @param[out] output Result.
 */
void led_usb_session_advance(struct led_usb_session *usb_session, int64_t now_ms,
			     struct led_usb_session_output *output)
{
	led_usb_session_update(usb_session, now_ms, output);
}
