/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: public interface.
 */

#ifndef TESSERA_SECURITY_KEY_H_
#define TESSERA_SECURITY_KEY_H_

#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup security_key Security key service
 * @ingroup services_layer
 * @brief FIDO2 security key: CTAP 2.1 over USB HID.
 *
 * The security key answers the CTAP 2.1 commands of the host on the FIDO HID interface of the
 * USB device. Each registration and authentication waits for the user presence, confirmed on a
 * button: the service announces the request on security_key_state_channel, and the application
 * publishes the outcome on application_event_channel (requester
 * APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY).
 * @{
 */

/** Message of security_key_state_channel. */
struct security_key_state_message {
	/**
	 * Request that waits for a confirmation of the user:
	 * APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE while a CTAP command waits for the user
	 * presence, APPLICATION_CONFIRMATION_REQUEST_NONE otherwise. Announced NONE after each
	 * outcome, and to withdraw the request.
	 */
	enum application_confirmation_request confirmation_request;
};

/** State of the security key service. Published by the security key service only. */
ZBUS_CHAN_DECLARE(security_key_state_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_SECURITY_KEY_H_ */
