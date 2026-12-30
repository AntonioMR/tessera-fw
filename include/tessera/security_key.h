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

#include <stdbool.h>

#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/user_data_erase.h>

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
 *
 * Each credential is rebuilt from its credential ID with a master secret of the secure element,
 * so the unit must be paired with its secure element and configured for its symmetric key slots.
 * A discoverable credential also keeps a record in the FIDO area of the secure element, with its
 * relying party and its user, for the authentications without an allow list and for the
 * credential management; the PIN and the settings are kept there too. authenticatorReset erases
 * them all, and the master secret with them; so does the erase of the user data
 * (<tessera/user_data_erase.h>), during which every CTAP command is refused. The extensions
 * credProtect and hmac-secret are answered: the level of credProtect is kept in the credential ID,
 * and the secrets of hmac-secret are derived from it.
 * @{
 */

/** Message of security_key_state_channel. */
struct security_key_state_message {
	/**
	 * false after a fault: the secure element or the cryptography failed for a credential. The
	 * next command that uses the secure element with success sets it again. A unit that cannot
	 * hold credentials (not paired, not configured) is not faulty.
	 */
	bool healthy;
	/**
	 * Request that waits for a confirmation of the user:
	 * APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE while a CTAP command waits for the user
	 * presence, APPLICATION_CONFIRMATION_REQUEST_NONE otherwise. Announced NONE after each
	 * outcome, and to withdraw the request.
	 */
	enum application_confirmation_request confirmation_request;
	/**
	 * In the services step of the erase of the user data: whether the credentials and the PIN
	 * are erased. USER_DATA_ERASE_RESULT_NONE before the end, and outside that step.
	 */
	enum user_data_erase_result erase_result;
};

/** State of the security key service. Published by the security key service only. */
ZBUS_CHAN_DECLARE(security_key_state_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_SECURITY_KEY_H_ */
