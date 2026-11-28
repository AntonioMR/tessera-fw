/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: authenticatorClientPIN, the PIN and the pinUvAuthToken.
 *
 * - **PIN.** Optional. The platform sets it with setPIN and changes it with changePIN; the FIDO
 *   area keeps its hash and the count of wrong PINs (security_key_store.h). A PIN has
 *   SECURITY_KEY_CLIENT_PIN_LENGTH_MIN code points or more, and SECURITY_KEY_CLIENT_PIN_SIZE_MAX
 *   bytes or fewer.
 * - **Wrong PINs.** Each check counts a wrong PIN in the FIDO area before the PIN is compared, so
 *   that cutting the power during the check does not save a retry; a right PIN clears the count.
 *   After SECURITY_KEY_STORE_PIN_ATTEMPTS wrong PINs the PIN is blocked: only a reset of the
 *   authenticator clears it. After SECURITY_KEY_CLIENT_PIN_CONSECUTIVE_FAILURES_MAX wrong PINs in a
 *   row, no PIN is checked before a power cycle: the interface is unconfigured and configured
 *   again. Each wrong PIN also makes a new key agreement key.
 * - **pinUvAuthToken.** SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE random bytes in RAM, given encrypted
 *   to the platform after a right PIN, with its permissions and, when the platform names one, the
 *   relying party that it is bound to. A new token replaces the previous one; a new PIN or a
 *   power cycle forgets it.
 * - **Key agreement key.** A volatile P-256 key, made at the first getKeyAgreement after a power
 *   cycle. A request that agrees on a secret without one is refused with INVALID_PARAMETER: its
 *   platform read a key of the previous power cycle, and no retry is spent on it.
 *
 * Everything runs on the module queue. The state in RAM is that of the module: one platform at a
 * time.
 */

#ifndef TESSERA_SECURITY_KEY_CLIENT_PIN_H_
#define TESSERA_SECURITY_KEY_CLIENT_PIN_H_

#include <stddef.h>
#include <stdint.h>

#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"

/** Size of a pinUvAuthToken. */
#define SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE 32U

/** Size of a padded PIN: the PIN, then 0x00 bytes. */
#define SECURITY_KEY_CLIENT_PIN_PADDED_SIZE 64U

/** Fewest code points of a PIN: minPINLength of GetInfo. */
#define SECURITY_KEY_CLIENT_PIN_LENGTH_MIN 4U

/** Most bytes of a PIN: one 0x00 byte at least ends a padded PIN. */
#define SECURITY_KEY_CLIENT_PIN_SIZE_MAX (SECURITY_KEY_CLIENT_PIN_PADDED_SIZE - 1U)

/** Wrong PINs in a row after which no PIN is checked before a power cycle. */
#define SECURITY_KEY_CLIENT_PIN_CONSECUTIVE_FAILURES_MAX 3U

/** Permissions of the token of getPinToken, the subcommand of CTAP 2.0. */
#define SECURITY_KEY_CLIENT_PIN_DEFAULT_PERMISSIONS                                                \
	(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL | SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION)

/** Permissions that a token can have: no bio enrollment, no large blobs. */
#define SECURITY_KEY_CLIENT_PIN_SUPPORTED_PERMISSIONS                                              \
	(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL |                                            \
	 SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION |                                              \
	 SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG)

/**
 * @brief Answer authenticatorClientPIN.
 *
 * Subcommands answered: getPINRetries, getKeyAgreement, setPIN, changePIN, getPinToken and
 * getPinUvAuthTokenUsingPinWithPermissions, with the PIN/UV auth protocols one and two.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] result Result, CBOR without the status byte, written on success.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result: 0 for a status only.
 * @param[out] health Health of the secure element seen by the request.
 *
 * @return Status of the response.
 */
enum security_key_ctap_status security_key_client_pin_run(const uint8_t *parameters, size_t size,
							  uint8_t *result, size_t result_size,
							  size_t *result_length,
							  enum security_key_ctap_health *health);

/**
 * @brief Apply a power cycle: the interface stopped.
 *
 * Destroys the key agreement key, clears the count of wrong PINs in a row and forgets the token.
 */
void security_key_client_pin_power_cycle(void);

#endif /* TESSERA_SECURITY_KEY_CLIENT_PIN_H_ */
