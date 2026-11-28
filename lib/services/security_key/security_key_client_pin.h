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
 * - **Use of the token.** A registration or an authentication carries pinUvAuthParam, the tag of
 *   its client data hash with the token. The token must have the permission of the command and,
 *   once bound, the same relying party; the first use binds it to the relying party of the
 *   request. Unused for SECURITY_KEY_CLIENT_PIN_TOKEN_INITIAL_USAGE_MS after it is given, or
 *   older than SECURITY_KEY_CLIENT_PIN_TOKEN_LIFETIME_MS, it is forgotten. A user presence of a
 *   registration or an authentication spends it: the next one needs a new token.
 * - **authenticatorConfig.** toggleAlwaysUv turns alwaysUv on and off in the FIDO area. With a
 *   PIN or alwaysUv set, it needs a token with the acfg permission, whose tag covers 32 bytes of
 *   0xff, the command, the subcommand and subCommandParams.
 * - **Key agreement key.** A volatile P-256 key, made at the first getKeyAgreement after a power
 *   cycle. A request that agrees on a secret without one is refused with INVALID_PARAMETER: its
 *   platform read a key of the previous power cycle, and no retry is spent on it.
 *
 * Everything runs on the module queue. The state in RAM is that of the module: one platform at a
 * time.
 */

#ifndef TESSERA_SECURITY_KEY_CLIENT_PIN_H_
#define TESSERA_SECURITY_KEY_CLIENT_PIN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"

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

/** Time to use a new token for the first time: the initial usage time limit of CTAP 2.1. */
#define SECURITY_KEY_CLIENT_PIN_TOKEN_INITIAL_USAGE_MS 30000

/** Longest life of a token: the maximum usage time period of CTAP 2.1. */
#define SECURITY_KEY_CLIENT_PIN_TOKEN_LIFETIME_MS 600000

/** Permissions of the token of getPinToken, the subcommand of CTAP 2.0. */
#define SECURITY_KEY_CLIENT_PIN_DEFAULT_PERMISSIONS                                                \
	(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL | SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION)

/** Permissions that a token can have: no bio enrollment, no large blobs. */
#define SECURITY_KEY_CLIENT_PIN_SUPPORTED_PERMISSIONS                                              \
	(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL |                                            \
	 SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION |                                              \
	 SECURITY_KEY_CTAP_PERMISSION_CREDENTIAL_MANAGEMENT |                                      \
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
 * @brief Read the settings of the authenticator from its FIDO area.
 *
 * @param[out] settings Settings; no PIN and no flag when they cannot be read.
 * @param[out] health Health of the secure element.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or OTHER when the FIDO area cannot be read.
 */
enum security_key_ctap_status
security_key_client_pin_read_settings(struct security_key_ctap_settings *settings,
				      enum security_key_ctap_health *health);

/**
 * @brief Verify the pinUvAuthParam of a registration or an authentication with the token.
 *
 * The first use binds the token to the relying party of the request.
 *
 * @param pin_auth pinUvAuthParam and pinUvAuthProtocol, pinUvAuthParam present and not empty.
 * @param pin_set A PIN is set.
 * @param permission SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL or ..._GET_ASSERTION.
 * @param client_data_hash Client data hash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE bytes.
 * @param relying_party_id Relying party identifier of the request.
 * @param[out] health Health: faulty when the engine fails.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                Verified: the user is verified.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER  No pinUvAuthProtocol.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER  A protocol that is not supported.
 * @retval SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET        No PIN is set.
 * @retval SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID   No usable token, a wrong tag, no permission,
 *                                                     or another relying party.
 * @retval SECURITY_KEY_CTAP_STATUS_OTHER              The engine fails.
 */
enum security_key_ctap_status
security_key_client_pin_verify(const struct security_key_ctap_pin_auth *pin_auth, bool pin_set,
			       uint32_t permission, const uint8_t *client_data_hash,
			       const struct security_key_ctap_bytes *relying_party_id,
			       enum security_key_ctap_health *health);

/**
 * @brief Answer authenticatorConfig.
 *
 * Subcommand answered: toggleAlwaysUv. A token with the acfg permission is needed when a PIN is
 * set or alwaysUv is; authenticatorConfig does not spend it.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] health Health of the secure element seen by the request.
 *
 * @return Status of the response, a status only.
 */
enum security_key_ctap_status
security_key_client_pin_configure(const uint8_t *parameters, size_t size,
				  enum security_key_ctap_health *health);

/**
 * @brief Verify the pinUvAuthParam of authenticatorCredentialManagement with the token.
 *
 * @param pin_auth pinUvAuthParam and pinUvAuthProtocol.
 * @param message Message that the tag covers: the subcommand, then subCommandParams.
 * @param size Size of the message.
 * @param relying_party_id_hash rpIdHash of the credentials of the subcommand: a token bound to
 *        another relying party is refused. NULL for a subcommand of every relying party: a token
 *        bound to any is refused.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                Verified.
 * @retval SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED     No pinUvAuthParam.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER No pinUvAuthProtocol.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER A protocol that is not supported.
 * @retval SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID  No usable token, a wrong tag, no cm
 *                                                    permission, or another relying party.
 */
enum security_key_ctap_status
security_key_client_pin_verify_management(const struct security_key_ctap_pin_auth *pin_auth,
					  const uint8_t *message, size_t size,
					  const uint8_t *relying_party_id_hash);

/**
 * @brief Tell whether the token can still verify a request: an enumeration started with it ends
 * with it.
 *
 * @retval true  Given, and within its timers.
 * @retval false None, or its time is over.
 */
bool security_key_client_pin_token_alive(void);

/**
 * @brief Spend the token: a registration or an authentication had the user presence.
 */
void security_key_client_pin_spend_token(void);

struct security_key_pin_protocol_secret;

/**
 * @brief Agree on a secret with a key agreement key of the platform, for an extension
 * (hmac-secret): the key agreement key of ClientPIN, of this power cycle.
 *
 * @param protocol PIN/UV auth protocol.
 * @param platform_key Public key of the platform: 0x04, X, Y.
 * @param[out] secret Shared secret, erased on an error.
 *
 * @retval 0       Agreed.
 * @retval -EINVAL No such protocol, no key agreement key, or a public key not on the curve.
 * @retval -EIO    The engine fails.
 */
int security_key_client_pin_agree_extension(uint32_t protocol, const uint8_t *platform_key,
					    struct security_key_pin_protocol_secret *secret);

/**
 * @brief Apply a power cycle: the interface stopped.
 *
 * Destroys the key agreement key, clears the count of wrong PINs in a row and forgets the token.
 */
void security_key_client_pin_power_cycle(void);

#endif /* TESSERA_SECURITY_KEY_CLIENT_PIN_H_ */
