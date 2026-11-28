/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the hmac-secret extension of an assertion.
 *
 * The platform sends one or two salts of 32 bytes, encrypted with a secret shared through the key
 * agreement key of ClientPIN; the badge answers with HMAC-SHA-256 of each salt with a CredRandom
 * of the credential, encrypted the same way (CTAP 2.1, section 12.5). CredRandomWithUV serves
 * when the user is verified, CredRandomWithoutUV otherwise: both are derived from the credential
 * (security_key_credential.h), for every credential.
 */

#ifndef TESSERA_SECURITY_KEY_HMAC_SECRET_H_
#define TESSERA_SECURITY_KEY_HMAC_SECRET_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_credential.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"

/** Longest encrypted output: the IV of protocol two, then two outputs. */
#define SECURITY_KEY_HMAC_SECRET_OUTPUT_SIZE_MAX                                                   \
	(16U + (2U * SECURITY_KEY_CREDENTIAL_HMAC_SECRET_SALT_SIZE))

/**
 * @brief Compute the encrypted output of hmac-secret for a credential.
 *
 * pinUvAuthProtocol one serves when the platform names none.
 *
 * @param relying_party Opened relying party.
 * @param id Credential ID, known to the relying party.
 * @param user_verified The user is verified: the UV flag of the assertion.
 * @param input The hmac-secret input of the request.
 * @param[out] output Encrypted output, SECURITY_KEY_HMAC_SECRET_OUTPUT_SIZE_MAX of room.
 * @param[out] output_length Length of the encrypted output.
 * @param[out] health Health: faulty when the engine fails.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                Computed.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER A protocol that is not supported, no key
 *                                                    agreement key of this power cycle, a point
 *                                                    not on the curve, or salts that do not
 *                                                    decrypt to 32 or 64 bytes.
 * @retval SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID  A wrong saltAuth.
 * @retval SECURITY_KEY_CTAP_STATUS_OTHER             The engine fails.
 */
enum security_key_ctap_status security_key_hmac_secret_compute(
	const struct security_key_credential_relying_party *relying_party, const uint8_t *id,
	bool user_verified, const struct security_key_ctap_hmac_secret_input *input,
	uint8_t *output, size_t *output_length, enum security_key_ctap_health *health);

#endif /* TESSERA_SECURITY_KEY_HMAC_SECRET_H_ */
