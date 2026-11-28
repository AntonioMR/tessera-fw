/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the hmac-secret extension of an assertion.
 *
 * See security_key_hmac_secret.h.
 *
 * Reference: CTAP 2.1, section 12.5 (HMAC secret extension).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "security_key_client_pin.h"
#include "security_key_credential.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_hmac_secret.h"
#include "security_key_pin_protocol.h"

/** Longest salts: two. */
#define SECURITY_KEY_HMAC_SECRET_SALTS_SIZE_MAX (2U * SECURITY_KEY_CREDENTIAL_HMAC_SECRET_SALT_SIZE)

BUILD_ASSERT(SECURITY_KEY_HMAC_SECRET_OUTPUT_SIZE_MAX == (SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE +
							  SECURITY_KEY_HMAC_SECRET_SALTS_SIZE_MAX),
	     "The IV of protocol two, then two outputs");

/**
 * @brief Erase a buffer that held a secret, so that no copy stays in memory.
 *
 * @param buffer Buffer to erase.
 * @param size Size of the buffer in bytes.
 *
 * @internal
 * Volatile accesses: the compiler cannot drop the stores to a buffer that is not used again.
 * @endinternal
 */
static void security_key_hmac_secret_wipe(void *buffer, size_t size)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0U; index < size; index++) {
		byte[index] = 0U;
	}
}

/**
 * @brief Status of an error of the engine or of the input.
 *
 * @param error Error number: -EIO is a fault of the engine, the others are of the input.
 * @param[out] health Health: faulty for -EIO.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OTHER for -EIO, else INVALID_PARAMETER.
 */
static enum security_key_ctap_status
security_key_hmac_secret_failure(int error, enum security_key_ctap_health *health)
{
	if (error == -EIO) {
		*health = SECURITY_KEY_CTAP_HEALTH_FAULTY;
		return SECURITY_KEY_CTAP_STATUS_OTHER;
	}

	return SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
}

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
	uint8_t *output, size_t *output_length, enum security_key_ctap_health *health)
{
	const uint32_t protocol =
		input->protocol_present ? input->protocol : SECURITY_KEY_PIN_PROTOCOL_ONE;
	struct security_key_pin_protocol_secret secret = {0};
	uint8_t salts[SECURITY_KEY_HMAC_SECRET_SALTS_SIZE_MAX];
	uint8_t outputs[SECURITY_KEY_HMAC_SECRET_SALTS_SIZE_MAX];
	size_t salts_length = 0U;
	enum security_key_ctap_status status = SECURITY_KEY_CTAP_STATUS_OK;
	int error;

	*output_length = 0U;

	error = security_key_client_pin_agree_extension(protocol, input->key_agreement, &secret);
	if (error != 0) {
		status = security_key_hmac_secret_failure(error, health);
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    !security_key_pin_protocol_verify(
		    protocol, secret.hmac_key, input->salt_encrypted, input->salt_encrypted_size,
		    input->salt_authentication, input->salt_authentication_size)) {
		status = SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		error = security_key_pin_protocol_decrypt(&secret, input->salt_encrypted,
							  input->salt_encrypted_size, salts,
							  sizeof(salts), &salts_length);
		if (error != 0) {
			status = security_key_hmac_secret_failure(error, health);
		}
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		error = security_key_credential_hmac_secret(relying_party, id, user_verified, salts,
							    salts_length, outputs);
		if (error != 0) {
			/* -EINVAL: salts of another size than one or two. */
			status = security_key_hmac_secret_failure(error, health);
		}
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		error = security_key_pin_protocol_encrypt(&secret, outputs, salts_length, output,
							  SECURITY_KEY_HMAC_SECRET_OUTPUT_SIZE_MAX,
							  output_length);
		if (error != 0) {
			status = security_key_hmac_secret_failure(error, health);
		}
	}

	security_key_pin_protocol_erase(&secret);
	security_key_hmac_secret_wipe(salts, sizeof(salts));
	security_key_hmac_secret_wipe(outputs, sizeof(outputs));
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		*output_length = 0U;
	}

	return status;
}
