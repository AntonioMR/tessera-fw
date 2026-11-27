/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake credentials of the unit tests of the security key service: the functions of
 * security_key_credential.h without cryptography, with results that the tests choose.
 */

#ifndef FAKE_CREDENTIAL_H_
#define FAKE_CREDENTIAL_H_

#include <stddef.h>
#include <stdint.h>

#include "security_key_credential.h"
#include "security_key_ctap_response.h"

/** Most credential IDs that the fake knows. */
#define FAKE_CREDENTIAL_KNOWN_MAX 2U

/** Behaviour and record of the fake. */
struct fake_credential {
	/** Result of security_key_credential_open(). */
	int open_result;
	/** Result of security_key_credential_create(). */
	int create_result;
	/** Result of security_key_credential_sign(). */
	int sign_result;
	/** Credential IDs that security_key_credential_is_known() knows. */
	uint8_t known[FAKE_CREDENTIAL_KNOWN_MAX][SECURITY_KEY_CREDENTIAL_ID_SIZE];
	/** Number of known credential IDs. */
	size_t known_count;
	/** Calls of security_key_credential_open(). */
	unsigned int open_count;
	/** Calls of security_key_credential_open() not followed by a close. */
	int open_depth;
	/** Length of the last message signed. */
	size_t signed_length;
	/** Last credential ID that signed. */
	uint8_t signed_id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
};

/** The fake. */
extern struct fake_credential fake_credential;

/** ID that security_key_credential_create() makes. */
extern const uint8_t fake_credential_created_id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

/** DER signature that security_key_credential_sign() gives. */
extern const uint8_t fake_credential_signature[8];

/**
 * @brief Reset the fake: every call succeeds, and no credential ID is known.
 */
void fake_credential_reset(void);

/**
 * @brief Make a credential ID known.
 *
 * @param id Credential ID, SECURITY_KEY_CREDENTIAL_ID_SIZE bytes.
 */
void fake_credential_know(const uint8_t *id);

#endif /* FAKE_CREDENTIAL_H_ */
