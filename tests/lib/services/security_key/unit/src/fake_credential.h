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
#include "security_key_store.h"

/** Most credential IDs that the fake knows: a full FIDO area, and two more. */
#define FAKE_CREDENTIAL_KNOWN_MAX (SECURITY_KEY_STORE_RECORD_COUNT + 2U)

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
	/** Flags given to the last security_key_credential_create(), kept in the ID it makes. */
	uint8_t created_flags;
	/** rpIdHash given to the last security_key_credential_open_hash(). */
	uint8_t opened_hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	/** Result of security_key_credential_public_key(). */
	int public_key_result;
	/** Result of security_key_credential_destroy_master_secret(). */
	int destroy_result;
	/** Calls of security_key_credential_destroy_master_secret(). */
	unsigned int destroy_count;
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
