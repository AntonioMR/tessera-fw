/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake hmac-secret of the unit tests of the security key service: the function of
 * security_key_hmac_secret.h without cryptography, with results that the tests choose.
 */

#ifndef FAKE_HMAC_SECRET_H_
#define FAKE_HMAC_SECRET_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_hmac_secret.h"

/** Size of the output that the fake gives: one encrypted output of protocol one. */
#define FAKE_HMAC_SECRET_OUTPUT_SIZE 32U

/** Behaviour and record of the fake. */
struct fake_hmac_secret {
	/** Status of security_key_hmac_secret_compute(). */
	enum security_key_ctap_status status;
	/** Health that it gives. */
	enum security_key_ctap_health health;
	/** Calls of security_key_hmac_secret_compute(). */
	unsigned int count;
	/** user_verified given to the last call. */
	bool user_verified;
	/** Size of saltEnc in the input of the last call. */
	size_t salt_encrypted_size;
};

/** The fake. */
extern struct fake_hmac_secret fake_hmac_secret;

/**
 * @brief Reset the fake: OK, health unchanged, no call.
 */
void fake_hmac_secret_reset(void);

#endif /* FAKE_HMAC_SECRET_H_ */
