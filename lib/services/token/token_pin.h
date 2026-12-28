/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service, internal: the PINs of the card.
 *
 * The card never stores a PIN. Each PIN record of the OpenPGP area (token_area.h) holds the
 * length of the PIN, its wrong presentations, a random salt and the HMAC-SHA-256 of the salt and
 * the PIN, computed by the PIN key: an HMAC key in symmetric key slot TOKEN_PIN_KEY_SLOT of the
 * secure element. Reading the area is not enough to try PINs offline.
 *
 * A presentation is counted as wrong in the secure element before the HMAC is compared, and set
 * back to none after a right one: a reset or a power loss in between gives no attempt back. A PIN
 * with TOKEN_AREA_PIN_RETRIES wrong presentations is blocked, and so is a PIN that is not set.
 *
 * Errors: those of token_store.h, and -EBADMSG when symmetric key slot TOKEN_PIN_KEY_SLOT holds
 * another kind of key.
 */

#ifndef TESSERA_TOKEN_PIN_H_
#define TESSERA_TOKEN_PIN_H_

#include <stddef.h>
#include <stdint.h>

#include <tessera/security_log.h>
#include <tessera/token.h>

/** Symmetric key slot of the PIN key in the secure element: HMAC-SHA-256, a key of 256 bits. */
#define TOKEN_PIN_KEY_SLOT 2U

/** Outcome of the presentation of a PIN. */
enum token_pin_outcome {
	/** The PIN is right: no wrong presentation left. */
	TOKEN_PIN_OUTCOME_RIGHT,
	/** The PIN is wrong: one more wrong presentation is counted. */
	TOKEN_PIN_OUTCOME_WRONG,
	/** The PIN is blocked, or not set: nothing was compared or counted. */
	TOKEN_PIN_OUTCOME_BLOCKED,
};

/**
 * @brief PIN of the security event log for a PIN of the token.
 *
 * @param pin PIN of the token.
 *
 * @return An enum security_log_pin.
 */
enum security_log_pin token_pin_log_pin(enum token_pin pin);

/**
 * @brief Present a PIN.
 *
 * A wrong PIN is recorded in the security event log with the retries left, or as blocked when it
 * takes the last retry. A presentation of a blocked PIN is not recorded.
 *
 * @param pin PIN.
 * @param value PIN presented. May be NULL if length is 0.
 * @param length Length of the PIN presented, at most TOKEN_PIN_SIZE_MAX.
 * @param[out] outcome Outcome, on success.
 *
 * @return 0 with an outcome, or an error of the top of this file. A failed update of the count
 *         of wrong presentations returns -ENOSPC, and the PIN is not compared.
 */
int token_pin_present(enum token_pin pin, const uint8_t *value, size_t length,
		      enum token_pin_outcome *outcome);

/**
 * @brief Set a new value of a PIN, in one atomic update: a new salt, no wrong presentation.
 *
 * @param pin PIN.
 * @param value New PIN. May be NULL if length is 0.
 * @param length Length of the new PIN, within its limits: 0 for the resetting code erases it.
 *
 * @return 0, -EINVAL for a length out of the limits of the PIN, or an error of the top of this
 *         file.
 */
int token_pin_set(enum token_pin pin, const uint8_t *value, size_t length);

/**
 * @brief Check that the PIN key is in the secure element, or put it there.
 *
 * A new PIN key mixes random bytes of the secure element and of the PSA engine with SHA-256, so
 * that it does not depend on one generator alone, and is imported in plaintext.
 *
 * @return 0 once the slot holds the PIN key, or an error of the top of this file: -EPERM when
 *         the secure element is not configured for its symmetric key slots.
 */
int token_pin_prepare_key(void);

/**
 * @brief Destroy the PIN key, for the factory reset: the next setup puts a new one.
 *
 * @return 0, also when the slot holds no key, or an error of the top of this file.
 */
int token_pin_destroy_key(void);

/**
 * @brief Set the first PINs of a card in its factory state: the header of an operational card and
 * the three PIN records, in one atomic update.
 *
 * @param pins The PINs, within their limits.
 *
 * @return 0, -EINVAL for a length out of the limits of a PIN, or an error of the top of this
 *         file.
 */
int token_pin_set_up(const struct token_setup_pins *pins);

#endif /* TESSERA_TOKEN_PIN_H_ */
