/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the PINs of the card.
 *
 * See token_pin.h. Runs on the queue of the token only. Each copy of a PIN is erased after use.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/security_log.h>
#include <tessera/token.h>

#include "token_area.h"
#include "token_crypto_error.h"
#include "token_key.h"
#include "token_pin.h"
#include "token_store.h"

/** Identifier of the PIN key. */
#define TOKEN_PIN_KEY_ID TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_PIN_KEY_SLOT)

/** Algorithm of the PIN key. */
#define TOKEN_PIN_KEY_ALGORITHM PSA_ALG_HMAC(PSA_ALG_SHA_256)

/** Longest message of the HMAC of a PIN: the salt, then the PIN. */
#define TOKEN_PIN_MESSAGE_SIZE_MAX (TOKEN_AREA_PIN_SALT_SIZE + TOKEN_PIN_SIZE_MAX)

BUILD_ASSERT(TOKEN_PIN_MESSAGE_SIZE_MAX <= TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX,
	     "The secure element computes the HMAC of a PIN in one command");

/**
 * @brief Erase a buffer: a copy of a PIN, or of key material.
 *
 * @param buffer Buffer.
 * @param size Size of the buffer.
 */
static void token_pin_erase(void *buffer, size_t size)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0U; index < size; index++) {
		byte[index] = 0U;
	}
}

/**
 * @brief Compare two byte strings in a time that does not depend on their content.
 *
 * @param first First string.
 * @param second Second string.
 * @param size Size of each string.
 *
 * @return true if the strings are equal.
 */
static bool token_pin_equal(const uint8_t *first, const uint8_t *second, size_t size)
{
	uint8_t difference = 0U;

	for (size_t index = 0U; index < size; index++) {
		difference |= (uint8_t)(first[index] ^ second[index]);
	}

	return difference == 0U;
}

/**
 * @brief Compute the HMAC of a salt and a PIN with the PIN key.
 *
 * @param salt Salt, TOKEN_AREA_PIN_SALT_SIZE bytes.
 * @param value PIN. May be NULL if length is 0.
 * @param length Length of the PIN, at most TOKEN_PIN_SIZE_MAX.
 * @param[out] mac HMAC, TOKEN_AREA_PIN_MAC_SIZE bytes.
 *
 * @return 0, or an error of the top of token_pin.h.
 */
static int token_pin_compute_mac(const uint8_t *salt, const uint8_t *value, size_t length,
				 uint8_t *mac)
{
	uint8_t message[TOKEN_PIN_MESSAGE_SIZE_MAX];
	size_t mac_length = 0U;
	int result;

	(void)memcpy(message, salt, TOKEN_AREA_PIN_SALT_SIZE);
	if (length != 0U) {
		(void)memcpy(&message[TOKEN_AREA_PIN_SALT_SIZE], value, length);
	}

	result = token_crypto_error(tessera_crypto_mac_compute(
		TOKEN_PIN_KEY_ID, TOKEN_PIN_KEY_ALGORITHM, message,
		TOKEN_AREA_PIN_SALT_SIZE + length, mac, TOKEN_AREA_PIN_MAC_SIZE, &mac_length));
	token_pin_erase(message, sizeof(message));

	if ((result == 0) && (mac_length != TOKEN_AREA_PIN_MAC_SIZE)) {
		result = -EIO;
	}

	return result;
}

/**
 * @brief Write the record of a PIN: a new salt, the HMAC, no wrong presentation.
 *
 * @param[out] record Record, TOKEN_AREA_PIN_RECORD_SIZE bytes.
 * @param value PIN. May be NULL if length is 0.
 * @param length Length of the PIN: 0 for a PIN that is not set.
 *
 * @return 0, or an error of the top of token_pin.h.
 */
static int token_pin_write_record(uint8_t *record, const uint8_t *value, size_t length)
{
	uint8_t salt[TOKEN_AREA_PIN_SALT_SIZE];
	uint8_t mac[TOKEN_AREA_PIN_MAC_SIZE];
	int result;

	if (length == 0U) {
		token_area_write_pin_record(record, 0U, NULL, NULL);
		return 0;
	}

	result = token_crypto_error(tessera_crypto_generate_random(salt, sizeof(salt)));
	if (result == 0) {
		result = token_pin_compute_mac(salt, value, length, mac);
	}
	if (result == 0) {
		token_area_write_pin_record(record, length, salt, mac);
	}

	return result;
}

/**
 * @brief PIN of the security event log for a PIN of the token.
 *
 * @param pin PIN of the token.
 *
 * @return An enum security_log_pin.
 */
enum security_log_pin token_pin_log_pin(enum token_pin pin)
{
	switch (pin) {
	case TOKEN_PIN_RESETTING_CODE:
		return SECURITY_LOG_PIN_TOKEN_RESETTING_CODE;
	case TOKEN_PIN_ADMIN:
		return SECURITY_LOG_PIN_TOKEN_ADMIN;
	default:
		return SECURITY_LOG_PIN_TOKEN_USER;
	}
}

/**
 * @brief Record a wrong PIN in the security event log: with the retries left, or as blocked when
 * it took the last retry.
 *
 * @param pin PIN.
 * @param failures Wrong presentations, this one included.
 */
static void token_pin_record_wrong(enum token_pin pin, uint8_t failures)
{
	const uint8_t detail = (uint8_t)token_pin_log_pin(pin);

	if (failures < TOKEN_AREA_PIN_RETRIES) {
		security_log_record(SECURITY_LOG_EVENT_PIN_WRONG, detail,
				    TOKEN_AREA_PIN_RETRIES - failures, 0U);
	} else {
		security_log_record(SECURITY_LOG_EVENT_PIN_BLOCKED, detail,
				    SECURITY_LOG_PIN_BLOCK_UNTIL_RESET, 0U);
	}
}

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
		      enum token_pin_outcome *outcome)
{
	const size_t failures_offset =
		TOKEN_AREA_PIN_RECORD_OFFSET(pin) + TOKEN_AREA_PIN_FAILURES_OFFSET;
	uint8_t stored_salt[TOKEN_AREA_PIN_SALT_SIZE];
	uint8_t stored_mac[TOKEN_AREA_PIN_MAC_SIZE];
	uint8_t mac[TOKEN_AREA_PIN_MAC_SIZE];
	const uint8_t *record;
	size_t stored_length;
	uint8_t failures;
	bool right;
	int result;

	if (((uint32_t)pin >= (uint32_t)TOKEN_PIN_COUNT) || (length > TOKEN_PIN_SIZE_MAX) ||
	    ((value == NULL) && (length != 0U))) {
		return -EINVAL;
	}

	result = token_store_load();
	if (result != 0) {
		return result;
	}

	record = &token_store_area()[TOKEN_AREA_PIN_RECORD_OFFSET(pin)];
	stored_length = token_area_pin_length(token_store_area(), pin);
	failures = record[TOKEN_AREA_PIN_FAILURES_OFFSET];
	if ((stored_length == 0U) || (failures >= TOKEN_AREA_PIN_RETRIES)) {
		*outcome = TOKEN_PIN_OUTCOME_BLOCKED;
		return 0;
	}

	(void)memcpy(stored_salt, &record[TOKEN_AREA_PIN_SALT_OFFSET], sizeof(stored_salt));
	(void)memcpy(stored_mac, &record[TOKEN_AREA_PIN_MAC_OFFSET], sizeof(stored_mac));

	/* Counted as wrong first: a reset before the comparison gives no attempt back. */
	failures++;
	result = token_store_update(failures_offset, &failures, sizeof(failures));
	if (result == 0) {
		result = token_pin_compute_mac(stored_salt, value, length, mac);
	}
	if (result != 0) {
		return result;
	}

	right = (length == stored_length) && token_pin_equal(mac, stored_mac, sizeof(mac));
	if (!right) {
		token_pin_record_wrong(pin, failures);
		*outcome = TOKEN_PIN_OUTCOME_WRONG;
		return 0;
	}

	failures = 0U;
	result = token_store_update(failures_offset, &failures, sizeof(failures));
	if (result == 0) {
		*outcome = TOKEN_PIN_OUTCOME_RIGHT;
	}

	return result;
}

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
int token_pin_set(enum token_pin pin, const uint8_t *value, size_t length)
{
	uint8_t record[TOKEN_AREA_PIN_RECORD_SIZE];
	int result;

	if (!token_area_pin_length_is_valid(pin, length) || ((value == NULL) && (length != 0U))) {
		return -EINVAL;
	}

	result = token_pin_write_record(record, value, length);
	if (result == 0) {
		result = token_store_update(TOKEN_AREA_PIN_RECORD_OFFSET(pin), record,
					    sizeof(record));
	}

	return result;
}

/**
 * @brief Check that the PIN key is in the secure element, or put it there.
 *
 * A new PIN key mixes random bytes of the secure element and of the PSA engine with SHA-256, so
 * that it does not depend on one generator alone, and is imported in plaintext.
 *
 * @return 0 once the slot holds the PIN key, or an error of the top of this file: -EPERM when
 *         the secure element is not configured for its symmetric key slots.
 */
int token_pin_prepare_key(void)
{
	return token_key_prepare_symmetric(TOKEN_PIN_KEY_SLOT, PSA_KEY_TYPE_HMAC,
					   PSA_KEY_USAGE_SIGN_MESSAGE, TOKEN_PIN_KEY_ALGORITHM);
}

/**
 * @brief Destroy the PIN key, for the factory reset: the next setup puts a new one.
 *
 * @return 0, also when the slot holds no key, or an error of the top of this file.
 */
int token_pin_destroy_key(void)
{
	const psa_status_t status = tessera_crypto_destroy_key(
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_PIN_KEY_SLOT));

	return (status == PSA_ERROR_INVALID_HANDLE) ? 0 : token_crypto_error(status);
}

/**
 * @brief Set the first PINs of a card in its factory state: the header of an operational card and
 * the three PIN records, in one atomic update.
 *
 * @param pins The PINs, within their limits.
 *
 * @return 0, -EINVAL for a length out of the limits of a PIN, or an error of the top of this
 *         file.
 */
int token_pin_set_up(const struct token_setup_pins *pins)
{
	const uint8_t *const values[TOKEN_PIN_COUNT] = {
		[TOKEN_PIN_USER] = pins->user_pin,
		[TOKEN_PIN_RESETTING_CODE] = pins->resetting_code,
		[TOKEN_PIN_ADMIN] = pins->admin_pin,
	};
	const size_t lengths[TOKEN_PIN_COUNT] = {
		[TOKEN_PIN_USER] = pins->user_pin_length,
		[TOKEN_PIN_RESETTING_CODE] = pins->resetting_code_length,
		[TOKEN_PIN_ADMIN] = pins->admin_pin_length,
	};
	uint8_t setup[TOKEN_AREA_SETUP_SIZE];
	int result = 0;

	for (size_t pin = 0U; pin < (size_t)TOKEN_PIN_COUNT; pin++) {
		if (!token_area_pin_length_is_valid((enum token_pin)pin, lengths[pin]) ||
		    ((values[pin] == NULL) && (lengths[pin] != 0U))) {
			return -EINVAL;
		}
	}

	result = token_pin_prepare_key();

	token_area_write_operational_header(&setup[TOKEN_AREA_HEADER_OFFSET]);
	for (size_t pin = 0U; (result == 0) && (pin < (size_t)TOKEN_PIN_COUNT); pin++) {
		result = token_pin_write_record(&setup[TOKEN_AREA_PIN_RECORD_OFFSET(pin)],
						values[pin], lengths[pin]);
	}

	if (result == 0) {
		result = token_store_update(TOKEN_AREA_HEADER_OFFSET, setup, sizeof(setup));
	}

	return result;
}
