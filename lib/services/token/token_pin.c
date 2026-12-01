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
 * See token_pin.h. Runs on the queue of the token only. Each copy of a PIN, and of the random
 * bytes of a new PIN key, is erased after use.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/token.h>

#include "token_area.h"
#include "token_crypto_error.h"
#include "token_pin.h"
#include "token_store.h"

/** Identifier of the PIN key. */
#define TOKEN_PIN_KEY_ID TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_PIN_KEY_SLOT)

/** Algorithm of the PIN key. */
#define TOKEN_PIN_KEY_ALGORITHM PSA_ALG_HMAC(PSA_ALG_SHA_256)

/** Bits of a byte. */
#define TOKEN_PIN_BITS_PER_BYTE 8U

/** Longest message of the HMAC of a PIN: the salt, then the PIN. */
#define TOKEN_PIN_MESSAGE_SIZE_MAX (TOKEN_AREA_PIN_SALT_SIZE + TOKEN_PIN_SIZE_MAX)

/** Random bytes of each generator in a new PIN key. */
#define TOKEN_PIN_KEY_RANDOM_SIZE TOKEN_PIN_KEY_SIZE

BUILD_ASSERT(TOKEN_PIN_MESSAGE_SIZE_MAX <= TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX,
	     "The secure element computes the HMAC of a PIN in one command");
BUILD_ASSERT(TOKEN_PIN_KEY_RANDOM_SIZE <= TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX,
	     "One command of the secure element gives its random bytes");
BUILD_ASSERT(PSA_HASH_LENGTH(PSA_ALG_SHA_256) == TOKEN_PIN_KEY_SIZE,
	     "SHA-256 gives the bytes of the PIN key");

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
 * @brief Present a PIN.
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
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t random_bytes[2U * TOKEN_PIN_KEY_RANDOM_SIZE];
	uint8_t key_material[TOKEN_PIN_KEY_SIZE];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t length = 0U;
	psa_status_t status;
	int result;

	status = tessera_crypto_get_key_attributes(TOKEN_PIN_KEY_ID, &attributes);
	if (status == PSA_SUCCESS) {
		result = ((psa_get_key_type(&attributes) == PSA_KEY_TYPE_HMAC) &&
			  (psa_get_key_algorithm(&attributes) == TOKEN_PIN_KEY_ALGORITHM))
				 ? 0
				 : -EBADMSG;
		psa_reset_key_attributes(&attributes);
		return result;
	}
	if (status != PSA_ERROR_INVALID_HANDLE) {
		return token_crypto_error(status);
	}

	status = tessera_crypto_generate_secure_element_random(random_bytes,
							       TOKEN_PIN_KEY_RANDOM_SIZE);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_generate_random(&random_bytes[TOKEN_PIN_KEY_RANDOM_SIZE],
							TOKEN_PIN_KEY_RANDOM_SIZE);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_hash_compute(PSA_ALG_SHA_256, random_bytes,
						     sizeof(random_bytes), key_material,
						     sizeof(key_material), &length);
	}
	token_pin_erase(random_bytes, sizeof(random_bytes));

	if (status == PSA_SUCCESS) {
		attributes = psa_key_attributes_init();
		psa_set_key_id(&attributes, TOKEN_PIN_KEY_ID);
		psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
		psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
		psa_set_key_bits(&attributes, TOKEN_PIN_BITS_PER_BYTE * TOKEN_PIN_KEY_SIZE);
		psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
		psa_set_key_algorithm(&attributes, TOKEN_PIN_KEY_ALGORITHM);
		status = tessera_crypto_import_key(&attributes, key_material, sizeof(key_material),
						   &key);
	}
	token_pin_erase(key_material, sizeof(key_material));

	return token_crypto_error(status);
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
