/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake of the cryptographic interface of the crypto service: see fake_crypto.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

#include "fake_crypto.h"
#include "token_pin.h"

/* Bits of the PIN key. */
#define FAKE_CRYPTO_PIN_KEY_BITS 256U

struct fake_crypto fake_crypto;

/**
 * @brief Count a call, log it, and tell whether it fails.
 *
 * @param call Kind of call.
 * @param offset Offset of a read or an update, 0 otherwise.
 * @param length Length of a read or an update, 0 otherwise.
 * @param first_byte First byte of an update, 0 otherwise.
 *
 * @return PSA_SUCCESS, or the status of a failing call.
 */
static psa_status_t fake_crypto_call(enum fake_crypto_call call, size_t offset, size_t length,
				     uint8_t first_byte)
{
	fake_crypto.calls[call]++;

	if (fake_crypto.log_count < FAKE_CRYPTO_LOG_SIZE) {
		fake_crypto.log[fake_crypto.log_count] = (struct fake_crypto_log_entry){
			.call = call,
			.offset = offset,
			.length = length,
			.first_byte = first_byte,
		};
		fake_crypto.log_count++;
	}

	if (fake_crypto.failure[call] == PSA_SUCCESS) {
		return PSA_SUCCESS;
	}

	if (fake_crypto.failure_skip[call] > 0U) {
		fake_crypto.failure_skip[call]--;
		return PSA_SUCCESS;
	}

	return fake_crypto.failure[call];
}

/**
 * @brief Find the bytes of a data zone.
 *
 * @param zone Data zone.
 * @param offset Offset in the zone.
 * @param length Number of bytes.
 *
 * @return The bytes, or NULL for bytes outside the zones.
 */
static uint8_t *fake_crypto_zone(uint8_t zone, size_t offset, size_t length)
{
	uint8_t *bytes = (zone == 0U) ? fake_crypto.zone_0 : fake_crypto.zone_1;
	const size_t size = (zone == 0U) ? sizeof(fake_crypto.zone_0) : sizeof(fake_crypto.zone_1);

	if ((zone >= TESSERA_CRYPTO_DATA_ZONE_COUNT) || (length == 0U) ||
	    (length > TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX) || (offset > size) ||
	    (length > (size - offset))) {
		return NULL;
	}

	return &bytes[offset];
}

void fake_crypto_reset(void)
{
	if (fake_crypto.pin_key != PSA_KEY_ID_NULL) {
		(void)psa_destroy_key(fake_crypto.pin_key);
	}

	(void)memset(&fake_crypto, 0, sizeof(fake_crypto));
	fake_crypto.paired = true;
	fake_crypto.configured = true;
	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
}

void fake_crypto_fail(enum fake_crypto_call call, psa_status_t status, unsigned int skip)
{
	fake_crypto.failure[call] = status;
	fake_crypto.failure_skip[call] = skip;
}

void fake_crypto_clear_log(void)
{
	fake_crypto.log_count = 0U;
	(void)memset(fake_crypto.calls, 0, sizeof(fake_crypto.calls));
}

psa_status_t tessera_crypto_read_data_zone(uint8_t zone, size_t offset, uint8_t *buffer,
					   size_t length)
{
	const psa_status_t status = fake_crypto_call(FAKE_CRYPTO_CALL_READ, offset, length, 0U);
	const uint8_t *bytes = fake_crypto_zone(zone, offset, length);

	if (status != PSA_SUCCESS) {
		return status;
	}
	if (bytes == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (!fake_crypto.paired) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	(void)memcpy(buffer, bytes, length);

	return PSA_SUCCESS;
}

psa_status_t tessera_crypto_update_data_zone(uint8_t zone, size_t offset, const uint8_t *data,
					     size_t length)
{
	const psa_status_t status = fake_crypto_call(FAKE_CRYPTO_CALL_UPDATE, offset, length,
						     (length != 0U) ? data[0] : 0U);
	uint8_t *bytes = fake_crypto_zone(zone, offset, length);

	if (status != PSA_SUCCESS) {
		return status;
	}
	if (bytes == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (!fake_crypto.paired) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	(void)memcpy(bytes, data, length);

	return PSA_SUCCESS;
}

psa_status_t tessera_crypto_mac_compute(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
					size_t input_length, uint8_t *mac, size_t mac_size,
					size_t *mac_length)
{
	const psa_status_t status = fake_crypto_call(FAKE_CRYPTO_CALL_MAC, 0U, 0U, 0U);

	if (status != PSA_SUCCESS) {
		return status;
	}
	if ((key != TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_PIN_KEY_SLOT)) ||
	    !fake_crypto.pin_key_present || fake_crypto.pin_key_foreign) {
		return PSA_ERROR_INVALID_HANDLE;
	}

	return psa_mac_compute(fake_crypto.pin_key, alg, input, input_length, mac, mac_size,
			       mac_length);
}

psa_status_t tessera_crypto_get_key_attributes(psa_key_id_t key, psa_key_attributes_t *attributes)
{
	const psa_status_t status = fake_crypto_call(FAKE_CRYPTO_CALL_ATTRIBUTES, 0U, 0U, 0U);

	if (status != PSA_SUCCESS) {
		return status;
	}
	if ((key != TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_PIN_KEY_SLOT)) ||
	    !fake_crypto.pin_key_present) {
		return PSA_ERROR_INVALID_HANDLE;
	}

	*attributes = psa_key_attributes_init();
	psa_set_key_id(attributes, key);
	psa_set_key_lifetime(attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_bits(attributes, FAKE_CRYPTO_PIN_KEY_BITS);
	if (fake_crypto.pin_key_foreign) {
		psa_set_key_type(attributes, PSA_KEY_TYPE_DERIVE);
		psa_set_key_usage_flags(attributes, PSA_KEY_USAGE_DERIVE);
		psa_set_key_algorithm(attributes, PSA_ALG_HKDF(PSA_ALG_SHA_256));
	} else {
		psa_set_key_type(attributes, PSA_KEY_TYPE_HMAC);
		psa_set_key_usage_flags(attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
		psa_set_key_algorithm(attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	}

	return PSA_SUCCESS;
}

psa_status_t tessera_crypto_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
				       size_t data_length, psa_key_id_t *key)
{
	const psa_status_t status = fake_crypto_call(FAKE_CRYPTO_CALL_IMPORT, 0U, 0U, 0U);
	psa_key_attributes_t local = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t imported;

	if (status != PSA_SUCCESS) {
		return status;
	}
	if (psa_get_key_id(attributes) !=
	    TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_PIN_KEY_SLOT)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (fake_crypto.pin_key_present) {
		return PSA_ERROR_ALREADY_EXISTS;
	}
	if (!fake_crypto.configured) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	/* The attributes of the secure element, on a volatile key of the PSA engine. */
	zassert_equal(psa_get_key_lifetime(attributes), TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	zassert_equal(psa_get_key_type(attributes), PSA_KEY_TYPE_HMAC);
	zassert_equal(psa_get_key_algorithm(attributes), PSA_ALG_HMAC(PSA_ALG_SHA_256));
	zassert_equal(psa_get_key_bits(attributes), 8U * data_length);
	psa_set_key_type(&local, PSA_KEY_TYPE_HMAC);
	psa_set_key_usage_flags(&local, psa_get_key_usage_flags(attributes));
	psa_set_key_algorithm(&local, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	imported = psa_import_key(&local, data, data_length, &fake_crypto.pin_key);
	if (imported == PSA_SUCCESS) {
		fake_crypto.pin_key_present = true;
		*key = psa_get_key_id(attributes);
	}

	return imported;
}

psa_status_t tessera_crypto_generate_random(uint8_t *output, size_t output_size)
{
	return psa_generate_random(output, output_size);
}

psa_status_t tessera_crypto_generate_secure_element_random(uint8_t *output, size_t output_size)
{
	const psa_status_t status =
		fake_crypto_call(FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM, 0U, 0U, 0U);

	if (status != PSA_SUCCESS) {
		return status;
	}

	return psa_generate_random(output, output_size);
}

psa_status_t tessera_crypto_hash_compute(psa_algorithm_t alg, const uint8_t *input,
					 size_t input_length, uint8_t *hash, size_t hash_size,
					 size_t *hash_length)
{
	return psa_hash_compute(alg, input, input_length, hash, hash_size, hash_length);
}
