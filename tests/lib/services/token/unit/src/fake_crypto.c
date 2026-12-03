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

/* Bits of a byte. */
#define FAKE_CRYPTO_BITS_PER_BYTE 8U

/* Size of the nonce of AES-GCM in a symmetric key slot. */
#define FAKE_CRYPTO_GCM_NONCE_SIZE 12U

/* Longest hash that a key of the secure element signs, as the interface says. */
#define FAKE_CRYPTO_HASH_SIZE_MAX 64U

struct fake_crypto fake_crypto;

/**
 * @brief Count a call, log it, and tell whether it fails.
 *
 * @param call Kind of call.
 * @param offset Offset of a read or an update, identifier of the key of the other calls.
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

/**
 * @brief Whether a key identifier is one of the secure element.
 *
 * @param key Identifier.
 *
 * @return true for a key slot or a trusted key.
 */
static bool fake_crypto_is_secure_element_key(psa_key_id_t key)
{
	return (key >= TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U)) &&
	       (key <= TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(TESSERA_CRYPTO_TRUSTED_KEY_LAST));
}

/**
 * @brief Find the symmetric key slot of a key identifier.
 *
 * @param key Identifier.
 *
 * @return The slot, NULL for another identifier.
 */
static struct fake_crypto_slot *fake_crypto_symmetric_slot(psa_key_id_t key)
{
	for (size_t slot = 0U; slot < FAKE_CRYPTO_SYMMETRIC_SLOT_COUNT; slot++) {
		if (key == TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(slot)) {
			return &fake_crypto.symmetric[slot];
		}
	}

	return NULL;
}

/**
 * @brief Find the private key slot of a key identifier, but the device key.
 *
 * @param key Identifier.
 *
 * @return The slot, NULL for another identifier.
 */
static struct fake_crypto_slot *fake_crypto_private_slot(psa_key_id_t key)
{
	for (size_t slot = 1U; slot < FAKE_CRYPTO_PRIVATE_SLOT_COUNT; slot++) {
		if (key == TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(slot)) {
			return &fake_crypto.private_key[slot];
		}
	}

	return NULL;
}

/**
 * @brief Empty a key slot.
 *
 * @param slot Slot.
 */
static void fake_crypto_empty(struct fake_crypto_slot *slot)
{
	if (slot->present) {
		zassert_equal(psa_destroy_key(slot->key), PSA_SUCCESS);
	}

	(void)memset(slot, 0, sizeof(*slot));
}

void fake_crypto_reset(void)
{
	for (size_t slot = 0U; slot < FAKE_CRYPTO_SYMMETRIC_SLOT_COUNT; slot++) {
		fake_crypto_empty(&fake_crypto.symmetric[slot]);
	}
	for (size_t slot = 0U; slot < FAKE_CRYPTO_PRIVATE_SLOT_COUNT; slot++) {
		fake_crypto_empty(&fake_crypto.private_key[slot]);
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
	const psa_status_t status = fake_crypto_call(FAKE_CRYPTO_CALL_MAC, key, 0U, 0U);
	const struct fake_crypto_slot *slot = fake_crypto_symmetric_slot(key);

	if (status != PSA_SUCCESS) {
		return status;
	}
	if ((slot == NULL) || !slot->present || slot->foreign) {
		return PSA_ERROR_INVALID_HANDLE;
	}

	return psa_mac_compute(slot->key, alg, input, input_length, mac, mac_size, mac_length);
}

psa_status_t tessera_crypto_get_key_attributes(psa_key_id_t key, psa_key_attributes_t *attributes)
{
	const psa_status_t status = fake_crypto_call(FAKE_CRYPTO_CALL_ATTRIBUTES, key, 0U, 0U);
	const struct fake_crypto_slot *slot = fake_crypto_symmetric_slot(key);
	psa_key_usage_t usage = PSA_KEY_USAGE_SIGN_HASH;

	if (status != PSA_SUCCESS) {
		return status;
	}
	if (slot == NULL) {
		slot = fake_crypto_private_slot(key);
	} else if (slot->type == PSA_KEY_TYPE_AES) {
		usage = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT;
	} else {
		usage = PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE;
	}
	if ((slot == NULL) || !slot->present) {
		return PSA_ERROR_INVALID_HANDLE;
	}

	*attributes = psa_key_attributes_init();
	psa_set_key_id(attributes, key);
	psa_set_key_lifetime(attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_bits(attributes, slot->bits);
	if (slot->foreign) {
		psa_set_key_type(attributes, PSA_KEY_TYPE_DERIVE);
		psa_set_key_usage_flags(attributes, PSA_KEY_USAGE_DERIVE);
		psa_set_key_algorithm(attributes, PSA_ALG_HKDF(PSA_ALG_SHA_256));
	} else {
		psa_set_key_type(attributes, slot->type);
		psa_set_key_usage_flags(attributes, usage);
		psa_set_key_algorithm(attributes, slot->algorithm);
	}

	return PSA_SUCCESS;
}

psa_status_t tessera_crypto_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
				       size_t data_length, psa_key_id_t *key)
{
	const psa_key_id_t id = psa_get_key_id(attributes);
	psa_key_attributes_t local = PSA_KEY_ATTRIBUTES_INIT;
	struct fake_crypto_slot *slot;
	psa_status_t status;

	if (psa_get_key_lifetime(attributes) != TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120) {
		status = psa_import_key(attributes, data, data_length, key);
		if (status == PSA_SUCCESS) {
			fake_crypto.local_keys++;
		}
		return status;
	}

	status = fake_crypto_call(FAKE_CRYPTO_CALL_IMPORT, id, data_length, 0U);
	slot = fake_crypto_symmetric_slot(id);
	if (status != PSA_SUCCESS) {
		return status;
	}
	if (slot == NULL) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (slot->present) {
		return PSA_ERROR_ALREADY_EXISTS;
	}
	if (!fake_crypto.configured) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	/* The attributes of a symmetric key slot, on a volatile key of the PSA engine. */
	zassert_true((psa_get_key_type(attributes) == PSA_KEY_TYPE_HMAC) ||
		     (psa_get_key_type(attributes) == PSA_KEY_TYPE_AES));
	zassert_equal(psa_get_key_bits(attributes), FAKE_CRYPTO_BITS_PER_BYTE * data_length);
	psa_set_key_type(&local, psa_get_key_type(attributes));
	psa_set_key_usage_flags(&local, psa_get_key_usage_flags(attributes));
	psa_set_key_algorithm(&local, psa_get_key_algorithm(attributes));
	status = psa_import_key(&local, data, data_length, &slot->key);
	if (status == PSA_SUCCESS) {
		slot->present = true;
		slot->type = psa_get_key_type(attributes);
		slot->bits = psa_get_key_bits(attributes);
		slot->algorithm = psa_get_key_algorithm(attributes);
		*key = id;
	}

	return status;
}

psa_status_t tessera_crypto_generate_key(const psa_key_attributes_t *attributes, psa_key_id_t *key)
{
	const psa_key_id_t id = psa_get_key_id(attributes);
	psa_key_attributes_t local = PSA_KEY_ATTRIBUTES_INIT;
	struct fake_crypto_slot *slot;
	psa_status_t status;

	if (psa_get_key_lifetime(attributes) != TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120) {
		return psa_generate_key(attributes, key);
	}

	status = fake_crypto_call(FAKE_CRYPTO_CALL_GENERATE, id, 0U, 0U);
	slot = fake_crypto_private_slot(id);
	if (status != PSA_SUCCESS) {
		return status;
	}
	if (slot == NULL) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	if (slot->present) {
		return PSA_ERROR_ALREADY_EXISTS;
	}
	if (!fake_crypto.paired) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	/* The attributes of a private key slot, on a volatile key of the PSA engine. */
	zassert_equal(psa_get_key_type(attributes),
		      PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	zassert_true((psa_get_key_usage_flags(attributes) & PSA_KEY_USAGE_SIGN_HASH) != 0U);
	zassert_equal(psa_get_key_algorithm(attributes), PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	psa_set_key_type(&local, psa_get_key_type(attributes));
	psa_set_key_bits(&local, psa_get_key_bits(attributes));
	psa_set_key_usage_flags(&local, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&local, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	status = psa_generate_key(&local, &slot->key);
	if (status == PSA_SUCCESS) {
		slot->present = true;
		slot->type = psa_get_key_type(attributes);
		slot->bits = psa_get_key_bits(attributes);
		slot->algorithm = psa_get_key_algorithm(attributes);
		*key = id;
	}

	return status;
}

psa_status_t tessera_crypto_destroy_key(psa_key_id_t key)
{
	struct fake_crypto_slot *slot;
	psa_status_t status;

	if (!fake_crypto_is_secure_element_key(key)) {
		status = psa_destroy_key(key);
		if (status == PSA_SUCCESS) {
			fake_crypto.local_keys--;
		}
		return status;
	}

	status = fake_crypto_call(FAKE_CRYPTO_CALL_DESTROY, key, 0U, 0U);
	slot = fake_crypto_symmetric_slot(key);
	if (slot == NULL) {
		slot = fake_crypto_private_slot(key);
	}
	if (status != PSA_SUCCESS) {
		return status;
	}
	if (slot == NULL) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	if (!slot->present) {
		return PSA_ERROR_INVALID_HANDLE;
	}

	fake_crypto_empty(slot);

	return PSA_SUCCESS;
}

psa_status_t tessera_crypto_export_public_key(psa_key_id_t key, uint8_t *data, size_t data_size,
					      size_t *data_length)
{
	const struct fake_crypto_slot *slot;
	psa_status_t status;

	if (!fake_crypto_is_secure_element_key(key)) {
		return psa_export_public_key(key, data, data_size, data_length);
	}

	status = fake_crypto_call(FAKE_CRYPTO_CALL_EXPORT_PUBLIC, key, 0U, 0U);
	slot = fake_crypto_private_slot(key);
	if (status != PSA_SUCCESS) {
		return status;
	}
	if (slot == NULL) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (!fake_crypto.paired) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	if (!slot->present) {
		return PSA_ERROR_INVALID_HANDLE;
	}

	return psa_export_public_key(slot->key, data, data_size, data_length);
}

/**
 * @brief Find the key of a symmetric key slot for an AEAD operation.
 *
 * @param key Identifier of the key.
 * @param alg AEAD algorithm.
 * @param nonce_length Length of the nonce.
 * @param[out] slot The slot.
 *
 * @return PSA_SUCCESS, or the status of an operation that the slot refuses.
 */
static psa_status_t fake_crypto_aead_slot(psa_key_id_t key, psa_algorithm_t alg,
					  size_t nonce_length, const struct fake_crypto_slot **slot)
{
	*slot = fake_crypto_symmetric_slot(key);

	if ((*slot == NULL) || !(*slot)->present) {
		return PSA_ERROR_INVALID_HANDLE;
	}
	if ((*slot)->foreign || ((*slot)->type != PSA_KEY_TYPE_AES) ||
	    ((*slot)->algorithm != alg)) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	if ((alg != PSA_ALG_GCM) || (nonce_length != FAKE_CRYPTO_GCM_NONCE_SIZE)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return PSA_SUCCESS;
}

psa_status_t tessera_crypto_aead_encrypt(psa_key_id_t key, psa_algorithm_t alg,
					 const uint8_t *nonce, size_t nonce_length,
					 const uint8_t *additional_data,
					 size_t additional_data_length, const uint8_t *plaintext,
					 size_t plaintext_length, uint8_t *ciphertext,
					 size_t ciphertext_size, size_t *ciphertext_length)
{
	psa_status_t status =
		fake_crypto_call(FAKE_CRYPTO_CALL_AEAD_ENCRYPT, key, plaintext_length, 0U);
	const struct fake_crypto_slot *slot = NULL;

	if (status == PSA_SUCCESS) {
		status = fake_crypto_aead_slot(key, alg, nonce_length, &slot);
	}
	if (status != PSA_SUCCESS) {
		return status;
	}

	return psa_aead_encrypt(slot->key, alg, nonce, nonce_length, additional_data,
				additional_data_length, plaintext, plaintext_length, ciphertext,
				ciphertext_size, ciphertext_length);
}

psa_status_t tessera_crypto_aead_decrypt(psa_key_id_t key, psa_algorithm_t alg,
					 const uint8_t *nonce, size_t nonce_length,
					 const uint8_t *additional_data,
					 size_t additional_data_length, const uint8_t *ciphertext,
					 size_t ciphertext_length, uint8_t *plaintext,
					 size_t plaintext_size, size_t *plaintext_length)
{
	psa_status_t status =
		fake_crypto_call(FAKE_CRYPTO_CALL_AEAD_DECRYPT, key, ciphertext_length, 0U);
	const struct fake_crypto_slot *slot = NULL;

	if (status == PSA_SUCCESS) {
		status = fake_crypto_aead_slot(key, alg, nonce_length, &slot);
	}
	if (status != PSA_SUCCESS) {
		return status;
	}

	return psa_aead_decrypt(slot->key, alg, nonce, nonce_length, additional_data,
				additional_data_length, ciphertext, ciphertext_length, plaintext,
				plaintext_size, plaintext_length);
}

psa_status_t
tessera_crypto_key_derivation_setup(tessera_crypto_key_derivation_operation_t *operation,
				    psa_algorithm_t alg)
{
	return psa_key_derivation_setup(&operation->psa, alg);
}

psa_status_t
tessera_crypto_key_derivation_input_bytes(tessera_crypto_key_derivation_operation_t *operation,
					  psa_key_derivation_step_t step, const uint8_t *data,
					  size_t data_length)
{
	return psa_key_derivation_input_bytes(&operation->psa, step, data, data_length);
}

psa_status_t
tessera_crypto_key_derivation_output_bytes(tessera_crypto_key_derivation_operation_t *operation,
					   uint8_t *output, size_t output_length)
{
	return psa_key_derivation_output_bytes(&operation->psa, output, output_length);
}

psa_status_t
tessera_crypto_key_derivation_abort(tessera_crypto_key_derivation_operation_t *operation)
{
	return psa_key_derivation_abort(&operation->psa);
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

psa_status_t tessera_crypto_sign_hash(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
				      size_t hash_length, uint8_t *signature, size_t signature_size,
				      size_t *signature_length)
{
	const struct fake_crypto_slot *slot;
	psa_algorithm_t hash_alg;
	psa_status_t status;

	if (!fake_crypto_is_secure_element_key(key)) {
		return psa_sign_hash(key, alg, hash, hash_length, signature, signature_size,
				     signature_length);
	}

	status = fake_crypto_call(FAKE_CRYPTO_CALL_SIGN, key, hash_length, 0U);
	slot = fake_crypto_private_slot(key);
	if (status != PSA_SUCCESS) {
		return status;
	}
	if (slot == NULL) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (!fake_crypto.paired) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	if (!slot->present) {
		return PSA_ERROR_INVALID_HANDLE;
	}

	/* The rules of the interface for the keys of the secure element: randomized ECDSA. */
	if (!PSA_ALG_IS_RANDOMIZED_ECDSA(alg)) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	hash_alg = PSA_ALG_SIGN_GET_HASH(alg);
	if ((hash_alg == PSA_ALG_ANY_HASH) || (hash == NULL) || (hash_length == 0U) ||
	    (hash_length > FAKE_CRYPTO_HASH_SIZE_MAX) ||
	    ((hash_alg != PSA_ALG_NONE) && (hash_length != PSA_HASH_LENGTH(hash_alg)))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	return psa_sign_hash(slot->key, alg, hash, hash_length, signature, signature_size,
			     signature_length);
}

psa_status_t tessera_crypto_raw_key_agreement(psa_algorithm_t alg, psa_key_id_t private_key,
					      const uint8_t *peer_key, size_t peer_key_length,
					      uint8_t *output, size_t output_size,
					      size_t *output_length)
{
	if (fake_crypto_is_secure_element_key(private_key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_raw_key_agreement(alg, private_key, peer_key, peer_key_length, output,
				     output_size, output_length);
}
