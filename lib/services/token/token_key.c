/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the keys of the card.
 *
 * See token_key.h. Runs on the queue of the token only. Each copy of a private key, and the random
 * bytes it comes from, are erased after use.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

#include "token_area.h"
#include "token_crypto_error.h"
#include "token_data.h"
#include "token_key.h"
#include "token_store.h"

/** Size of a key of a symmetric key slot: AES-256 or HMAC-SHA-256 with a key of 256 bits. */
#define TOKEN_KEY_SYMMETRIC_SIZE 32U

/** Bits of a byte. */
#define TOKEN_KEY_BITS_PER_BYTE 8U

/** Random bytes of each generator in a new key. */
#define TOKEN_KEY_RANDOM_SIZE 32U

/** Generations of a decryption key on a NIST curve before giving up on a scalar out of range. */
#define TOKEN_KEY_GENERATION_ATTEMPTS 4U

/** Mask of the first byte of a private key on NIST P-521: 521 bits in 66 bytes. */
#define TOKEN_KEY_P521_FIRST_BYTE_MASK 0x01U

/** First byte of a public key on Curve25519 in OpenPGP. */
#define TOKEN_KEY_CURVE25519_PREFIX 0x40U

/** Longest additional data of the wrapping: the key reference and the algorithm attributes. */
#define TOKEN_KEY_ADDITIONAL_DATA_SIZE_MAX (1U + TOKEN_AREA_ATTRIBUTES_SIZE_MAX)

/** Algorithm of the wrapping key. */
#define TOKEN_KEY_WRAPPING_ALGORITHM PSA_ALG_GCM

BUILD_ASSERT(TOKEN_KEY_RANDOM_SIZE <= TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX,
	     "One command of the secure element gives its random bytes");
BUILD_ASSERT(PSA_HASH_LENGTH(PSA_ALG_SHA_256) == TOKEN_KEY_SYMMETRIC_SIZE,
	     "SHA-256 gives the bytes of a symmetric key");

/** A curve of the keys of the card. */
struct token_key_curve {
	/** Type of the key pair. */
	psa_key_type_t type;
	/** Bits of the key. */
	uint16_t bits;
	/** Size of the private key. */
	uint8_t private_size;
	/** Size of the public key. */
	uint8_t public_size;
};

/** The curves, indexed by enum token_data_curve. */
static const struct token_key_curve token_key_curves[] = {
	[TOKEN_DATA_CURVE_P256] = {PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, 32U,
				   65U},
	[TOKEN_DATA_CURVE_P384] = {PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 384U, 48U,
				   97U},
	[TOKEN_DATA_CURVE_P521] = {PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 521U, 66U,
				   133U},
	[TOKEN_DATA_CURVE_CURVE25519] = {PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 255U,
					 32U, 32U},
};

/** Information of HKDF for a new decryption key. */
static const uint8_t token_key_derivation_information[] = "Tessera OpenPGP decryption key";

/** The record of the decryption key being written or read. */
static uint8_t token_key_record[TOKEN_AREA_DECRYPTION_KEY_SIZE];

/**
 * @brief Erase a buffer that held a private key or its random bytes.
 *
 * @param buffer Buffer.
 * @param size Size of the buffer.
 */
static void token_key_erase(void *buffer, size_t size)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0U; index < size; index++) {
		byte[index] = 0U;
	}
}

/**
 * @brief Identifier of the key of the secure element of the signature or authentication key.
 *
 * @param key TOKEN_KEY_SIGNATURE or TOKEN_KEY_AUTHENTICATION.
 *
 * @return Identifier of its private key slot.
 */
static psa_key_id_t token_key_secure_element_id(enum token_key key)
{
	return TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT((key == TOKEN_KEY_SIGNATURE)
							  ? TOKEN_KEY_SLOT_SIGNATURE
							  : TOKEN_KEY_SLOT_AUTHENTICATION);
}

/**
 * @brief The curve of a key, from the algorithm attributes of the area.
 *
 * @param key Key.
 *
 * @return Curve.
 */
static const struct token_key_curve *token_key_curve(enum token_key key)
{
	return &token_key_curves[token_data_key_curve(token_store_area(), (uint8_t)key)];
}

/**
 * @brief Read the area of an operational card.
 *
 * @param factory_error Error for a card in its factory state, which has no key.
 *
 * @return 0, factory_error, or an error of token_store.h.
 */
static int token_key_load(int factory_error)
{
	const int result = token_store_load();

	if (result != 0) {
		return result;
	}

	return token_area_is_factory(token_store_area()) ? factory_error : 0;
}

/**
 * @brief The key information of a key in the area.
 *
 * @param key Key.
 *
 * @return TOKEN_AREA_KEY_ABSENT, TOKEN_AREA_KEY_GENERATED or TOKEN_AREA_KEY_IMPORTED.
 */
static uint8_t token_key_information(enum token_key key)
{
	return token_store_area()[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET +
				  (size_t)key];
}

/**
 * @brief Write the key information of a key.
 *
 * @param key Key.
 * @param information TOKEN_AREA_KEY_ABSENT, TOKEN_AREA_KEY_GENERATED or TOKEN_AREA_KEY_IMPORTED.
 *
 * @return 0, or an error of token_store.h.
 */
static int token_key_set_information(enum token_key key, uint8_t information)
{
	return token_store_update(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET +
					  (size_t)key,
				  &information, sizeof(information));
}

/**
 * @brief Make sure that a symmetric key slot of the secure element holds its key, or put one
 * there.
 *
 * A new key mixes random bytes of the secure element and of the PSA engine with SHA-256, so that
 * it does not depend on one generator alone, and is imported in plaintext.
 *
 * @param slot Symmetric key slot.
 * @param type Key type: PSA_KEY_TYPE_HMAC or PSA_KEY_TYPE_AES.
 * @param usage Usages of the key.
 * @param alg Algorithm of the key.
 *
 * @return 0 once the slot holds a key of this type, algorithm and size, -EPERM when the secure
 *         element is not configured for its symmetric key slots, or an error of the top of this
 *         file.
 */
int token_key_prepare_symmetric(uint8_t slot, psa_key_type_t type, psa_key_usage_t usage,
				psa_algorithm_t alg)
{
	const psa_key_id_t id = TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(slot);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t random_bytes[2U * TOKEN_KEY_RANDOM_SIZE];
	uint8_t key_material[TOKEN_KEY_SYMMETRIC_SIZE];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t length = 0U;
	psa_status_t status;
	int result;

	status = tessera_crypto_get_key_attributes(id, &attributes);
	if (status == PSA_SUCCESS) {
		result = ((psa_get_key_type(&attributes) == type) &&
			  (psa_get_key_bits(&attributes) ==
			   (TOKEN_KEY_BITS_PER_BYTE * TOKEN_KEY_SYMMETRIC_SIZE)) &&
			  (psa_get_key_algorithm(&attributes) == alg))
				 ? 0
				 : -EBADMSG;
		psa_reset_key_attributes(&attributes);
		return result;
	}
	if (status != PSA_ERROR_INVALID_HANDLE) {
		return token_crypto_error(status);
	}

	status = tessera_crypto_generate_secure_element_random(random_bytes, TOKEN_KEY_RANDOM_SIZE);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_generate_random(&random_bytes[TOKEN_KEY_RANDOM_SIZE],
							TOKEN_KEY_RANDOM_SIZE);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_hash_compute(PSA_ALG_SHA_256, random_bytes,
						     sizeof(random_bytes), key_material,
						     sizeof(key_material), &length);
	}
	token_key_erase(random_bytes, sizeof(random_bytes));

	if (status == PSA_SUCCESS) {
		attributes = psa_key_attributes_init();
		psa_set_key_id(&attributes, id);
		psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
		psa_set_key_type(&attributes, type);
		psa_set_key_bits(&attributes, TOKEN_KEY_BITS_PER_BYTE * TOKEN_KEY_SYMMETRIC_SIZE);
		psa_set_key_usage_flags(&attributes, usage);
		psa_set_key_algorithm(&attributes, alg);
		status = tessera_crypto_import_key(&attributes, key_material, sizeof(key_material),
						   &key);
	}
	token_key_erase(key_material, sizeof(key_material));

	return token_crypto_error(status);
}

/**
 * @brief Write the additional data of the wrapping: the key reference and the attributes.
 *
 * @param[out] additional_data Additional data, TOKEN_KEY_ADDITIONAL_DATA_SIZE_MAX bytes.
 *
 * @return Length of the additional data.
 */
static size_t token_key_additional_data(uint8_t *additional_data)
{
	additional_data[0] = TOKEN_KEY_REFERENCE_DECRYPTION;

	return 1U + token_data_key_attributes(token_store_area(), (uint8_t)TOKEN_KEY_DECRYPTION,
					      &additional_data[1]);
}

/**
 * @brief Store a decryption key: check it, wrap it, write its record, then its key information.
 *
 * @param curve Curve of the key.
 * @param private_key Private key, in the format of psa_import_key().
 * @param public_key Public key to check against the private one, NULL for none, without prefix.
 * @param public_length Length of the public key.
 * @param information TOKEN_AREA_KEY_GENERATED or TOKEN_AREA_KEY_IMPORTED.
 * @param[out] public_out Public key of the private key. May be NULL.
 * @param public_size Size of public_out.
 * @param[out] public_out_length Length written to public_out. May be NULL with public_out.
 *
 * @return 0, -EINVAL for a private key not on the curve or a public key that does not match it,
 *         or an error of the top of token_key.h.
 */
static int token_key_store_decryption(const struct token_key_curve *curve,
				      const uint8_t *private_key, const uint8_t *public_key,
				      size_t public_length, uint8_t information,
				      uint8_t *public_out, size_t public_size,
				      size_t *public_out_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t additional_data[TOKEN_KEY_ADDITIONAL_DATA_SIZE_MAX];
	uint8_t sealed[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX + TOKEN_AREA_DECRYPTION_TAG_SIZE];
	uint8_t *record = token_key_record;
	psa_key_id_t local = PSA_KEY_ID_NULL;
	size_t additional_length;
	size_t length = 0U;
	psa_status_t status;
	int result;

	(void)memset(record, 0, sizeof(token_key_record));

	/* The local engine checks the private key and gives its public key. */
	psa_set_key_type(&attributes, curve->type);
	psa_set_key_bits(&attributes, curve->bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	status = tessera_crypto_import_key(&attributes, private_key, curve->private_size, &local);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_export_public_key(
			local, &record[TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET],
			TOKEN_AREA_PUBLIC_KEY_SIZE_MAX, &length);
		(void)tessera_crypto_destroy_key(local);
	}
	if ((status == PSA_ERROR_INVALID_ARGUMENT) ||
	    ((status == PSA_SUCCESS) && (public_key != NULL) &&
	     ((public_length != length) ||
	      (memcmp(public_key, &record[TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET], length) != 0)))) {
		return -EINVAL;
	}
	if (status != PSA_SUCCESS) {
		return token_crypto_error(status);
	}

	result = token_key_prepare_symmetric(TOKEN_KEY_WRAPPING_SLOT, PSA_KEY_TYPE_AES,
					     PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
					     TOKEN_KEY_WRAPPING_ALGORITHM);
	if (result != 0) {
		return result;
	}

	record[TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET] = curve->private_size;
	record[TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET] = (uint8_t)length;
	additional_length = token_key_additional_data(additional_data);
	status = tessera_crypto_generate_random(&record[TOKEN_AREA_DECRYPTION_NONCE_OFFSET],
						TOKEN_AREA_DECRYPTION_NONCE_SIZE);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_aead_encrypt(
			TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_KEY_WRAPPING_SLOT),
			TOKEN_KEY_WRAPPING_ALGORITHM, &record[TOKEN_AREA_DECRYPTION_NONCE_OFFSET],
			TOKEN_AREA_DECRYPTION_NONCE_SIZE, additional_data, additional_length,
			private_key, curve->private_size, sealed, sizeof(sealed), &length);
	}
	if ((status == PSA_SUCCESS) &&
	    (length != (curve->private_size + TOKEN_AREA_DECRYPTION_TAG_SIZE))) {
		status = PSA_ERROR_CORRUPTION_DETECTED;
	}
	if (status != PSA_SUCCESS) {
		return token_crypto_error(status);
	}

	(void)memcpy(&record[TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET], sealed, curve->private_size);
	(void)memcpy(&record[TOKEN_AREA_DECRYPTION_TAG_OFFSET], &sealed[curve->private_size],
		     TOKEN_AREA_DECRYPTION_TAG_SIZE);

	if (public_out != NULL) {
		if (public_size < record[TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET]) {
			return -ENOBUFS;
		}
		*public_out_length = record[TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET];
		(void)memcpy(public_out, &record[TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET],
			     *public_out_length);
	}

	result = token_store_update(TOKEN_AREA_DECRYPTION_KEY_OFFSET, record,
				    sizeof(token_key_record));
	if (result == 0) {
		result = token_key_set_information(TOKEN_KEY_DECRYPTION, information);
	}

	return result;
}

/**
 * @brief Derive the bytes of a new private key with HKDF-SHA-256 from random bytes of the secure
 * element and of the local generator.
 *
 * @param[out] private_key Private key.
 * @param size Size of the private key.
 *
 * @return 0, or an error of the top of token_key.h.
 */
static int token_key_derive_private(uint8_t *private_key, size_t size)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	uint8_t random_bytes[2U * TOKEN_KEY_RANDOM_SIZE];
	psa_status_t status;

	status = tessera_crypto_generate_secure_element_random(random_bytes, TOKEN_KEY_RANDOM_SIZE);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_generate_random(&random_bytes[TOKEN_KEY_RANDOM_SIZE],
							TOKEN_KEY_RANDOM_SIZE);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_setup(&operation,
							     PSA_ALG_HKDF(PSA_ALG_SHA_256));
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_SECRET, random_bytes,
			sizeof(random_bytes));
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_INFO, token_key_derivation_information,
			sizeof(token_key_derivation_information) - 1U);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_output_bytes(&operation, private_key, size);
	}
	(void)tessera_crypto_key_derivation_abort(&operation);
	token_key_erase(random_bytes, sizeof(random_bytes));

	return token_crypto_error(status);
}

/**
 * @brief Generate the decryption key.
 *
 * @param[out] public_key Public key.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @return 0, or an error of the top of token_key.h.
 */
static int token_key_generate_decryption(uint8_t *public_key, size_t size, size_t *length)
{
	const struct token_key_curve *curve = token_key_curve(TOKEN_KEY_DECRYPTION);
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	int result = -EINVAL;

	/* A scalar of a NIST curve out of its range is rare: new random bytes give another. */
	for (size_t attempt = 0U; (result == -EINVAL) && (attempt < TOKEN_KEY_GENERATION_ATTEMPTS);
	     attempt++) {
		result = token_key_derive_private(private_key, curve->private_size);
		if (result != 0) {
			break;
		}
		if (curve->bits == 521U) {
			private_key[0] &= TOKEN_KEY_P521_FIRST_BYTE_MASK;
		}
		result = token_key_store_decryption(curve, private_key, NULL, 0U,
						    TOKEN_AREA_KEY_GENERATED, public_key, size,
						    length);
	}
	token_key_erase(private_key, sizeof(private_key));

	return (result == -EINVAL) ? -EIO : result;
}

/**
 * @brief Generate the signature or authentication key in its private key slot.
 *
 * @param key TOKEN_KEY_SIGNATURE or TOKEN_KEY_AUTHENTICATION.
 * @param[out] public_key Public key.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @return 0, or an error of the top of token_key.h.
 */
static int token_key_generate_secure_element(enum token_key key, uint8_t *public_key, size_t size,
					     size_t *length)
{
	/* The signature counter, then the key information of the signature key. */
	static const uint8_t new_signature_key[TOKEN_AREA_SIGNATURE_COUNTER_SIZE + 1U] = {
		0U, 0U, 0U, TOKEN_AREA_KEY_GENERATED};
	const struct token_key_curve *curve = token_key_curve(key);
	const psa_key_id_t id = token_key_secure_element_id(key);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t generated = PSA_KEY_ID_NULL;
	psa_status_t status;
	int result;

	status = tessera_crypto_destroy_key(id);
	if ((status != PSA_SUCCESS) && (status != PSA_ERROR_INVALID_HANDLE)) {
		return token_crypto_error(status);
	}

	psa_set_key_id(&attributes, id);
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, curve->type);
	psa_set_key_bits(&attributes, curve->bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	status = tessera_crypto_generate_key(&attributes, &generated);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_export_public_key(id, public_key, size, length);
	}

	if (status != PSA_SUCCESS) {
		/* The previous key is gone: the card has none. */
		(void)token_key_set_information(key, TOKEN_AREA_KEY_ABSENT);
		return token_crypto_error(status);
	}

	if (key == TOKEN_KEY_SIGNATURE) {
		BUILD_ASSERT(TOKEN_AREA_KEY_INFORMATION_OFFSET ==
				     TOKEN_AREA_SIGNATURE_COUNTER_OFFSET +
					     TOKEN_AREA_SIGNATURE_COUNTER_SIZE,
			     "The key information of the signature key follows the counter");
		result = token_store_update(TOKEN_AREA_HEADER_OFFSET +
						    TOKEN_AREA_SIGNATURE_COUNTER_OFFSET,
					    new_signature_key, sizeof(new_signature_key));
	} else {
		result = token_key_set_information(key, TOKEN_AREA_KEY_GENERATED);
	}

	return result;
}

/**
 * @brief Generate a key: a new one replaces the key that existed.
 *
 * Generating the signature key sets the signature counter to 0.
 *
 * @param key Key.
 * @param[out] public_key Public key: 04, X and Y on the NIST curves, the 32 bytes of the key on
 *             Curve25519.
 * @param size Size of the buffer: TOKEN_AREA_PUBLIC_KEY_SIZE_MAX holds every public key.
 * @param[out] length Length of the public key.
 *
 * @return 0, or an error of the top of this file.
 */
int token_key_generate(enum token_key key, uint8_t *public_key, size_t size, size_t *length)
{
	int result;

	*length = 0U;

	if ((uint32_t)key >= (uint32_t)TOKEN_KEY_COUNT) {
		return -EINVAL;
	}

	result = token_key_load(-EPERM);
	if (result != 0) {
		return result;
	}

	if (key == TOKEN_KEY_DECRYPTION) {
		return token_key_generate_decryption(public_key, size, length);
	}

	return token_key_generate_secure_element(key, public_key, size, length);
}

/**
 * @brief Import the decryption key: a new one replaces the key that existed.
 *
 * The private key is the scalar in big-endian order, up to the size of the curve of the algorithm
 * attributes: an OpenPGP MPI, whose leading zeros may be missing. On Curve25519 the card reverses
 * it into the native order of X25519.
 *
 * @param private_key Private key.
 * @param private_length Length of the private key.
 * @param public_key Public key to check against the private one, NULL for none: as
 *                   token_key_generate() gives it, with the 40 prefix of OpenPGP accepted on
 *                   Curve25519.
 * @param public_length Length of the public key.
 *
 * @return 0, -EINVAL for a private key empty, longer than the curve or not on it, or a public key
 *         that does not match it, or an error of the top of this file.
 */
int token_key_import_decryption(const uint8_t *private_key, size_t private_length,
				const uint8_t *public_key, size_t public_length)
{
	uint8_t native[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	const struct token_key_curve *curve;
	const uint8_t *public_check = public_key;
	size_t check_length = public_length;
	size_t padding;
	int result;

	result = token_key_load(-EPERM);
	if (result != 0) {
		return result;
	}

	curve = token_key_curve(TOKEN_KEY_DECRYPTION);
	if ((private_key == NULL) || (private_length == 0U) ||
	    (private_length > curve->private_size)) {
		return -EINVAL;
	}

	/* An MPI loses its leading zeros: the zeros come back at the left. */
	padding = curve->private_size - private_length;
	(void)memset(native, 0, padding);
	(void)memcpy(&native[padding], private_key, private_length);

	if (PSA_KEY_TYPE_ECC_GET_FAMILY(curve->type) == PSA_ECC_FAMILY_MONTGOMERY) {
		for (size_t index = 0U; index < (curve->private_size / 2U); index++) {
			const uint8_t byte = native[index];

			native[index] = native[curve->private_size - 1U - index];
			native[curve->private_size - 1U - index] = byte;
		}
		if ((public_check != NULL) && (check_length == (curve->public_size + 1U)) &&
		    (public_check[0] == TOKEN_KEY_CURVE25519_PREFIX)) {
			public_check++;
			check_length--;
		}
	}

	result = token_key_store_decryption(curve, native, public_check, check_length,
					    TOKEN_AREA_KEY_IMPORTED, NULL, 0U, NULL);
	token_key_erase(native, sizeof(native));

	return result;
}

/**
 * @brief Read the public key of a key.
 *
 * @param key Key.
 * @param[out] public_key Public key, as token_key_generate() gives it.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @return 0, -ENOENT for a key that does not exist, or an error of the top of this file.
 */
int token_key_read_public(enum token_key key, uint8_t *public_key, size_t size, size_t *length)
{
	const uint8_t *record;
	psa_status_t status;
	int result;

	*length = 0U;

	if ((uint32_t)key >= (uint32_t)TOKEN_KEY_COUNT) {
		return -EINVAL;
	}

	result = token_key_load(-ENOENT);
	if (result != 0) {
		return result;
	}

	if (token_key_information(key) == TOKEN_AREA_KEY_ABSENT) {
		return -ENOENT;
	}

	if (key == TOKEN_KEY_DECRYPTION) {
		record = &token_store_area()[TOKEN_AREA_DECRYPTION_KEY_OFFSET];
		if (size < record[TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET]) {
			return -ENOBUFS;
		}
		*length = record[TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET];
		(void)memcpy(public_key, &record[TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET], *length);
		return 0;
	}

	status = tessera_crypto_export_public_key(token_key_secure_element_id(key), public_key,
						  size, length);

	return (status == PSA_ERROR_INVALID_HANDLE) ? -ENOENT : token_crypto_error(status);
}

/**
 * @brief Delete a key, after a change of its algorithm attributes.
 *
 * The record of the decryption key is erased even without a key: what a write or an erase cut by
 * a power loss left there.
 *
 * @param key Key.
 *
 * @return 0, also for a key that did not exist, or an error of the top of this file.
 */
int token_key_delete(enum token_key key)
{
	psa_status_t status;
	int result;

	if ((uint32_t)key >= (uint32_t)TOKEN_KEY_COUNT) {
		return -EINVAL;
	}

	result = token_key_load(-ENOENT);
	if (result != 0) {
		return (result == -ENOENT) ? 0 : result;
	}

	if (token_key_information(key) != TOKEN_AREA_KEY_ABSENT) {
		result = token_key_set_information(key, TOKEN_AREA_KEY_ABSENT);
		if (result != 0) {
			return result;
		}
	} else if (key != TOKEN_KEY_DECRYPTION) {
		return 0;
	}

	if (key == TOKEN_KEY_DECRYPTION) {
		/* Also the record that a write or an erase cut by a power loss left. */
		(void)memset(token_key_record, 0, sizeof(token_key_record));
		if (memcmp(&token_store_area()[TOKEN_AREA_DECRYPTION_KEY_OFFSET], token_key_record,
			   sizeof(token_key_record)) == 0) {
			return 0;
		}
		return token_store_update(TOKEN_AREA_DECRYPTION_KEY_OFFSET, token_key_record,
					  sizeof(token_key_record));
	}

	status = tessera_crypto_destroy_key(token_key_secure_element_id(key));

	return (status == PSA_ERROR_INVALID_HANDLE) ? 0 : token_crypto_error(status);
}

/**
 * @brief Decrypt the private key of the decryption key.
 *
 * @param[out] private_key Private key, in the format of psa_import_key() for its curve.
 * @param size Size of the buffer: TOKEN_AREA_PRIVATE_KEY_SIZE_MAX holds every private key.
 * @param[out] length Length of the private key.
 *
 * @return 0, -ENOENT without a decryption key, or an error of the top of this file. The caller
 *         erases the private key after its use.
 */
int token_key_unwrap_decryption(uint8_t *private_key, size_t size, size_t *length)
{
	uint8_t additional_data[TOKEN_KEY_ADDITIONAL_DATA_SIZE_MAX];
	uint8_t sealed[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX + TOKEN_AREA_DECRYPTION_TAG_SIZE];
	const uint8_t *record;
	size_t additional_length;
	size_t private_length;
	psa_status_t status;
	int result;

	*length = 0U;

	result = token_key_load(-ENOENT);
	if (result != 0) {
		return result;
	}

	if (token_key_information(TOKEN_KEY_DECRYPTION) == TOKEN_AREA_KEY_ABSENT) {
		return -ENOENT;
	}

	record = &token_store_area()[TOKEN_AREA_DECRYPTION_KEY_OFFSET];
	private_length = record[TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET];
	if (size < private_length) {
		return -ENOBUFS;
	}

	(void)memcpy(sealed, &record[TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET], private_length);
	(void)memcpy(&sealed[private_length], &record[TOKEN_AREA_DECRYPTION_TAG_OFFSET],
		     TOKEN_AREA_DECRYPTION_TAG_SIZE);
	additional_length = token_key_additional_data(additional_data);

	status = tessera_crypto_aead_decrypt(
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_KEY_WRAPPING_SLOT),
		TOKEN_KEY_WRAPPING_ALGORITHM, &record[TOKEN_AREA_DECRYPTION_NONCE_OFFSET],
		TOKEN_AREA_DECRYPTION_NONCE_SIZE, additional_data, additional_length, sealed,
		private_length + TOKEN_AREA_DECRYPTION_TAG_SIZE, private_key, size, length);
	if (status == PSA_ERROR_INVALID_SIGNATURE) {
		return -EBADMSG;
	}

	return token_crypto_error(status);
}

/**
 * @brief Destroy a key of the secure element, if its slot holds one.
 *
 * @param id Identifier of the key.
 *
 * @return 0, also for an empty slot, or an error of the top of token_key.h.
 */
static int token_key_destroy_if_present(psa_key_id_t id)
{
	const psa_status_t status = tessera_crypto_destroy_key(id);

	return (status == PSA_ERROR_INVALID_HANDLE) ? 0 : token_crypto_error(status);
}

/**
 * @brief Erase the key pair of a private key slot of the secure element.
 *
 * The key is destroyed, then a throwaway NIST P-256 key pair is generated and destroyed, so that
 * the earlier key does not stay in the secure element. Can run again, also on an empty slot.
 *
 * @param key TOKEN_KEY_SIGNATURE or TOKEN_KEY_AUTHENTICATION.
 *
 * @return 0, or an error of the top of this file.
 */
int token_key_wipe_pair(enum token_key key)
{
	const psa_key_id_t id = token_key_secure_element_id(key);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t generated = PSA_KEY_ID_NULL;
	int result = token_key_destroy_if_present(id);

	if (result != 0) {
		return result;
	}

	psa_set_key_id(&attributes, id);
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, token_key_curves[TOKEN_DATA_CURVE_P256].type);
	psa_set_key_bits(&attributes, token_key_curves[TOKEN_DATA_CURVE_P256].bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	result = token_crypto_error(tessera_crypto_generate_key(&attributes, &generated));

	return (result == 0) ? token_key_destroy_if_present(id) : result;
}

/**
 * @brief Destroy the wrapping key: a stored decryption key cannot be decrypted any more.
 *
 * @return 0, also when the slot holds no key, or an error of the top of this file.
 */
int token_key_destroy_wrapping_key(void)
{
	return token_key_destroy_if_present(
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_KEY_WRAPPING_SLOT));
}

/**
 * @brief Erase the keys of the card in the secure element.
 *
 * In private key slots TOKEN_KEY_SLOT_SIGNATURE and TOKEN_KEY_SLOT_AUTHENTICATION, the key is
 * destroyed, then a throwaway NIST P-256 key pair is generated and destroyed, so that no earlier
 * key stays in the secure element. Then the wrapping key is destroyed: a stored decryption key
 * cannot be decrypted any more. The OpenPGP area is not touched. Each step can run again.
 *
 * @return 0, or an error of the top of this file.
 */
int token_key_wipe(void)
{
	int result = token_key_wipe_pair(TOKEN_KEY_SIGNATURE);

	if (result == 0) {
		result = token_key_wipe_pair(TOKEN_KEY_AUTHENTICATION);
	}
	if (result == 0) {
		result = token_key_destroy_wrapping_key();
	}

	return result;
}

/**
 * @brief Count a signature: the signature counter plus one, unless it is at its largest value.
 *
 * @return 0, or an error of token_store.h.
 */
static int token_key_count_signature(void)
{
	const size_t offset = TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_SIGNATURE_COUNTER_OFFSET;
	const uint32_t count = sys_get_be24(&token_store_area()[offset]);
	uint8_t next[TOKEN_AREA_SIGNATURE_COUNTER_SIZE];

	if (count >= TOKEN_KEY_SIGNATURE_COUNTER_MAX) {
		return 0;
	}

	sys_put_be24(count + 1U, next);

	return token_store_update(offset, next, sizeof(next));
}

/**
 * @brief Sign a hash with the signature or the authentication key, in the secure element.
 *
 * Randomized ECDSA: a hash longer than the curve is truncated to it, as ECDSA does. Signing with
 * the signature key counts the signature first, so that a power loss never leaves a signature that
 * the counter misses. The counter stays at TOKEN_KEY_SIGNATURE_COUNTER_MAX once there.
 *
 * @param key TOKEN_KEY_SIGNATURE or TOKEN_KEY_AUTHENTICATION.
 * @param hash Hash.
 * @param hash_length Length of the hash, 1 to TOKEN_KEY_HASH_SIZE_MAX.
 * @param[out] signature r and s, each of the size of the curve.
 * @param size Size of the buffer: TOKEN_KEY_SIGNATURE_SIZE_MAX holds every signature.
 * @param[out] length Length of the signature.
 *
 * @return 0, -EINVAL for the decryption key or a hash of another length, -ENOENT for a key that
 *         does not exist, or an error of the top of this file: -ENOSPC when the counter is not
 *         stored, and nothing is signed.
 */
int token_key_sign(enum token_key key, const uint8_t *hash, size_t hash_length, uint8_t *signature,
		   size_t size, size_t *length)
{
	psa_status_t status;
	int result;

	*length = 0U;

	if (((key != TOKEN_KEY_SIGNATURE) && (key != TOKEN_KEY_AUTHENTICATION)) || (hash == NULL) ||
	    (hash_length == 0U) || (hash_length > TOKEN_KEY_HASH_SIZE_MAX)) {
		return -EINVAL;
	}

	result = token_key_load(-ENOENT);
	if (result != 0) {
		return result;
	}

	if (token_key_information(key) == TOKEN_AREA_KEY_ABSENT) {
		return -ENOENT;
	}

	if (key == TOKEN_KEY_SIGNATURE) {
		result = token_key_count_signature();
		if (result != 0) {
			return result;
		}
	}

	status = tessera_crypto_sign_hash(token_key_secure_element_id(key), PSA_ALG_ECDSA_ANY, hash,
					  hash_length, signature, size, length);

	return (status == PSA_ERROR_INVALID_HANDLE) ? -ENOENT : token_crypto_error(status);
}

/**
 * @brief Compute the ECDH shared secret of the decryption key and a public key of the peer.
 *
 * The private key is decrypted by the wrapping key, imported into the local engine as a volatile
 * key for this one agreement, then destroyed; its copy is erased.
 *
 * @param peer_key Public key of the peer: 04, X and Y on the NIST curves, the 32 bytes of the key
 *                 on Curve25519.
 * @param peer_length Length of the public key of the peer.
 * @param[out] secret Shared secret: the x coordinate on the NIST curves, the secret of X25519 on
 *             Curve25519.
 * @param size Size of the buffer: TOKEN_KEY_SHARED_SECRET_SIZE_MAX holds every secret.
 * @param[out] length Length of the shared secret.
 *
 * @return 0, -ENOENT without a decryption key, -EINVAL for a public key of another length or not
 *         on the curve, or an error of the top of this file: the buffer of the secret is then
 *         erased and the length is 0. The caller erases the secret after its use.
 */
int token_key_agree(const uint8_t *peer_key, size_t peer_length, uint8_t *secret, size_t size,
		    size_t *length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	const struct token_key_curve *curve;
	psa_key_id_t local = PSA_KEY_ID_NULL;
	size_t private_length = 0U;
	psa_status_t status;
	int result;

	*length = 0U;

	result = token_key_load(-ENOENT);
	if (result != 0) {
		return result;
	}

	if (token_key_information(TOKEN_KEY_DECRYPTION) == TOKEN_AREA_KEY_ABSENT) {
		return -ENOENT;
	}

	/* A point of another curve is refused before the secure element decrypts the key. */
	curve = token_key_curve(TOKEN_KEY_DECRYPTION);
	if ((peer_key == NULL) || (peer_length != curve->public_size)) {
		return -EINVAL;
	}

	result = token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length);
	if (result == 0) {
		psa_set_key_type(&attributes, curve->type);
		psa_set_key_bits(&attributes, curve->bits);
		psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
		psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
		status =
			tessera_crypto_import_key(&attributes, private_key, private_length, &local);
		if (status == PSA_SUCCESS) {
			status = tessera_crypto_raw_key_agreement(
				PSA_ALG_ECDH, local, peer_key, peer_length, secret, size, length);
			(void)tessera_crypto_destroy_key(local);
		}
		result = (status == PSA_ERROR_INVALID_ARGUMENT) ? -EINVAL
								: token_crypto_error(status);
	}
	token_key_erase(private_key, sizeof(private_key));

	if (result != 0) {
		/* PSA may fill the buffer on a failure: no part of a secret is left there. */
		token_key_erase(secret, MIN(size, TOKEN_KEY_SHARED_SECRET_SIZE_MAX));
		*length = 0U;
	}

	return result;
}
