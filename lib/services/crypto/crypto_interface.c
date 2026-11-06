/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Crypto service: routing of the cryptographic interface. See <tessera/crypto_interface.h>.
 *
 * Each call goes by its key: a key of the secure element, recognised by the location in its
 * attributes or by its identifier, to the secure element; a volatile local key to the matching
 * psa_ function, in the context of the caller. Persistent local keys and other locations are
 * refused, and no private or secret key is exported.
 *
 * The keys of the private key slots go to the module of the service (crypto_module.h), which runs
 * their operations on its queue; the interface checks their attributes and algorithms against
 * what the secure element does.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

#include "crypto_key_record.h"
#include "crypto_module.h"

/**
 * Usages accepted for a key of a private key slot: signature, and verification in its attributes.
 * PSA extends the usage of a hash to the matching usage of a message.
 */
#define CRYPTO_INTERFACE_PRIVATE_KEY_USAGE                                                         \
	(PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH | PSA_KEY_USAGE_SIGN_MESSAGE |        \
	 PSA_KEY_USAGE_VERIFY_MESSAGE)

/** Largest hash that the secure element signs: SHA-512. */
#define CRYPTO_INTERFACE_HASH_SIZE_MAX 64U

/** Kind of the slot of the secure element that a key identifier names. */
enum crypto_interface_slot {
	/** Not a slot of the secure element: a local key, or no key. */
	CRYPTO_INTERFACE_SLOT_NONE,
	/** Private key slot. */
	CRYPTO_INTERFACE_SLOT_PRIVATE,
	/** Symmetric key slot. */
	CRYPTO_INTERFACE_SLOT_SYMMETRIC,
	/** Generic public key slot. */
	CRYPTO_INTERFACE_SLOT_PUBLIC,
};

/** Where a new key goes, by its attributes. */
enum crypto_interface_destination {
	/** A volatile local key, in the PSA engine. */
	CRYPTO_INTERFACE_DESTINATION_LOCAL,
	/** A key of the secure element. */
	CRYPTO_INTERFACE_DESTINATION_SECURE_ELEMENT,
	/** A persistent local key, or a key of another location: refused. */
	CRYPTO_INTERFACE_DESTINATION_REFUSED,
};

/**
 * @brief Find the slot of the secure element that a key identifier names.
 *
 * @param key Identifier of the key.
 *
 * @return Kind of the slot, CRYPTO_INTERFACE_SLOT_NONE for a local key.
 */
static enum crypto_interface_slot crypto_interface_slot_of(psa_key_id_t key)
{
	if ((key >= TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U)) &&
	    (key <= TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TESSERA_CRYPTO_PRIVATE_SLOT_LAST))) {
		return CRYPTO_INTERFACE_SLOT_PRIVATE;
	}

	if ((key >= TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U)) &&
	    (key <= TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TESSERA_CRYPTO_SYMMETRIC_SLOT_LAST))) {
		return CRYPTO_INTERFACE_SLOT_SYMMETRIC;
	}

	if ((key >= TESSERA_CRYPTO_KEY_ID_PUBLIC_SLOT(TESSERA_CRYPTO_PUBLIC_SLOT_FIRST)) &&
	    (key <= TESSERA_CRYPTO_KEY_ID_PUBLIC_SLOT(TESSERA_CRYPTO_PUBLIC_SLOT_LAST))) {
		return CRYPTO_INTERFACE_SLOT_PUBLIC;
	}

	return CRYPTO_INTERFACE_SLOT_NONE;
}

/**
 * @brief Tell whether a key identifier names a slot of the secure element.
 *
 * @param key Identifier of the key.
 *
 * @retval true  A key of the secure element.
 * @retval false A local key, or no key.
 */
static bool crypto_interface_is_secure_element_key(psa_key_id_t key)
{
	return crypto_interface_slot_of(key) != CRYPTO_INTERFACE_SLOT_NONE;
}

/**
 * @brief Slot number of a key of a private key slot.
 *
 * @param key Identifier of a key of a private key slot.
 *
 * @return Slot number.
 */
static uint8_t crypto_interface_private_slot(psa_key_id_t key)
{
	return (uint8_t)(key - TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U));
}

/**
 * @brief Find where a new key goes, by the lifetime of its attributes.
 *
 * @param attributes Attributes of the new key.
 *
 * @return Destination of the key.
 */
static enum crypto_interface_destination
crypto_interface_destination_of(const psa_key_attributes_t *attributes)
{
	const psa_key_lifetime_t lifetime = psa_get_key_lifetime(attributes);
	const psa_key_location_t location = PSA_KEY_LIFETIME_GET_LOCATION(lifetime);

	if (location == TESSERA_CRYPTO_KEY_LOCATION_STSAFE_A120) {
		return CRYPTO_INTERFACE_DESTINATION_SECURE_ELEMENT;
	}

	/* No PSA internal trusted storage: local keys are volatile only. */
	if ((location == PSA_KEY_LOCATION_LOCAL_STORAGE) &&
	    PSA_KEY_LIFETIME_IS_VOLATILE(lifetime)) {
		return CRYPTO_INTERFACE_DESTINATION_LOCAL;
	}

	return CRYPTO_INTERFACE_DESTINATION_REFUSED;
}

/**
 * @brief Generate a key pair in a private key slot of the secure element.
 *
 * @param attributes Attributes of the key, of the location of the secure element.
 * @param[out] key Identifier of the key.
 *
 * @retval PSA_ERROR_INVALID_ARGUMENT A volatile key, or an identifier of no slot.
 * @retval PSA_ERROR_NOT_PERMITTED    The device key.
 * @retval PSA_ERROR_NOT_SUPPORTED    Another slot of the secure element, or attributes that the
 *                                    secure element does not support.
 * @return Otherwise the status of crypto_module_generate_key().
 */
static psa_status_t crypto_interface_generate_private_key(const psa_key_attributes_t *attributes,
							  psa_key_id_t *key)
{
	const psa_key_id_t identifier = psa_get_key_id(attributes);
	const size_t bits = psa_get_key_bits(attributes);
	const psa_algorithm_t alg = psa_get_key_algorithm(attributes);
	psa_status_t status;

	switch (crypto_interface_slot_of(identifier)) {
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		break;
	case CRYPTO_INTERFACE_SLOT_SYMMETRIC:
	case CRYPTO_INTERFACE_SLOT_PUBLIC:
		return PSA_ERROR_NOT_SUPPORTED;
	case CRYPTO_INTERFACE_SLOT_NONE:
	default:
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	if (PSA_KEY_LIFETIME_IS_VOLATILE(psa_get_key_lifetime(attributes))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (identifier == TESSERA_CRYPTO_KEY_ID_DEVICE) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	if ((psa_get_key_type(attributes) != PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)) ||
	    (crypto_key_record_public_key_length(bits) == 0U) ||
	    ((psa_get_key_usage_flags(attributes) & ~CRYPTO_INTERFACE_PRIVATE_KEY_USAGE) != 0U) ||
	    ((alg != PSA_ALG_NONE) && !PSA_ALG_IS_RANDOMIZED_ECDSA(alg))) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	status = crypto_module_generate_key(crypto_interface_private_slot(identifier), bits);
	if (status == PSA_SUCCESS) {
		*key = identifier;
	}

	return status;
}

/**
 * @brief Initialise the PSA engine of the local keys.
 *
 * @return Status of psa_crypto_init().
 */
psa_status_t tessera_crypto_init(void)
{
	return psa_crypto_init();
}

/**
 * @brief Generate a key: a volatile local key in the PSA engine.
 *
 * @param attributes Attributes of the key.
 * @param[out] key Identifier of the key.
 *
 * @retval PSA_ERROR_INVALID_ARGUMENT No attributes or no identifier.
 * @retval PSA_ERROR_NOT_SUPPORTED    Not a volatile local key.
 * @return Otherwise the status of psa_generate_key().
 */
psa_status_t tessera_crypto_generate_key(const psa_key_attributes_t *attributes, psa_key_id_t *key)
{
	if ((attributes == NULL) || (key == NULL)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	switch (crypto_interface_destination_of(attributes)) {
	case CRYPTO_INTERFACE_DESTINATION_LOCAL:
		return psa_generate_key(attributes, key);
	case CRYPTO_INTERFACE_DESTINATION_SECURE_ELEMENT:
		return crypto_interface_generate_private_key(attributes, key);
	case CRYPTO_INTERFACE_DESTINATION_REFUSED:
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}
}

/**
 * @brief Import a key: a volatile local key in the PSA engine.
 *
 * @param attributes Attributes of the key.
 * @param data Key material.
 * @param data_length Length of the key material.
 * @param[out] key Identifier of the key.
 *
 * @retval PSA_ERROR_INVALID_ARGUMENT No attributes or no identifier.
 * @retval PSA_ERROR_NOT_SUPPORTED    Not a volatile local key.
 * @return Otherwise the status of psa_import_key().
 */
psa_status_t tessera_crypto_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
				       size_t data_length, psa_key_id_t *key)
{
	if ((attributes == NULL) || (key == NULL)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	switch (crypto_interface_destination_of(attributes)) {
	case CRYPTO_INTERFACE_DESTINATION_LOCAL:
		return psa_import_key(attributes, data, data_length, key);
	case CRYPTO_INTERFACE_DESTINATION_SECURE_ELEMENT:
	case CRYPTO_INTERFACE_DESTINATION_REFUSED:
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}
}

/**
 * @brief Export a public key.
 *
 * @param key Identifier of the key.
 * @param[out] data Key material.
 * @param data_size Size of the buffer.
 * @param[out] data_length Length of the key material.
 *
 * @retval PSA_ERROR_NOT_PERMITTED A private or secret key.
 * @retval PSA_ERROR_NOT_SUPPORTED A public key of the secure element.
 * @return Otherwise the status of psa_get_key_attributes() or psa_export_key().
 */
psa_status_t tessera_crypto_export_key(psa_key_id_t key, uint8_t *data, size_t data_size,
				       size_t *data_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_type_t type;
	psa_status_t status;

	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
	case CRYPTO_INTERFACE_SLOT_SYMMETRIC:
		/* The private and secret keys never leave the secure element. */
		return PSA_ERROR_NOT_PERMITTED;
	case CRYPTO_INTERFACE_SLOT_PUBLIC:
		return PSA_ERROR_NOT_SUPPORTED;
	case CRYPTO_INTERFACE_SLOT_NONE:
	default:
		break;
	}

	status = psa_get_key_attributes(key, &attributes);
	type = psa_get_key_type(&attributes);
	psa_reset_key_attributes(&attributes);
	if (status != PSA_SUCCESS) {
		return status;
	}

	/* No private or secret key leaves the service, whatever its usage flags. */
	if (!PSA_KEY_TYPE_IS_PUBLIC_KEY(type)) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	return psa_export_key(key, data, data_size, data_length);
}

/**
 * @brief Export the public key of a key: a local key, or a key of private key slots 1 to 4.
 *
 * @param key Identifier of the key.
 * @param[out] data Public key.
 * @param data_size Size of the buffer.
 * @param[out] data_length Length of the public key.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED The device key, or a key of another slot of the secure element.
 * @return Otherwise the status of psa_export_public_key() or of
 *         crypto_module_export_public_key().
 */
psa_status_t tessera_crypto_export_public_key(psa_key_id_t key, uint8_t *data, size_t data_size,
					      size_t *data_length)
{
	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_NONE:
		return psa_export_public_key(key, data, data_size, data_length);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		if (key == TESSERA_CRYPTO_KEY_ID_DEVICE) {
			/* Its public key is in the device certificate. */
			return PSA_ERROR_NOT_SUPPORTED;
		}
		return crypto_module_export_public_key(crypto_interface_private_slot(key), data,
						       data_size, data_length);
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}
}

/**
 * @brief Destroy a key: a local key, or a key of private key slots 1 to 4.
 *
 * @param key Identifier of the key.
 *
 * @retval PSA_ERROR_NOT_PERMITTED The device key.
 * @retval PSA_ERROR_NOT_SUPPORTED A key of another slot of the secure element.
 * @return Otherwise the status of psa_destroy_key() or of crypto_module_destroy_key().
 */
psa_status_t tessera_crypto_destroy_key(psa_key_id_t key)
{
	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_NONE:
		return psa_destroy_key(key);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		if (key == TESSERA_CRYPTO_KEY_ID_DEVICE) {
			return PSA_ERROR_NOT_PERMITTED;
		}
		return crypto_module_destroy_key(crypto_interface_private_slot(key));
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}
}

/**
 * @brief Read the attributes of a key: a local key, or a key of a private key slot.
 *
 * @param key Identifier of the key.
 * @param[out] attributes Attributes of the key.
 *
 * @retval PSA_ERROR_INVALID_ARGUMENT No attributes.
 * @retval PSA_ERROR_NOT_SUPPORTED    A key of another slot of the secure element.
 * @return Otherwise the status of psa_get_key_attributes() or of crypto_module_get_key().
 */
psa_status_t tessera_crypto_get_key_attributes(psa_key_id_t key, psa_key_attributes_t *attributes)
{
	size_t bits = 0;
	psa_status_t status;

	if (attributes == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_NONE:
		return psa_get_key_attributes(key, attributes);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		break;
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}

	status = crypto_module_get_key(crypto_interface_private_slot(key), &bits);
	if (status != PSA_SUCCESS) {
		return status;
	}

	*attributes = psa_key_attributes_init();
	psa_set_key_id(attributes, key);
	psa_set_key_lifetime(attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(attributes, bits);
	psa_set_key_usage_flags(attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(attributes, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));

	return PSA_SUCCESS;
}

/**
 * @brief Sign a hash: with a local key, or in the secure element with a key of a private key
 * slot.
 *
 * @param key Identifier of the key.
 * @param alg Signature algorithm.
 * @param hash Hash to sign.
 * @param hash_length Length of the hash.
 * @param[out] signature Signature.
 * @param signature_size Size of the buffer.
 * @param[out] signature_length Length of the signature.
 *
 * @retval PSA_ERROR_NOT_PERMITTED    A key of the secure element and an algorithm other than
 *                                    randomized ECDSA.
 * @retval PSA_ERROR_INVALID_ARGUMENT A key of the secure element and a hash of the wrong length,
 *                                    or a wildcard algorithm.
 * @retval PSA_ERROR_NOT_SUPPORTED    A key of another slot of the secure element.
 * @return Otherwise the status of psa_sign_hash() or of crypto_module_sign_digest().
 */
psa_status_t tessera_crypto_sign_hash(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
				      size_t hash_length, uint8_t *signature, size_t signature_size,
				      size_t *signature_length)
{
	psa_algorithm_t hash_alg;

	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_NONE:
		return psa_sign_hash(key, alg, hash, hash_length, signature, signature_size,
				     signature_length);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		break;
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}

	/* The policy of the keys of the secure element: randomized ECDSA. */
	if (!PSA_ALG_IS_RANDOMIZED_ECDSA(alg)) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	hash_alg = PSA_ALG_SIGN_GET_HASH(alg);
	if ((hash_alg == PSA_ALG_ANY_HASH) || (hash == NULL) || (hash_length == 0U) ||
	    (hash_length > CRYPTO_INTERFACE_HASH_SIZE_MAX) ||
	    ((hash_alg != PSA_ALG_NONE) && (hash_length != PSA_HASH_LENGTH(hash_alg)))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	return crypto_module_sign_digest(crypto_interface_private_slot(key), hash, hash_length,
					 signature, signature_size, signature_length);
}

/**
 * @brief Verify the signature of a hash with a local key.
 *
 * @param key Identifier of the key.
 * @param alg Signature algorithm.
 * @param hash Signed hash.
 * @param hash_length Length of the hash.
 * @param signature Signature.
 * @param signature_length Length of the signature.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise the status of psa_verify_hash().
 */
psa_status_t tessera_crypto_verify_hash(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
					size_t hash_length, const uint8_t *signature,
					size_t signature_length)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_verify_hash(key, alg, hash, hash_length, signature, signature_length);
}

/**
 * @brief Encrypt with a cipher and a local key.
 *
 * @param key Identifier of the key.
 * @param alg Cipher algorithm.
 * @param input Plaintext.
 * @param input_length Length of the plaintext.
 * @param[out] output Initial value, if any, then the ciphertext.
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the output.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise the status of psa_cipher_encrypt().
 */
psa_status_t tessera_crypto_cipher_encrypt(psa_key_id_t key, psa_algorithm_t alg,
					   const uint8_t *input, size_t input_length,
					   uint8_t *output, size_t output_size,
					   size_t *output_length)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_cipher_encrypt(key, alg, input, input_length, output, output_size,
				  output_length);
}

/**
 * @brief Decrypt with a cipher and a local key.
 *
 * @param key Identifier of the key.
 * @param alg Cipher algorithm.
 * @param input Initial value, if any, then the ciphertext.
 * @param input_length Length of the input.
 * @param[out] output Plaintext.
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the plaintext.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise the status of psa_cipher_decrypt().
 */
psa_status_t tessera_crypto_cipher_decrypt(psa_key_id_t key, psa_algorithm_t alg,
					   const uint8_t *input, size_t input_length,
					   uint8_t *output, size_t output_size,
					   size_t *output_length)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_cipher_decrypt(key, alg, input, input_length, output, output_size,
				  output_length);
}

/**
 * @brief Encrypt and authenticate with a local key.
 *
 * @param key Identifier of the key.
 * @param alg AEAD algorithm.
 * @param nonce Nonce.
 * @param nonce_length Length of the nonce.
 * @param additional_data Data authenticated but not encrypted.
 * @param additional_data_length Length of the additional data.
 * @param plaintext Plaintext.
 * @param plaintext_length Length of the plaintext.
 * @param[out] ciphertext Ciphertext, then the tag.
 * @param ciphertext_size Size of the buffer.
 * @param[out] ciphertext_length Length of the ciphertext and the tag.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise the status of psa_aead_encrypt().
 */
psa_status_t tessera_crypto_aead_encrypt(psa_key_id_t key, psa_algorithm_t alg,
					 const uint8_t *nonce, size_t nonce_length,
					 const uint8_t *additional_data,
					 size_t additional_data_length, const uint8_t *plaintext,
					 size_t plaintext_length, uint8_t *ciphertext,
					 size_t ciphertext_size, size_t *ciphertext_length)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_aead_encrypt(key, alg, nonce, nonce_length, additional_data,
				additional_data_length, plaintext, plaintext_length, ciphertext,
				ciphertext_size, ciphertext_length);
}

/**
 * @brief Check and decrypt with a local key.
 *
 * @param key Identifier of the key.
 * @param alg AEAD algorithm.
 * @param nonce Nonce.
 * @param nonce_length Length of the nonce.
 * @param additional_data Data authenticated but not encrypted.
 * @param additional_data_length Length of the additional data.
 * @param ciphertext Ciphertext, then the tag.
 * @param ciphertext_length Length of the ciphertext and the tag.
 * @param[out] plaintext Plaintext.
 * @param plaintext_size Size of the buffer.
 * @param[out] plaintext_length Length of the plaintext.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise the status of psa_aead_decrypt().
 */
psa_status_t tessera_crypto_aead_decrypt(psa_key_id_t key, psa_algorithm_t alg,
					 const uint8_t *nonce, size_t nonce_length,
					 const uint8_t *additional_data,
					 size_t additional_data_length, const uint8_t *ciphertext,
					 size_t ciphertext_length, uint8_t *plaintext,
					 size_t plaintext_size, size_t *plaintext_length)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_aead_decrypt(key, alg, nonce, nonce_length, additional_data,
				additional_data_length, ciphertext, ciphertext_length, plaintext,
				plaintext_size, plaintext_length);
}

/**
 * @brief Compute a MAC with a local key.
 *
 * @param key Identifier of the key.
 * @param alg MAC algorithm.
 * @param input Message.
 * @param input_length Length of the message.
 * @param[out] mac MAC.
 * @param mac_size Size of the buffer.
 * @param[out] mac_length Length of the MAC.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise the status of psa_mac_compute().
 */
psa_status_t tessera_crypto_mac_compute(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
					size_t input_length, uint8_t *mac, size_t mac_size,
					size_t *mac_length)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_mac_compute(key, alg, input, input_length, mac, mac_size, mac_length);
}

/**
 * @brief Verify a MAC with a local key.
 *
 * @param key Identifier of the key.
 * @param alg MAC algorithm.
 * @param input Message.
 * @param input_length Length of the message.
 * @param mac MAC.
 * @param mac_length Length of the MAC.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise the status of psa_mac_verify().
 */
psa_status_t tessera_crypto_mac_verify(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
				       size_t input_length, const uint8_t *mac, size_t mac_length)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_mac_verify(key, alg, input, input_length, mac, mac_length);
}

/**
 * @brief Generate random bytes with the random generator of the PSA engine.
 *
 * @param[out] output Random bytes.
 * @param output_size Number of bytes.
 *
 * @return Status of psa_generate_random().
 */
psa_status_t tessera_crypto_generate_random(uint8_t *output, size_t output_size)
{
	return psa_generate_random(output, output_size);
}

/**
 * @brief Compute a hash with the PSA engine.
 *
 * @param alg Hash algorithm.
 * @param input Message.
 * @param input_length Length of the message.
 * @param[out] hash Hash.
 * @param hash_size Size of the buffer.
 * @param[out] hash_length Length of the hash.
 *
 * @return Status of psa_hash_compute().
 */
psa_status_t tessera_crypto_hash_compute(psa_algorithm_t alg, const uint8_t *input,
					 size_t input_length, uint8_t *hash, size_t hash_size,
					 size_t *hash_length)
{
	return psa_hash_compute(alg, input, input_length, hash, hash_size, hash_length);
}
