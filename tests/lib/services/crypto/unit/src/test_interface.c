/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the crypto service: routing of the cryptographic interface, with the local keys
 * on the PSA engine of native_sim (Mbed TLS) and without the module of the service.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

/** SHA-256 of "abc" (FIPS 180-2, appendix B.1). */
static const uint8_t test_sha256_of_abc[] = {
	0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
	0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
	0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
};

/** AES-128 key of SP 800-38A, F.1.1. */
static const uint8_t test_aes_key[] = {
	0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
	0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
};

/** First plaintext block of SP 800-38A, F.1.1. */
static const uint8_t test_aes_plaintext[] = {
	0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
	0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
};

/** Its ciphertext with AES-128-ECB (SP 800-38A, F.1.1). */
static const uint8_t test_aes_ciphertext[] = {
	0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
	0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97,
};

/** HMAC-SHA-256 test case 2 of RFC 4231: key "Jefe". */
static const uint8_t test_hmac_key[] = {'J', 'e', 'f', 'e'};

/** HMAC-SHA-256 test case 2 of RFC 4231: data. */
static const char test_hmac_data[] = "what do ya want for nothing?";

/** HMAC-SHA-256 test case 2 of RFC 4231: MAC. */
static const uint8_t test_hmac_mac[] = {
	0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24,
	0x26, 0x08, 0x95, 0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27,
	0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
};

/** Calls of psa_generate_key() and psa_import_key() that reached the PSA engine. */
static unsigned int test_engine_key_creations;

psa_status_t __real_psa_generate_key(const psa_key_attributes_t *attributes, psa_key_id_t *key);
psa_status_t __real_psa_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
				   size_t data_length, psa_key_id_t *key);
psa_status_t __wrap_psa_generate_key(const psa_key_attributes_t *attributes, psa_key_id_t *key);
psa_status_t __wrap_psa_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
				   size_t data_length, psa_key_id_t *key);

/**
 * @brief Count a key generation that reaches the PSA engine, then run it (linker wrap).
 *
 * @param attributes Attributes of the key.
 * @param[out] key Identifier of the key.
 *
 * @return Status of psa_generate_key().
 */
psa_status_t __wrap_psa_generate_key(const psa_key_attributes_t *attributes, psa_key_id_t *key)
{
	test_engine_key_creations++;

	return __real_psa_generate_key(attributes, key);
}

/**
 * @brief Count a key import that reaches the PSA engine, then run it (linker wrap).
 *
 * @param attributes Attributes of the key.
 * @param data Key material.
 * @param data_length Length of the key material.
 * @param[out] key Identifier of the key.
 *
 * @return Status of psa_import_key().
 */
psa_status_t __wrap_psa_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
				   size_t data_length, psa_key_id_t *key)
{
	test_engine_key_creations++;

	return __real_psa_import_key(attributes, data, data_length, key);
}

/**
 * @brief Attributes of a volatile local key.
 *
 * @param type Key type.
 * @param bits Key size in bits.
 * @param usage Usage flags.
 * @param alg Permitted algorithm.
 *
 * @return Attributes.
 */
static psa_key_attributes_t test_local_attributes(psa_key_type_t type, size_t bits,
						  psa_key_usage_t usage, psa_algorithm_t alg)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, alg);

	return attributes;
}

/**
 * @brief Import the AES-128 key of SP 800-38A as a volatile local key.
 *
 * @param usage Usage flags.
 *
 * @return Identifier of the key.
 */
static psa_key_id_t test_import_aes_key(psa_key_usage_t usage)
{
	const psa_key_attributes_t attributes =
		test_local_attributes(PSA_KEY_TYPE_AES, 128, usage, PSA_ALG_ECB_NO_PADDING);
	psa_key_id_t key = PSA_KEY_ID_NULL;

	zassert_equal(
		tessera_crypto_import_key(&attributes, test_aes_key, sizeof(test_aes_key), &key),
		PSA_SUCCESS);

	return key;
}

/**
 * @brief Generate a P-256 key pair for ECDSA with SHA-256 as a volatile local key.
 *
 * @param usage Usage flags.
 *
 * @return Identifier of the key.
 */
static psa_key_id_t test_generate_p256_key_pair(psa_key_usage_t usage)
{
	const psa_key_attributes_t attributes =
		test_local_attributes(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256, usage,
				      PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	psa_key_id_t key = PSA_KEY_ID_NULL;

	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_SUCCESS);

	return key;
}

/**
 * @brief Suite setup: initialise the PSA engine.
 *
 * @return NULL: no fixture.
 */
static void *crypto_interface_setup(void)
{
	zassert_equal(tessera_crypto_init(), PSA_SUCCESS);

	return NULL;
}

ZTEST_SUITE(crypto_interface, NULL, crypto_interface_setup, NULL, NULL, NULL);

ZTEST(crypto_interface, test_initialisation_may_be_repeated)
{
	zassert_equal(tessera_crypto_init(), PSA_SUCCESS);
}

ZTEST(crypto_interface, test_local_key_pair_signs_and_its_public_key_verifies)
{
	const psa_algorithm_t alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
	const psa_key_id_t key_pair =
		test_generate_p256_key_pair(PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH);
	psa_key_attributes_t attributes =
		test_local_attributes(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), 256,
				      PSA_KEY_USAGE_VERIFY_HASH | PSA_KEY_USAGE_EXPORT, alg);
	uint8_t hash[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	uint8_t exported[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	psa_key_id_t public_key_id = PSA_KEY_ID_NULL;
	size_t signature_length;
	size_t public_key_length;
	size_t exported_length;

	(void)memcpy(hash, test_sha256_of_abc, sizeof(hash));
	zassert_equal(tessera_crypto_sign_hash(key_pair, alg, hash, sizeof(hash), signature,
					       sizeof(signature), &signature_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_verify_hash(key_pair, alg, hash, sizeof(hash), signature,
						 signature_length),
		      PSA_SUCCESS);

	/* The public key, uncompressed point: 0x04, then X and Y. */
	zassert_equal(tessera_crypto_export_public_key(key_pair, public_key, sizeof(public_key),
						       &public_key_length),
		      PSA_SUCCESS);
	zassert_equal(public_key_length, 65);
	zassert_equal(public_key[0], 0x04);

	/* Imported as a public key, it verifies the signature and may be exported. */
	zassert_equal(tessera_crypto_import_key(&attributes, public_key, public_key_length,
						&public_key_id),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_verify_hash(public_key_id, alg, hash, sizeof(hash), signature,
						 signature_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_export_key(public_key_id, exported, sizeof(exported),
						&exported_length),
		      PSA_SUCCESS);
	zassert_mem_equal(exported, public_key, public_key_length);

	hash[0] ^= 0x01U;
	zassert_equal(tessera_crypto_verify_hash(public_key_id, alg, hash, sizeof(hash), signature,
						 signature_length),
		      PSA_ERROR_INVALID_SIGNATURE);

	zassert_equal(tessera_crypto_destroy_key(public_key_id), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(key_pair), PSA_SUCCESS);
	zassert_equal(tessera_crypto_sign_hash(key_pair, alg, hash, sizeof(hash), signature,
					       sizeof(signature), &signature_length),
		      PSA_ERROR_INVALID_HANDLE);
	psa_reset_key_attributes(&attributes);
}

ZTEST(crypto_interface, test_local_key_attributes_are_read)
{
	const psa_key_id_t key = test_import_aes_key(PSA_KEY_USAGE_ENCRYPT);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	zassert_equal(tessera_crypto_get_key_attributes(key, &attributes), PSA_SUCCESS);
	zassert_equal(psa_get_key_type(&attributes), PSA_KEY_TYPE_AES);
	zassert_equal(psa_get_key_bits(&attributes), 128);
	zassert_true(PSA_KEY_LIFETIME_IS_VOLATILE(psa_get_key_lifetime(&attributes)));

	psa_reset_key_attributes(&attributes);
	zassert_equal(tessera_crypto_destroy_key(key), PSA_SUCCESS);
}

ZTEST(crypto_interface, test_local_cipher_matches_the_known_answer)
{
	const psa_key_id_t key = test_import_aes_key(PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	uint8_t ciphertext[sizeof(test_aes_ciphertext)];
	uint8_t plaintext[sizeof(test_aes_plaintext)];
	size_t length;

	zassert_equal(tessera_crypto_cipher_encrypt(key, PSA_ALG_ECB_NO_PADDING, test_aes_plaintext,
						    sizeof(test_aes_plaintext), ciphertext,
						    sizeof(ciphertext), &length),
		      PSA_SUCCESS);
	zassert_equal(length, sizeof(test_aes_ciphertext));
	zassert_mem_equal(ciphertext, test_aes_ciphertext, length);

	zassert_equal(tessera_crypto_cipher_decrypt(key, PSA_ALG_ECB_NO_PADDING, ciphertext,
						    sizeof(ciphertext), plaintext,
						    sizeof(plaintext), &length),
		      PSA_SUCCESS);
	zassert_mem_equal(plaintext, test_aes_plaintext, sizeof(test_aes_plaintext));

	zassert_equal(tessera_crypto_destroy_key(key), PSA_SUCCESS);
}

ZTEST(crypto_interface, test_local_aead_refuses_a_forged_tag)
{
	const psa_algorithm_t alg = PSA_ALG_GCM;
	const psa_key_attributes_t attributes = test_local_attributes(
		PSA_KEY_TYPE_AES, 128, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, alg);
	static const uint8_t nonce[12] = {0x01, 0x02, 0x03};
	static const uint8_t additional_data[] = {0xad, 0xad};
	uint8_t ciphertext[sizeof(test_aes_plaintext) + PSA_AEAD_TAG_MAX_SIZE];
	uint8_t plaintext[sizeof(test_aes_plaintext)];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t ciphertext_length;
	size_t length;

	zassert_equal(
		tessera_crypto_import_key(&attributes, test_aes_key, sizeof(test_aes_key), &key),
		PSA_SUCCESS);

	zassert_equal(tessera_crypto_aead_encrypt(key, alg, nonce, sizeof(nonce), additional_data,
						  sizeof(additional_data), test_aes_plaintext,
						  sizeof(test_aes_plaintext), ciphertext,
						  sizeof(ciphertext), &ciphertext_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_aead_decrypt(key, alg, nonce, sizeof(nonce), additional_data,
						  sizeof(additional_data), ciphertext,
						  ciphertext_length, plaintext, sizeof(plaintext),
						  &length),
		      PSA_SUCCESS);
	zassert_mem_equal(plaintext, test_aes_plaintext, sizeof(test_aes_plaintext));

	ciphertext[ciphertext_length - 1U] ^= 0x01U;
	zassert_equal(tessera_crypto_aead_decrypt(key, alg, nonce, sizeof(nonce), additional_data,
						  sizeof(additional_data), ciphertext,
						  ciphertext_length, plaintext, sizeof(plaintext),
						  &length),
		      PSA_ERROR_INVALID_SIGNATURE);

	zassert_equal(tessera_crypto_destroy_key(key), PSA_SUCCESS);
}

ZTEST(crypto_interface, test_local_mac_matches_the_known_answer)
{
	const psa_algorithm_t alg = PSA_ALG_HMAC(PSA_ALG_SHA_256);
	const psa_key_attributes_t attributes = test_local_attributes(
		PSA_KEY_TYPE_HMAC, PSA_BYTES_TO_BITS(sizeof(test_hmac_key)),
		PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE, alg);
	uint8_t mac[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t mac_length;

	zassert_equal(
		tessera_crypto_import_key(&attributes, test_hmac_key, sizeof(test_hmac_key), &key),
		PSA_SUCCESS);

	zassert_equal(tessera_crypto_mac_compute(key, alg, (const uint8_t *)test_hmac_data,
						 strlen(test_hmac_data), mac, sizeof(mac),
						 &mac_length),
		      PSA_SUCCESS);
	zassert_equal(mac_length, sizeof(test_hmac_mac));
	zassert_mem_equal(mac, test_hmac_mac, mac_length);
	zassert_equal(tessera_crypto_mac_verify(key, alg, (const uint8_t *)test_hmac_data,
						strlen(test_hmac_data), test_hmac_mac,
						sizeof(test_hmac_mac)),
		      PSA_SUCCESS);

	mac[0] ^= 0x01U;
	zassert_equal(tessera_crypto_mac_verify(key, alg, (const uint8_t *)test_hmac_data,
						strlen(test_hmac_data), mac, mac_length),
		      PSA_ERROR_INVALID_SIGNATURE);

	zassert_equal(tessera_crypto_destroy_key(key), PSA_SUCCESS);
}

ZTEST(crypto_interface, test_hash_matches_the_known_answer)
{
	static const uint8_t message[] = {'a', 'b', 'c'};
	uint8_t hash[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	size_t hash_length;

	zassert_equal(tessera_crypto_hash_compute(PSA_ALG_SHA_256, message, sizeof(message), hash,
						  sizeof(hash), &hash_length),
		      PSA_SUCCESS);
	zassert_equal(hash_length, sizeof(test_sha256_of_abc));
	zassert_mem_equal(hash, test_sha256_of_abc, hash_length);
}

ZTEST(crypto_interface, test_random_bytes_differ)
{
	static const uint8_t zeros[32];
	uint8_t first[32];
	uint8_t second[32];

	zassert_equal(tessera_crypto_generate_random(first, sizeof(first)), PSA_SUCCESS);
	zassert_equal(tessera_crypto_generate_random(second, sizeof(second)), PSA_SUCCESS);

	zassert_true(memcmp(first, second, sizeof(first)) != 0);
	zassert_true(memcmp(first, zeros, sizeof(first)) != 0);
}

/** @verifies SW-12 */
ZTEST(crypto_interface, test_persistent_local_key_is_refused)
{
	const psa_key_id_t persistent_id = 0x00001234U;
	psa_key_attributes_t attributes = test_local_attributes(
		PSA_KEY_TYPE_AES, 128, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_ECB_NO_PADDING);
	psa_key_attributes_t read_attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	unsigned int key_creations;

	/* A key identifier makes the key persistent, in local storage. */
	psa_set_key_id(&attributes, persistent_id);

	key_creations = test_engine_key_creations;
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(
		tessera_crypto_import_key(&attributes, test_aes_key, sizeof(test_aes_key), &key),
		PSA_ERROR_NOT_SUPPORTED);

	/* Refused by the interface itself: also with a PSA engine that has a persistent storage. */
	zassert_equal(test_engine_key_creations, key_creations);
	zassert_not_equal(psa_get_key_attributes(persistent_id, &read_attributes), PSA_SUCCESS);
	psa_reset_key_attributes(&read_attributes);

	/* A volatile local key reaches the engine. */
	(void)tessera_crypto_destroy_key(test_import_aes_key(PSA_KEY_USAGE_ENCRYPT));
	zassert_equal(test_engine_key_creations, key_creations + 1U);
}

ZTEST(crypto_interface, test_key_of_another_location_is_refused)
{
	psa_key_attributes_t attributes = test_local_attributes(
		PSA_KEY_TYPE_AES, 128, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_ECB_NO_PADDING);
	psa_key_id_t key = PSA_KEY_ID_NULL;
	const unsigned int key_creations = test_engine_key_creations;

	psa_set_key_lifetime(&attributes, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
						  PSA_KEY_PERSISTENCE_VOLATILE,
						  PSA_KEY_LOCATION_VENDOR_FLAG | 0x0001U));

	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(
		tessera_crypto_import_key(&attributes, test_aes_key, sizeof(test_aes_key), &key),
		PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_engine_key_creations, key_creations);
}

ZTEST(crypto_interface, test_missing_attributes_are_refused)
{
	const psa_key_attributes_t attributes = test_local_attributes(
		PSA_KEY_TYPE_AES, 128, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_ECB_NO_PADDING);
	psa_key_id_t key = PSA_KEY_ID_NULL;

	zassert_equal(tessera_crypto_generate_key(NULL, &key), PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_generate_key(&attributes, NULL), PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_import_key(NULL, test_aes_key, sizeof(test_aes_key), &key),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(
		tessera_crypto_import_key(&attributes, test_aes_key, sizeof(test_aes_key), NULL),
		PSA_ERROR_INVALID_ARGUMENT);
}

/** @verifies FR-04 */
ZTEST(crypto_interface, test_local_private_and_secret_keys_are_not_exported)
{
	const psa_key_id_t secret_key =
		test_import_aes_key(PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT);
	const psa_key_id_t key_pair =
		test_generate_p256_key_pair(PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
	uint8_t data[PSA_EXPORT_KEY_PAIR_MAX_SIZE];
	size_t length = 0;

	/* Refused although their usage flags allow the export. */
	zassert_equal(tessera_crypto_export_key(secret_key, data, sizeof(data), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_export_key(key_pair, data, sizeof(data), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(length, 0);

	zassert_equal(tessera_crypto_destroy_key(secret_key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(key_pair), PSA_SUCCESS);
}

/** @verifies FR-04 */
ZTEST(crypto_interface, test_private_and_secret_keys_of_the_secure_element_are_not_exported)
{
	static const psa_key_id_t keys[] = {
		TESSERA_CRYPTO_KEY_ID_DEVICE,
		TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U),
		TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TESSERA_CRYPTO_PRIVATE_SLOT_LAST),
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U),
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TESSERA_CRYPTO_SYMMETRIC_SLOT_LAST),
	};
	uint8_t data[PSA_EXPORT_KEY_PAIR_MAX_SIZE];
	size_t length = 0;

	for (size_t index = 0; index < ARRAY_SIZE(keys); index++) {
		zassert_equal(tessera_crypto_export_key(keys[index], data, sizeof(data), &length),
			      PSA_ERROR_NOT_PERMITTED, "key 0x%x", keys[index]);
	}
	zassert_equal(length, 0);
}

ZTEST(crypto_interface, test_identifiers_next_to_the_slots_are_local_keys)
{
	static const psa_key_id_t keys[] = {
		TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U) - 1U,
		TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TESSERA_CRYPTO_PRIVATE_SLOT_LAST) + 1U,
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U) - 1U,
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TESSERA_CRYPTO_SYMMETRIC_SLOT_LAST) + 1U,
		TESSERA_CRYPTO_KEY_ID_PUBLIC_SLOT(TESSERA_CRYPTO_PUBLIC_SLOT_FIRST) - 1U,
		TESSERA_CRYPTO_KEY_ID_PUBLIC_SLOT(TESSERA_CRYPTO_PUBLIC_SLOT_LAST) + 1U,
	};
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t data[PSA_EXPORT_KEY_PAIR_MAX_SIZE];
	size_t length;

	for (size_t index = 0; index < ARRAY_SIZE(keys); index++) {
		/* The PSA engine answers: no such local key. */
		const psa_status_t expected = psa_get_key_attributes(keys[index], &attributes);

		psa_reset_key_attributes(&attributes);
		zassert_not_equal(expected, PSA_SUCCESS);
		zassert_equal(tessera_crypto_export_key(keys[index], data, sizeof(data), &length),
			      expected, "key 0x%x", keys[index]);
	}
}
