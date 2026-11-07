/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the crypto service: routing of the keys of the symmetric key slots of the secure
 * element. The operations of the module (crypto_module.h) are fakes: the tests check the
 * description of each key, what the interface refuses by itself, and what it passes on.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/fff.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>

#include "crypto_module.h"

/* Fakes of the operations of the module, under their own names: the linker takes them. */
FAKE_VALUE_FUNC(psa_status_t, crypto_module_import_symmetric_key,
		const struct stsafe_a120_symmetric_key *, const uint8_t *);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_get_symmetric_key, uint8_t,
		struct stsafe_a120_symmetric_key *);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_destroy_symmetric_key, uint8_t);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_cipher, uint8_t, bool, const uint8_t *, uint8_t *,
		size_t);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_encrypt_aead, const struct crypto_module_aead *,
		const uint8_t *, size_t, uint8_t *, uint8_t *);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_decrypt_aead, const struct crypto_module_aead *,
		const uint8_t *, size_t, const uint8_t *, uint8_t *);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_compute_mac, uint8_t,
		enum stsafe_a120_symmetric_key_mode, const uint8_t *, size_t, uint8_t *, size_t);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_verify_mac, uint8_t,
		enum stsafe_a120_symmetric_key_mode, const uint8_t *, size_t, const uint8_t *,
		size_t);

/** Slot of the tests. */
#define TEST_SLOT 7U

/** Key of the slot of the tests. */
#define TEST_KEY TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TEST_SLOT)

/** Key material of the tests: up to 32 bytes. */
static const uint8_t test_key_material[32] = {0x10, 0x11, 0x12, 0x13};

/** Last key description given to the import fake. */
static struct stsafe_a120_symmetric_key test_imported;

/** Last AEAD parameters given to a fake. */
static struct crypto_module_aead test_aead;

/** Key description that the get fake answers. */
static struct stsafe_a120_symmetric_key test_found;

/**
 * @brief Fake of crypto_module_import_symmetric_key(): keep the description.
 *
 * @param key Description.
 * @param value Unused.
 *
 * @return PSA_SUCCESS.
 */
static psa_status_t test_import_keeps_the_description(const struct stsafe_a120_symmetric_key *key,
						      const uint8_t *value)
{
	ARG_UNUSED(value);

	test_imported = *key;

	return PSA_SUCCESS;
}

/**
 * @brief Fake of crypto_module_get_symmetric_key(): answer test_found.
 *
 * @param slot Unused.
 * @param[out] key Description.
 *
 * @return PSA_SUCCESS.
 */
static psa_status_t test_get_answers_the_found_key(uint8_t slot,
						   struct stsafe_a120_symmetric_key *key)
{
	ARG_UNUSED(slot);

	*key = test_found;

	return PSA_SUCCESS;
}

/**
 * @brief Fake of crypto_module_encrypt_aead(): keep the parameters.
 *
 * @param aead Parameters.
 * @param plaintext Unused.
 * @param length Unused.
 * @param ciphertext Unused.
 * @param tag Unused.
 *
 * @return PSA_SUCCESS.
 */
static psa_status_t test_encrypt_keeps_the_parameters(const struct crypto_module_aead *aead,
						      const uint8_t *plaintext, size_t length,
						      uint8_t *ciphertext, uint8_t *tag)
{
	ARG_UNUSED(plaintext);
	ARG_UNUSED(length);
	ARG_UNUSED(ciphertext);
	ARG_UNUSED(tag);

	test_aead = *aead;

	return PSA_SUCCESS;
}

/**
 * @brief Number of calls of the operations of the module since the last reset.
 *
 * @return Sum of the call counts of the fakes.
 */
static unsigned int test_module_calls(void)
{
	return crypto_module_import_symmetric_key_fake.call_count +
	       crypto_module_get_symmetric_key_fake.call_count +
	       crypto_module_destroy_symmetric_key_fake.call_count +
	       crypto_module_cipher_fake.call_count + crypto_module_encrypt_aead_fake.call_count +
	       crypto_module_decrypt_aead_fake.call_count +
	       crypto_module_compute_mac_fake.call_count + crypto_module_verify_mac_fake.call_count;
}

/**
 * @brief Attributes of a key of the slot of the tests.
 *
 * @param type Key type.
 * @param bits Size in bits, 0 to take the length of the key material.
 * @param alg Algorithm.
 * @param usage Usages.
 *
 * @return Attributes.
 */
static psa_key_attributes_t test_attributes(psa_key_type_t type, size_t bits, psa_algorithm_t alg,
					    psa_key_usage_t usage)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	psa_set_key_id(&attributes, TEST_KEY);
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, bits);
	psa_set_key_algorithm(&attributes, alg);
	psa_set_key_usage_flags(&attributes, usage);

	return attributes;
}

/**
 * @brief Import a key of the slot of the tests.
 *
 * @param type Key type.
 * @param length Length of the key material.
 * @param alg Algorithm.
 * @param usage Usages.
 *
 * @return Status of tessera_crypto_import_key().
 */
static psa_status_t test_import(psa_key_type_t type, size_t length, psa_algorithm_t alg,
				psa_key_usage_t usage)
{
	const psa_key_attributes_t attributes = test_attributes(type, 0U, alg, usage);
	psa_key_id_t key = PSA_KEY_ID_NULL;

	return tessera_crypto_import_key(&attributes, test_key_material, length, &key);
}

/**
 * @brief Suite setup before each test: reset the fakes.
 *
 * @param fixture Unused.
 */
static void crypto_interface_symmetric_before(void *fixture)
{
	ARG_UNUSED(fixture);

	RESET_FAKE(crypto_module_import_symmetric_key);
	RESET_FAKE(crypto_module_get_symmetric_key);
	RESET_FAKE(crypto_module_destroy_symmetric_key);
	RESET_FAKE(crypto_module_cipher);
	RESET_FAKE(crypto_module_encrypt_aead);
	RESET_FAKE(crypto_module_decrypt_aead);
	RESET_FAKE(crypto_module_compute_mac);
	RESET_FAKE(crypto_module_verify_mac);
	memset(&test_imported, 0, sizeof(test_imported));
	memset(&test_aead, 0, sizeof(test_aead));
}

ZTEST_SUITE(crypto_interface_symmetric, NULL, NULL, crypto_interface_symmetric_before, NULL, NULL);

/** @verifies FR-05 */
ZTEST(crypto_interface_symmetric, test_each_key_is_described_for_its_slot)
{
	/* Type, length, algorithm, usages; then the expected type, mode, usage bits, tag. */
	const struct {
		psa_key_type_t type;
		size_t length;
		psa_algorithm_t alg;
		psa_key_usage_t usage;
		enum stsafe_a120_symmetric_key_type device_type;
		enum stsafe_a120_symmetric_key_mode mode;
		uint8_t device_usage;
		uint8_t tag_length;
	} cases[] = {
		{PSA_KEY_TYPE_AES, 16U, PSA_ALG_ECB_NO_PADDING, PSA_KEY_USAGE_ENCRYPT,
		 STSAFE_A120_SYMMETRIC_KEY_AES_128, STSAFE_A120_SYMMETRIC_KEY_MODE_ECB,
		 STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION, 0U},
		{PSA_KEY_TYPE_AES, 32U, PSA_ALG_CCM, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
		 STSAFE_A120_SYMMETRIC_KEY_AES_256, STSAFE_A120_SYMMETRIC_KEY_MODE_CCM,
		 STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION |
			 STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION,
		 16U},
		{PSA_KEY_TYPE_AES, 16U, PSA_ALG_GCM, PSA_KEY_USAGE_DECRYPT,
		 STSAFE_A120_SYMMETRIC_KEY_AES_128, STSAFE_A120_SYMMETRIC_KEY_MODE_GCM,
		 STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION, 16U},
		{PSA_KEY_TYPE_AES, 32U, PSA_ALG_CMAC,
		 PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
		 STSAFE_A120_SYMMETRIC_KEY_AES_256, STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC,
		 STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION |
			 STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION,
		 16U},
		{PSA_KEY_TYPE_HMAC, 20U, PSA_ALG_HMAC(PSA_ALG_SHA_256),
		 PSA_KEY_USAGE_VERIFY_MESSAGE, STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET,
		 STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC,
		 STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION, 32U},
		{PSA_KEY_TYPE_DERIVE, 32U, PSA_ALG_HKDF(PSA_ALG_SHA_256), PSA_KEY_USAGE_DERIVE,
		 STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET, STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF,
		 STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION, 0U},
	};

	crypto_module_import_symmetric_key_fake.custom_fake = test_import_keeps_the_description;

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(test_import(cases[index].type, cases[index].length, cases[index].alg,
					  cases[index].usage),
			      PSA_SUCCESS, "case %zu", index);
		zassert_equal(test_imported.slot, TEST_SLOT, "case %zu", index);
		zassert_equal(test_imported.lock, STSAFE_A120_SYMMETRIC_KEY_ERASABLE, "case %zu",
			      index);
		zassert_equal(test_imported.type, cases[index].device_type, "case %zu", index);
		zassert_equal(test_imported.mode, cases[index].mode, "case %zu", index);
		zassert_equal(test_imported.usage, cases[index].device_usage, "case %zu", index);
		zassert_equal(test_imported.tag_length, cases[index].tag_length, "case %zu", index);
		zassert_equal(test_imported.key_length, cases[index].length, "case %zu", index);
		zassert_equal(test_imported.derived_key_to_host,
			      cases[index].mode == STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF, "case %zu",
			      index);
	}
}

/** @verifies FR-05 */
ZTEST(crypto_interface_symmetric, test_attributes_that_no_slot_takes)
{
	const psa_key_attributes_t wrong_bits = test_attributes(
		PSA_KEY_TYPE_AES, 256U, PSA_ALG_ECB_NO_PADDING, PSA_KEY_USAGE_ENCRYPT);
	psa_key_attributes_t volatile_key = test_attributes(
		PSA_KEY_TYPE_AES, 0U, PSA_ALG_ECB_NO_PADDING, PSA_KEY_USAGE_ENCRYPT);
	psa_key_attributes_t private_slot = volatile_key;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	/* Sizes, algorithms and usages that no slot has. */
	zassert_equal(
		test_import(PSA_KEY_TYPE_AES, 24U, PSA_ALG_ECB_NO_PADDING, PSA_KEY_USAGE_ENCRYPT),
		PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(
		test_import(PSA_KEY_TYPE_AES, 16U, PSA_ALG_CBC_NO_PADDING, PSA_KEY_USAGE_ENCRYPT),
		PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_import(PSA_KEY_TYPE_AES, 16U,
				  PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 8),
				  PSA_KEY_USAGE_ENCRYPT),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_import(PSA_KEY_TYPE_HMAC, 32U, PSA_ALG_HMAC(PSA_ALG_SHA_384),
				  PSA_KEY_USAGE_SIGN_MESSAGE),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_import(PSA_KEY_TYPE_HMAC, 8U, PSA_ALG_HMAC(PSA_ALG_SHA_256),
				  PSA_KEY_USAGE_SIGN_MESSAGE),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_import(PSA_KEY_TYPE_DERIVE, 32U, PSA_ALG_HKDF(PSA_ALG_SHA_512),
				  PSA_KEY_USAGE_DERIVE),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_import(PSA_KEY_TYPE_AES, 16U, PSA_ALG_ECB_NO_PADDING,
				  PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_import(PSA_KEY_TYPE_AES, 16U, PSA_ALG_CMAC, PSA_KEY_USAGE_ENCRYPT),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_import(PSA_KEY_TYPE_AES, 16U, PSA_ALG_ECB_NO_PADDING, 0U),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_import(PSA_KEY_TYPE_RAW_DATA, 16U, PSA_ALG_NONE, PSA_KEY_USAGE_DERIVE),
		      PSA_ERROR_NOT_SUPPORTED);

	/* Bits that are not those of the key material, no key material. */
	zassert_equal(tessera_crypto_import_key(&wrong_bits, test_key_material, 16U, &key),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_import_key(&wrong_bits, NULL, 0U, &key),
		      PSA_ERROR_INVALID_ARGUMENT);

	/* A volatile key of the secure element; a private key slot. */
	psa_set_key_lifetime(&volatile_key, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
						    PSA_KEY_PERSISTENCE_VOLATILE,
						    TESSERA_CRYPTO_KEY_LOCATION_STSAFE_A120));
	zassert_equal(tessera_crypto_import_key(&volatile_key, test_key_material, 16U, &key),
		      PSA_ERROR_INVALID_ARGUMENT);
	psa_set_key_id(&private_slot, TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U));
	zassert_equal(tessera_crypto_import_key(&private_slot, test_key_material, 16U, &key),
		      PSA_ERROR_NOT_SUPPORTED);

	zassert_equal(test_module_calls(), 0);
	zassert_equal(key, PSA_KEY_ID_NULL);
}

/** @verifies FR-04 */
ZTEST(crypto_interface_symmetric, test_attributes_of_a_key_of_a_symmetric_key_slot)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	crypto_module_get_symmetric_key_fake.custom_fake = test_get_answers_the_found_key;

	test_found = (struct stsafe_a120_symmetric_key){
		.slot = TEST_SLOT,
		.present = true,
		.type = STSAFE_A120_SYMMETRIC_KEY_AES_256,
		.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_GCM,
		.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION,
		.tag_length = 16U,
		.key_length = 32U,
	};
	zassert_equal(tessera_crypto_get_key_attributes(TEST_KEY, &attributes), PSA_SUCCESS);
	zassert_equal(psa_get_key_id(&attributes), TEST_KEY);
	zassert_equal(psa_get_key_lifetime(&attributes), TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	zassert_equal(psa_get_key_type(&attributes), PSA_KEY_TYPE_AES);
	zassert_equal(psa_get_key_bits(&attributes), 256U);
	zassert_equal(psa_get_key_algorithm(&attributes), PSA_ALG_GCM);
	zassert_equal(psa_get_key_usage_flags(&attributes), PSA_KEY_USAGE_ENCRYPT);

	/* A key written by other means with a shorter MAC. */
	test_found.type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET;
	test_found.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC;
	test_found.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION;
	test_found.tag_length = 20U;
	test_found.key_length = 24U;
	zassert_equal(tessera_crypto_get_key_attributes(TEST_KEY, &attributes), PSA_SUCCESS);
	zassert_equal(psa_get_key_type(&attributes), PSA_KEY_TYPE_HMAC);
	zassert_equal(psa_get_key_bits(&attributes), 192U);
	zassert_equal(psa_get_key_algorithm(&attributes),
		      PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 20U));
	zassert_equal(psa_get_key_usage_flags(&attributes), PSA_KEY_USAGE_VERIFY_MESSAGE);

	/* A type that does not suit its mode, a CCM key without authentication. */
	test_found.type = STSAFE_A120_SYMMETRIC_KEY_AES_128;
	zassert_equal(tessera_crypto_get_key_attributes(TEST_KEY, &attributes),
		      PSA_ERROR_NOT_SUPPORTED);
	test_found.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_CCM;
	test_found.tag_length = 0U;
	zassert_equal(tessera_crypto_get_key_attributes(TEST_KEY, &attributes),
		      PSA_ERROR_NOT_SUPPORTED);
}

/** @verifies FR-04 */
ZTEST(crypto_interface_symmetric, test_cipher_takes_ecb_blocks_of_one_frame)
{
	static uint8_t data[TESSERA_CRYPTO_CIPHER_SIZE_MAX + 16U];
	size_t length = 0;

	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_CBC_NO_PADDING, data, 16U,
						    data, sizeof(data), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_CMAC, data, 16U, data,
						    sizeof(data), &length),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, data, 15U,
						    data, sizeof(data), &length),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_cipher_decrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, data, 0U,
						    data, sizeof(data), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, data,
						    TESSERA_CRYPTO_CIPHER_SIZE_MAX + 16U, data,
						    sizeof(data), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, data, 32U,
						    data, 16U, &length),
		      PSA_ERROR_BUFFER_TOO_SMALL);
	zassert_equal(test_module_calls(), 0);

	zassert_equal(tessera_crypto_cipher_decrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, data,
						    TESSERA_CRYPTO_CIPHER_SIZE_MAX, data,
						    sizeof(data), &length),
		      PSA_SUCCESS);
	zassert_equal(crypto_module_cipher_fake.arg0_val, TEST_SLOT);
	zassert_false(crypto_module_cipher_fake.arg1_val);
	zassert_equal(crypto_module_cipher_fake.arg4_val, TESSERA_CRYPTO_CIPHER_SIZE_MAX);
	zassert_equal(length, TESSERA_CRYPTO_CIPHER_SIZE_MAX);
}

/** @verifies FR-04 */
ZTEST(crypto_interface_symmetric, test_aead_takes_full_tags_and_nonces_of_the_slot)
{
	static uint8_t data[TESSERA_CRYPTO_AEAD_SIZE_MAX + 16U];
	const uint8_t nonce[13] = {0};
	size_t length = 0;

	/* Nonce lengths of the slot: 13 for CCM, 12 for GCM; full tags only. */
	zassert_equal(tessera_crypto_aead_encrypt(TEST_KEY, PSA_ALG_CCM, nonce, 12U, NULL, 0, data,
						  16U, data, sizeof(data), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_aead_encrypt(TEST_KEY, PSA_ALG_GCM, nonce, 13U, NULL, 0, data,
						  16U, data, sizeof(data), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_aead_encrypt(
			      TEST_KEY, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 8), nonce, 13U,
			      NULL, 0, data, 16U, data, sizeof(data), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_aead_encrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, nonce, 13U,
						  NULL, 0, data, 16U, data, sizeof(data), &length),
		      PSA_ERROR_INVALID_ARGUMENT);

	/* One frame of additional data and data; room for the output. */
	zassert_equal(tessera_crypto_aead_encrypt(TEST_KEY, PSA_ALG_GCM, nonce, 12U, data, 600U,
						  data, 101U, data, sizeof(data), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_aead_encrypt(TEST_KEY, PSA_ALG_GCM, nonce, 12U, NULL, 0, data,
						  32U, data, 47U, &length),
		      PSA_ERROR_BUFFER_TOO_SMALL);
	zassert_equal(tessera_crypto_aead_decrypt(TEST_KEY, PSA_ALG_CCM, nonce, 13U, NULL, 0, data,
						  15U, data, sizeof(data), &length),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_aead_decrypt(TEST_KEY, PSA_ALG_CCM, nonce, 13U, NULL, 0, data,
						  48U, data, 31U, &length),
		      PSA_ERROR_BUFFER_TOO_SMALL);
	zassert_equal(test_module_calls(), 0);

	/* Passed on: the slot, its mode, a tag of 16 bytes after the ciphertext. */
	crypto_module_encrypt_aead_fake.custom_fake = test_encrypt_keeps_the_parameters;
	zassert_equal(tessera_crypto_aead_encrypt(TEST_KEY, PSA_ALG_CCM, nonce, 13U, data, 100U,
						  data, 600U, data, sizeof(data), &length),
		      PSA_SUCCESS);
	zassert_equal(test_aead.slot, TEST_SLOT);
	zassert_equal(test_aead.mode, STSAFE_A120_SYMMETRIC_KEY_MODE_CCM);
	zassert_equal(test_aead.nonce_length, 13U);
	zassert_equal(test_aead.additional_data_length, 100U);
	zassert_equal(test_aead.tag_length, 16U);
	zassert_equal(crypto_module_encrypt_aead_fake.arg4_val, &data[600]);
	zassert_equal(length, 616U);

	zassert_equal(tessera_crypto_aead_decrypt(TEST_KEY, PSA_ALG_GCM, nonce, 12U, NULL, 0, data,
						  48U, data, 32U, &length),
		      PSA_SUCCESS);
	zassert_equal(crypto_module_decrypt_aead_fake.arg2_val, 32U);
	zassert_equal(crypto_module_decrypt_aead_fake.arg3_val, &data[32]);
	zassert_equal(length, 32U);
}

/** @verifies FR-04 */
ZTEST(crypto_interface_symmetric, test_mac_takes_full_cmac_and_hmac_sha_256)
{
	static uint8_t message[TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX + 1U];
	uint8_t mac[32] = {0};
	size_t length = 0;

	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_TRUNCATED_MAC(PSA_ALG_CMAC, 8),
						 message, 16U, mac, sizeof(mac), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_HMAC(PSA_ALG_SHA_384), message,
						 16U, mac, sizeof(mac), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_GCM, message, 16U, mac,
						 sizeof(mac), &length),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_CMAC, message, 0U, mac,
						 sizeof(mac), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_CMAC, message, sizeof(message),
						 mac, sizeof(mac), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_HMAC(PSA_ALG_SHA_256), message,
						 16U, mac, 31U, &length),
		      PSA_ERROR_BUFFER_TOO_SMALL);
	zassert_equal(tessera_crypto_mac_verify(TEST_KEY, PSA_ALG_CMAC, message, 16U, mac, 8U),
		      PSA_ERROR_INVALID_SIGNATURE);
	zassert_equal(test_module_calls(), 0);

	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_HMAC(PSA_ALG_SHA_256), message,
						 TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX, mac,
						 sizeof(mac), &length),
		      PSA_SUCCESS);
	zassert_equal(crypto_module_compute_mac_fake.arg1_val, STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC);
	zassert_equal(crypto_module_compute_mac_fake.arg5_val, 32U);
	zassert_equal(length, 32U);

	zassert_equal(tessera_crypto_mac_verify(TEST_KEY, PSA_ALG_CMAC, message, 16U, mac, 16U),
		      PSA_SUCCESS);
	zassert_equal(crypto_module_verify_mac_fake.arg0_val, TEST_SLOT);
	zassert_equal(crypto_module_verify_mac_fake.arg1_val, STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC);
	zassert_equal(crypto_module_verify_mac_fake.arg5_val, 16U);
}

/** @verifies FR-04 */
ZTEST(crypto_interface_symmetric, test_destroy_goes_to_the_slot_and_export_is_refused)
{
	uint8_t data[32];
	size_t length = 0;

	zassert_equal(tessera_crypto_destroy_key(TEST_KEY), PSA_SUCCESS);
	zassert_equal(crypto_module_destroy_symmetric_key_fake.call_count, 1);
	zassert_equal(crypto_module_destroy_symmetric_key_fake.arg0_val, TEST_SLOT);

	/* A secret key never leaves the secure element; it signs no hash. */
	zassert_equal(tessera_crypto_export_key(TEST_KEY, data, sizeof(data), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_export_public_key(TEST_KEY, data, sizeof(data), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_sign_hash(TEST_KEY, PSA_ALG_ECDSA(PSA_ALG_SHA_256), data, 32U,
					       data, sizeof(data), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(test_module_calls(), 1);
}
