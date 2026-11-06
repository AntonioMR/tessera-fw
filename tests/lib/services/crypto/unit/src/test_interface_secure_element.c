/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the crypto service: routing of the keys of the private key slots of the secure
 * element. The operations of the module (crypto_module.h) are fakes: the tests check what the
 * interface refuses by itself, and what it passes on.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/fff.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

#include "crypto_module.h"

/* Fakes of the operations of the module, under their own names: the linker takes them. */
FAKE_VALUE_FUNC(psa_status_t, crypto_module_generate_key, uint8_t, size_t);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_get_key, uint8_t, size_t *);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_export_public_key, uint8_t, uint8_t *, size_t,
		size_t *);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_sign_digest, uint8_t, const uint8_t *, size_t,
		uint8_t *, size_t, size_t *);
FAKE_VALUE_FUNC(psa_status_t, crypto_module_destroy_key, uint8_t);

/**
 * @brief Number of calls of the operations of the module since the last reset.
 *
 * @return Sum of the call counts of the fakes.
 */
static unsigned int test_module_calls(void)
{
	return crypto_module_generate_key_fake.call_count + crypto_module_get_key_fake.call_count +
	       crypto_module_export_public_key_fake.call_count +
	       crypto_module_sign_digest_fake.call_count +
	       crypto_module_destroy_key_fake.call_count;
}

/**
 * @brief Attributes of a key of a private key slot, as a caller gives them.
 *
 * @param key Identifier of the key.
 * @param bits Size of the key pair in bits.
 *
 * @return Attributes: NIST key pair, signature with ECDSA over SHA-256.
 */
static psa_key_attributes_t test_private_key_attributes(psa_key_id_t key, size_t bits)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	psa_set_key_id(&attributes, key);
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

	return attributes;
}

/**
 * @brief Fake of crypto_module_get_key(): a key of 521 bits.
 *
 * @param slot Unused.
 * @param[out] bits Size of the key.
 *
 * @return PSA_SUCCESS.
 */
static psa_status_t test_get_key_of_521_bits(uint8_t slot, size_t *bits)
{
	ARG_UNUSED(slot);

	*bits = 521U;

	return PSA_SUCCESS;
}

/**
 * @brief Suite setup before each test: fakes reset.
 *
 * @param fixture Unused.
 */
static void crypto_interface_secure_element_before(void *fixture)
{
	ARG_UNUSED(fixture);

	RESET_FAKE(crypto_module_generate_key);
	RESET_FAKE(crypto_module_get_key);
	RESET_FAKE(crypto_module_export_public_key);
	RESET_FAKE(crypto_module_sign_digest);
	RESET_FAKE(crypto_module_destroy_key);
}

ZTEST_SUITE(crypto_interface_secure_element, NULL, NULL, crypto_interface_secure_element_before,
	    NULL, NULL);

/** @verifies FR-04 */
ZTEST(crypto_interface_secure_element, test_key_pair_is_generated_in_the_slot_of_its_identifier)
{
	const psa_key_attributes_t attributes =
		test_private_key_attributes(TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(3U), 384U);
	psa_key_id_t key = PSA_KEY_ID_NULL;

	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_SUCCESS);

	zassert_equal(key, TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(3U));
	zassert_equal(crypto_module_generate_key_fake.call_count, 1);
	zassert_equal(crypto_module_generate_key_fake.arg0_val, 3U);
	zassert_equal(crypto_module_generate_key_fake.arg1_val, 384U);

	/* The status of the module is passed on, and the identifier given on success only. */
	key = PSA_KEY_ID_NULL;
	crypto_module_generate_key_fake.return_val = PSA_ERROR_ALREADY_EXISTS;
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_ALREADY_EXISTS);
	zassert_equal(key, PSA_KEY_ID_NULL);
}

ZTEST(crypto_interface_secure_element, test_device_key_is_never_generated_exported_or_destroyed)
{
	const psa_key_attributes_t attributes =
		test_private_key_attributes(TESSERA_CRYPTO_KEY_ID_DEVICE, 256U);
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t length;

	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_export_public_key(TESSERA_CRYPTO_KEY_ID_DEVICE, public_key,
						       sizeof(public_key), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_destroy_key(TESSERA_CRYPTO_KEY_ID_DEVICE),
		      PSA_ERROR_NOT_PERMITTED);

	zassert_equal(test_module_calls(), 0);
}

ZTEST(crypto_interface_secure_element, test_attributes_the_secure_element_does_not_support)
{
	const psa_key_id_t slot_1 = TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U);
	psa_key_attributes_t attributes;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	/* Another family, another size. */
	attributes = test_private_key_attributes(slot_1, 255U);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS));
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);
	attributes = test_private_key_attributes(slot_1, 192U);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);

	/* Usages other than signature and verification. */
	attributes = test_private_key_attributes(slot_1, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);

	/* Algorithms other than randomized ECDSA. */
	attributes = test_private_key_attributes(slot_1, 256U);
	psa_set_key_algorithm(&attributes, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256));
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);

	/* No identifier of a slot, a volatile key of the secure element, another slot. */
	attributes = test_private_key_attributes(0x00001234U, 256U);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_INVALID_ARGUMENT);
	attributes = test_private_key_attributes(slot_1, 256U);
	psa_set_key_lifetime(&attributes, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
						  PSA_KEY_PERSISTENCE_VOLATILE,
						  TESSERA_CRYPTO_KEY_LOCATION_STSAFE_A120));
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_INVALID_ARGUMENT);
	attributes = test_private_key_attributes(TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U), 256U);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_ERROR_NOT_SUPPORTED);

	zassert_equal(test_module_calls(), 0);

	/* No algorithm and verification accepted. */
	attributes = test_private_key_attributes(slot_1, 521U);
	psa_set_key_algorithm(&attributes, PSA_ALG_NONE);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_SUCCESS);
	zassert_equal(crypto_module_generate_key_fake.arg1_val, 521U);
}

ZTEST(crypto_interface_secure_element, test_signature_algorithm_and_hash_are_checked)
{
	const psa_key_id_t key = TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U);
	uint8_t hash[65] = {0x01};
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	size_t length;

	zassert_equal(tessera_crypto_sign_hash(key, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256),
					       hash, 32U, signature, sizeof(signature), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_sign_hash(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), hash, 32U,
					       signature, sizeof(signature), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, 31U,
					       signature, sizeof(signature), &length),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH), hash, 32U,
					       signature, sizeof(signature), &length),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_sign_hash(key, PSA_ALG_ECDSA_ANY, hash, 0U, signature,
					       sizeof(signature), &length),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_sign_hash(key, PSA_ALG_ECDSA_ANY, hash, sizeof(hash),
					       signature, sizeof(signature), &length),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(test_module_calls(), 0);

	zassert_equal(tessera_crypto_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_384), hash, 48U,
					       signature, sizeof(signature), &length),
		      PSA_SUCCESS);
	zassert_equal(crypto_module_sign_digest_fake.arg0_val, 1U);
	zassert_equal(crypto_module_sign_digest_fake.arg2_val, 48U);
	zassert_equal(crypto_module_sign_digest_fake.arg4_val, sizeof(signature));

	crypto_module_sign_digest_fake.return_val = PSA_ERROR_INVALID_HANDLE;
	zassert_equal(tessera_crypto_sign_hash(TESSERA_CRYPTO_KEY_ID_DEVICE, PSA_ALG_ECDSA_ANY,
					       hash, 20U, signature, sizeof(signature), &length),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(crypto_module_sign_digest_fake.arg0_val, 0U);
}

/** @verifies FR-04 */
ZTEST(crypto_interface_secure_element, test_attributes_of_a_key_of_a_private_key_slot)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	const psa_key_id_t key = TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(2U);

	crypto_module_get_key_fake.custom_fake = test_get_key_of_521_bits;

	zassert_equal(tessera_crypto_get_key_attributes(key, &attributes), PSA_SUCCESS);

	zassert_equal(crypto_module_get_key_fake.arg0_val, 2U);
	zassert_equal(psa_get_key_id(&attributes), key);
	zassert_equal(psa_get_key_lifetime(&attributes), TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	zassert_equal(psa_get_key_type(&attributes),
		      PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	zassert_equal(psa_get_key_bits(&attributes), 521U);
	/* Signature of a hash, which PSA may extend to the signature of a message. */
	zassert_not_equal(psa_get_key_usage_flags(&attributes) & PSA_KEY_USAGE_SIGN_HASH, 0);
	zassert_equal(psa_get_key_usage_flags(&attributes) &
			      (PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_COPY | PSA_KEY_USAGE_DERIVE),
		      0);
	zassert_equal(psa_get_key_algorithm(&attributes), PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	psa_reset_key_attributes(&attributes);

	crypto_module_get_key_fake.custom_fake = NULL;
	crypto_module_get_key_fake.return_val = PSA_ERROR_INVALID_HANDLE;
	zassert_equal(tessera_crypto_get_key_attributes(key, &attributes),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_get_key_attributes(key, NULL), PSA_ERROR_INVALID_ARGUMENT);
}

ZTEST(crypto_interface_secure_element, test_export_and_destroy_go_to_the_slot)
{
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	size_t length;

	crypto_module_export_public_key_fake.return_val = PSA_ERROR_BUFFER_TOO_SMALL;
	zassert_equal(tessera_crypto_export_public_key(TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(2U),
						       public_key, sizeof(public_key), &length),
		      PSA_ERROR_BUFFER_TOO_SMALL);
	zassert_equal(crypto_module_export_public_key_fake.arg0_val, 2U);
	zassert_equal_ptr(crypto_module_export_public_key_fake.arg1_val, public_key);
	zassert_equal(crypto_module_export_public_key_fake.arg2_val, sizeof(public_key));

	zassert_equal(tessera_crypto_destroy_key(TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(4U)),
		      PSA_SUCCESS);
	zassert_equal(crypto_module_destroy_key_fake.arg0_val, 4U);
}

ZTEST(crypto_interface_secure_element, test_operations_the_keys_of_the_secure_element_lack)
{
	const uint8_t hash[32] = {0x02};
	const uint8_t signature[64] = {0x03};
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	size_t length;

	/* Verification: with the public key, imported as a local key. */
	zassert_equal(tessera_crypto_verify_hash(TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U),
						 PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, sizeof(hash),
						 signature, sizeof(signature)),
		      PSA_ERROR_NOT_SUPPORTED);

	/* The symmetric and generic public key slots. */
	zassert_equal(tessera_crypto_export_public_key(TESSERA_CRYPTO_KEY_ID_PUBLIC_SLOT(1U),
						       public_key, sizeof(public_key), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_destroy_key(TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U)),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_get_key_attributes(TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U),
							&attributes),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_sign_hash(TESSERA_CRYPTO_KEY_ID_PUBLIC_SLOT(1U),
					       PSA_ALG_ECDSA_ANY, hash, sizeof(hash), public_key,
					       sizeof(public_key), &length),
		      PSA_ERROR_NOT_SUPPORTED);

	zassert_equal(test_module_calls(), 0);
}
