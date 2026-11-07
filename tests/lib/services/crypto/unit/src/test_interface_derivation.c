/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the crypto service: key derivation and key agreement of the cryptographic
 * interface. A derivation from a local secret runs on the PSA engine; one from the secret of a
 * symmetric key slot goes to the module, whose derivation is a fake that derives with the local
 * engine from the same secret. Both routes must give the bytes of RFC 5869, test case 1.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/fff.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>

#include "crypto_module.h"

/* Fake of test_interface_symmetric.c. */
DECLARE_FAKE_VALUE_FUNC(psa_status_t, crypto_module_get_symmetric_key, uint8_t,
			struct stsafe_a120_symmetric_key *);

/* Fake of the derivation of the module, under its own name: the linker takes it. */
FAKE_VALUE_FUNC(psa_status_t, crypto_module_derive_key, uint8_t, const uint8_t *, size_t,
		const uint8_t *, size_t, size_t, uint8_t *, size_t);

/** Slot of the tests. */
#define TEST_SLOT 5U

/** Secret of the slot of the tests. */
#define TEST_SECRET_KEY TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TEST_SLOT)

/** Derivation algorithm of the secure element. */
#define TEST_HKDF PSA_ALG_HKDF(PSA_ALG_SHA_256)

/** Key agreement followed by HKDF-SHA-256. */
#define TEST_ECDH_HKDF PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, TEST_HKDF)

/** Input key material of RFC 5869, test case 1. */
static const uint8_t test_secret[22] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
					0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
					0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};

/** Salt of RFC 5869, test case 1. */
static const uint8_t test_salt[13] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
				      0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};

/** Information of RFC 5869, test case 1. */
static const uint8_t test_info[10] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};

/** Output key material of RFC 5869, test case 1. */
static const uint8_t test_okm[42] = {
	0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
	0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
	0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};

/** Long input: salts and information that do not fit. */
static const uint8_t test_long_input[TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX + 1U];

/** Key that the get fake describes. */
static struct stsafe_a120_symmetric_key test_found;

/** Salt and information that the derivation fake saw last. */
static uint8_t test_seen_input[TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX];

/** Length of the salt that the derivation fake saw last. */
static size_t test_seen_salt_length;

/** Length of the information that the derivation fake saw last. */
static size_t test_seen_info_length;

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
 * @brief Fake of crypto_module_derive_key(): derive offset + length bytes from test_secret with
 * the local engine, and return the last length bytes.
 *
 * @param slot Unused.
 * @param salt Salt.
 * @param salt_length Length of the salt.
 * @param info Information.
 * @param info_length Length of the information.
 * @param offset Bytes of the output to skip.
 * @param[out] output Output.
 * @param length Number of bytes of the output.
 *
 * @return Status of the local derivation.
 */
static psa_status_t test_derive_with_the_local_engine(uint8_t slot, const uint8_t *salt,
						      size_t salt_length, const uint8_t *info,
						      size_t info_length, size_t offset,
						      uint8_t *output, size_t length)
{
	static uint8_t derived[TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX];
	psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
	psa_status_t status;

	ARG_UNUSED(slot);

	memcpy(test_seen_input, salt, salt_length);
	memcpy(&test_seen_input[salt_length], info, info_length);
	test_seen_salt_length = salt_length;
	test_seen_info_length = info_length;

	status = psa_key_derivation_setup(&operation, TEST_HKDF);
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SALT,
							salt, salt_length);
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SECRET,
							test_secret, sizeof(test_secret));
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_INFO,
							info, info_length);
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_output_bytes(&operation, derived, offset + length);
	}
	(void)psa_key_derivation_abort(&operation);
	if (status == PSA_SUCCESS) {
		memcpy(output, &derived[offset], length);
	}

	return status;
}

/**
 * @brief Import a volatile local key for a derivation or a key agreement.
 *
 * @param type Key type.
 * @param alg Algorithm.
 * @param material Key material.
 * @param length Length of the key material.
 *
 * @return The key.
 */
static psa_key_id_t test_import(psa_key_type_t type, psa_algorithm_t alg, const uint8_t *material,
				size_t length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	psa_set_key_type(&attributes, type);
	psa_set_key_algorithm(&attributes, alg);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	zassert_equal(tessera_crypto_import_key(&attributes, material, length, &key), PSA_SUCCESS);

	return key;
}

/**
 * @brief Start a derivation of the secure element with the salt of RFC 5869.
 *
 * @param operation Inactive operation.
 */
static void test_start_secure_element(tessera_crypto_key_derivation_operation_t *operation)
{
	zassert_equal(tessera_crypto_key_derivation_setup(operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(operation,
								PSA_KEY_DERIVATION_INPUT_SALT,
								test_salt, sizeof(test_salt)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_SUCCESS);
}

/**
 * @brief Generate a volatile local key pair for ECDH.
 *
 * @param family Curve family.
 * @param bits Size of the curve.
 *
 * @return The key.
 */
static psa_key_id_t test_generate_ecdh_key(psa_ecc_family_t family, size_t bits)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(family));
	psa_set_key_bits(&attributes, bits);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_SUCCESS);

	return key;
}

/**
 * @brief Initialise the PSA engine of the local keys.
 *
 * @return No fixture.
 */
static void *crypto_interface_derivation_setup(void)
{
	zassert_equal(tessera_crypto_init(), PSA_SUCCESS);

	return NULL;
}

/**
 * @brief Reset the fakes: the slot of the tests holds a secret of HKDF whose derived keys leave
 * the secure element.
 *
 * @param fixture Unused.
 */
static void crypto_interface_derivation_before(void *fixture)
{
	ARG_UNUSED(fixture);

	RESET_FAKE(crypto_module_get_symmetric_key);
	RESET_FAKE(crypto_module_derive_key);
	crypto_module_get_symmetric_key_fake.custom_fake = test_get_answers_the_found_key;
	crypto_module_derive_key_fake.custom_fake = test_derive_with_the_local_engine;
	test_found = (struct stsafe_a120_symmetric_key){
		.slot = TEST_SLOT,
		.type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET,
		.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF,
		.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION,
		.derived_key_to_host = true,
		.key_length = sizeof(test_secret),
	};
}

ZTEST_SUITE(crypto_interface_derivation, NULL, crypto_interface_derivation_setup,
	    crypto_interface_derivation_before, NULL, NULL);

/** @verifies SW-06 */
ZTEST(crypto_interface_derivation, test_local_and_secure_element_secrets_give_rfc_5869)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	const psa_key_id_t secret =
		test_import(PSA_KEY_TYPE_DERIVE, TEST_HKDF, test_secret, sizeof(test_secret));
	uint8_t output[sizeof(test_okm)];
	size_t capacity = 0U;

	/* A local secret: the PSA engine derives. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_SALT,
								test_salt, sizeof(test_salt)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, secret),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_info, sizeof(test_info)),
		      PSA_SUCCESS);
	zassert_equal(
		tessera_crypto_key_derivation_output_bytes(&operation, output, sizeof(output)),
		PSA_SUCCESS);
	zassert_mem_equal(output, test_okm, sizeof(test_okm));
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	zassert_equal(crypto_module_derive_key_fake.call_count, 0U);

	/* The secret of the slot: the secure element derives, each output from the start. */
	memset(output, 0, sizeof(output));
	test_start_secure_element(&operation);
	zassert_equal(tessera_crypto_key_derivation_get_capacity(&operation, &capacity),
		      PSA_SUCCESS);
	zassert_equal(capacity, TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_info, sizeof(test_info)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_output_bytes(&operation, output, 10U),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_output_bytes(&operation, &output[10],
								 sizeof(output) - 10U),
		      PSA_SUCCESS);
	zassert_mem_equal(output, test_okm, sizeof(test_okm));

	zassert_equal(crypto_module_derive_key_fake.call_count, 2U);
	zassert_equal(crypto_module_derive_key_fake.arg0_val, TEST_SLOT);
	zassert_equal(crypto_module_derive_key_fake.arg5_history[0], 0U);
	zassert_equal(crypto_module_derive_key_fake.arg7_history[0], 10U);
	zassert_equal(crypto_module_derive_key_fake.arg5_history[1], 10U);
	zassert_equal(crypto_module_derive_key_fake.arg7_history[1], sizeof(output) - 10U);
	zassert_equal(test_seen_salt_length, sizeof(test_salt));
	zassert_equal(test_seen_info_length, sizeof(test_info));
	zassert_mem_equal(test_seen_input, test_salt, sizeof(test_salt));
	zassert_mem_equal(&test_seen_input[sizeof(test_salt)], test_info, sizeof(test_info));

	zassert_equal(tessera_crypto_key_derivation_get_capacity(&operation, &capacity),
		      PSA_SUCCESS);
	zassert_equal(capacity, TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX - sizeof(test_okm));
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(secret), PSA_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_derivation, test_information_and_salt_may_come_in_any_order)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	const psa_key_id_t secret =
		test_import(PSA_KEY_TYPE_DERIVE, TEST_HKDF, test_secret, sizeof(test_secret));
	uint8_t expected[sizeof(test_okm)];
	uint8_t output[sizeof(test_okm)];

	/* The information first: it moves after the salt. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_info, sizeof(test_info)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_SALT,
								test_salt, sizeof(test_salt)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_SUCCESS);
	zassert_equal(
		tessera_crypto_key_derivation_output_bytes(&operation, output, sizeof(output)),
		PSA_SUCCESS);
	zassert_mem_equal(output, test_okm, sizeof(test_okm));
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	/* No salt, empty information: as the local engine. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, secret),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(
			      &operation, PSA_KEY_DERIVATION_INPUT_INFO, NULL, 0U),
		      PSA_SUCCESS);
	zassert_equal(
		tessera_crypto_key_derivation_output_bytes(&operation, expected, sizeof(expected)),
		PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(
			      &operation, PSA_KEY_DERIVATION_INPUT_INFO, NULL, 0U),
		      PSA_SUCCESS);
	zassert_equal(
		tessera_crypto_key_derivation_output_bytes(&operation, output, sizeof(output)),
		PSA_SUCCESS);
	zassert_mem_equal(output, expected, sizeof(expected));
	zassert_equal(test_seen_salt_length, 0U);
	zassert_equal(test_seen_info_length, 0U);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(secret), PSA_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_derivation, test_secret_of_the_secure_element_is_an_hkdf_secret_to_host)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	const psa_key_id_t secret =
		test_import(PSA_KEY_TYPE_DERIVE, TEST_HKDF, test_secret, sizeof(test_secret));

	/* An inactive operation. */
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_BAD_STATE);

	/* Other steps and other keys of the secure element. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SALT, TEST_SECRET_KEY),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(
		tessera_crypto_key_derivation_input_key(&operation, PSA_KEY_DERIVATION_INPUT_SECRET,
							TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U)),
		PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(
		tessera_crypto_key_derivation_input_key(&operation, PSA_KEY_DERIVATION_INPUT_SECRET,
							TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0U)),
		PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(crypto_module_get_symmetric_key_fake.call_count, 0U);

	/* Keys of the slot that are not secrets of HKDF whose derived keys leave it. */
	test_found.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC;
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_NOT_PERMITTED);
	test_found.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF;
	test_found.derived_key_to_host = false;
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_NOT_PERMITTED);
	test_found.derived_key_to_host = true;
	test_found.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION;
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_NOT_PERMITTED);
	crypto_module_get_symmetric_key_fake.custom_fake = NULL;
	crypto_module_get_symmetric_key_fake.return_val = PSA_ERROR_INVALID_HANDLE;
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	/* Another algorithm: HKDF after a key agreement. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_ECDH_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	/* A local secret given already. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, secret),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_BAD_STATE);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	zassert_equal(crypto_module_derive_key_fake.call_count, 0U);
	zassert_equal(tessera_crypto_destroy_key(secret), PSA_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_derivation, test_salt_and_information_fit_the_operation)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	const size_t salt_length = 100U;
	const size_t info_fitting = TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX - salt_length;
	const psa_key_id_t salt_key =
		test_import(PSA_KEY_TYPE_RAW_DATA, TEST_HKDF, test_salt, sizeof(test_salt));

	/* A salt that does not fit. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(
		tessera_crypto_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SALT,
							  test_long_input, sizeof(test_long_input)),
		PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	/* Salt and information before the secret: one byte too many, then just fitting. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_SALT,
								test_long_input, salt_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_long_input, info_fitting + 1U),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_SALT,
								test_long_input, salt_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_long_input, info_fitting),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	/* Information after the secret: one byte too many, then just fitting. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_SALT,
								test_long_input, salt_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_long_input, info_fitting + 1U),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_long_input, info_fitting),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	/* A salt given as a key: its bytes cannot go to the secure element. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SALT, salt_key),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(salt_key), PSA_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_derivation, test_steps_and_capacity_of_a_derivation_of_the_secure_element)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	static const uint8_t zeros[TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX];
	uint8_t output[40];
	size_t capacity = 0U;

	/* A capacity lowered before the secret stays. */
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_set_capacity(&operation, 100U), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_get_capacity(&operation, &capacity),
		      PSA_SUCCESS);
	zassert_equal(capacity, 100U);

	/* No output before the information; no salt, secret or key after the secret. */
	zassert_equal(tessera_crypto_key_derivation_output_bytes(&operation, output, 1U),
		      PSA_ERROR_BAD_STATE);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_SALT,
								test_salt, sizeof(test_salt)),
		      PSA_ERROR_BAD_STATE);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_SECRET,
								test_secret, sizeof(test_secret)),
		      PSA_ERROR_BAD_STATE);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_LABEL,
								test_info, sizeof(test_info)),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
		      PSA_ERROR_BAD_STATE);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_INFO, (psa_key_id_t)1U),
		      PSA_ERROR_BAD_STATE);
	zassert_equal(tessera_crypto_key_derivation_key_agreement(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, (psa_key_id_t)1U,
			      test_info, sizeof(test_info)),
		      PSA_ERROR_BAD_STATE);

	/* The information once. */
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_info, sizeof(test_info)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_info, sizeof(test_info)),
		      PSA_ERROR_BAD_STATE);

	/* The capacity only drops; past it, it drops to 0. */
	zassert_equal(tessera_crypto_key_derivation_set_capacity(&operation, 101U),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_key_derivation_set_capacity(&operation, 30U), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_output_bytes(&operation, output, 0U),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_output_bytes(&operation, output, 31U),
		      PSA_ERROR_INSUFFICIENT_DATA);
	zassert_equal(tessera_crypto_key_derivation_get_capacity(&operation, &capacity),
		      PSA_SUCCESS);
	zassert_equal(capacity, 0U);
	zassert_equal(tessera_crypto_key_derivation_output_bytes(&operation, output, 0U),
		      PSA_ERROR_INSUFFICIENT_DATA);
	zassert_equal(crypto_module_derive_key_fake.call_count, 0U);

	/* The abort erases what the operation keeps. */
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	zassert_equal(operation.alg, PSA_ALG_NONE);
	zassert_false(operation.secure_element);
	zassert_equal(operation.salt_length + operation.info_length + operation.capacity, 0U);
	zassert_mem_equal(operation.input, zeros, sizeof(zeros));

	/* A failed derivation: its status, and no capacity left. */
	crypto_module_derive_key_fake.custom_fake = NULL;
	crypto_module_derive_key_fake.return_val = PSA_ERROR_COMMUNICATION_FAILURE;
	test_start_secure_element(&operation);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_info, sizeof(test_info)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_output_bytes(&operation, output, 10U),
		      PSA_ERROR_COMMUNICATION_FAILURE);
	zassert_equal(tessera_crypto_key_derivation_get_capacity(&operation, &capacity),
		      PSA_SUCCESS);
	zassert_equal(capacity, 0U);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);

	/* An active operation takes no second setup. */
	test_start_secure_element(&operation);
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF),
		      PSA_ERROR_BAD_STATE);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_derivation, test_derived_keys_are_volatile_local_keys)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	const unsigned int calls_before = crypto_module_derive_key_fake.call_count;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	uint8_t exported[sizeof(test_okm)];
	size_t length = 0U;

	test_start_secure_element(&operation);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_info, sizeof(test_info)),
		      PSA_SUCCESS);

	/* Keys that the derivation of the secure element does not make. */
	zassert_equal(tessera_crypto_key_derivation_output_key(NULL, &operation, &key),
		      PSA_ERROR_INVALID_ARGUMENT);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_EXPORT);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_ERROR_NOT_SUPPORTED);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_DES);
	psa_set_key_bits(&attributes, 64U);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_ERROR_NOT_SUPPORTED);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
	psa_set_key_bits(&attributes, 520U);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_ERROR_NOT_SUPPORTED);
	psa_set_key_bits(&attributes, 0U);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_ERROR_INVALID_ARGUMENT);
	psa_set_key_bits(&attributes, 12U);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_ERROR_INVALID_ARGUMENT);
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_ERROR_NOT_SUPPORTED);
	psa_set_key_lifetime(&attributes, PSA_KEY_LIFETIME_PERSISTENT);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(crypto_module_derive_key_fake.call_count, calls_before);

	/* An AES-128 key, then 26 raw bytes: the output of RFC 5869 in two keys. */
	psa_set_key_lifetime(&attributes, PSA_KEY_LIFETIME_VOLATILE);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attributes, 128U);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_SUCCESS);
	zassert_equal(psa_export_key(key, exported, sizeof(exported), &length), PSA_SUCCESS);
	zassert_equal(length, 16U);
	zassert_equal(tessera_crypto_destroy_key(key), PSA_SUCCESS);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_RAW_DATA);
	psa_set_key_bits(&attributes, PSA_BYTES_TO_BITS(sizeof(test_okm) - 16U));
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation, &key),
		      PSA_SUCCESS);
	zassert_equal(psa_export_key(key, &exported[16], sizeof(exported) - 16U, &length),
		      PSA_SUCCESS);
	zassert_equal(length, sizeof(test_okm) - 16U);
	zassert_equal(tessera_crypto_destroy_key(key), PSA_SUCCESS);
	zassert_mem_equal(exported, test_okm, sizeof(test_okm));

	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	psa_reset_key_attributes(&attributes);
}

/**
 * @brief Check that two local key pairs agree on the same shared secret, raw and through HKDF.
 *
 * @param family Curve family.
 * @param bits Size of the curve.
 */
static void test_both_sides_agree(psa_ecc_family_t family, size_t bits)
{
	tessera_crypto_key_derivation_operation_t operations[2] = {
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT,
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT};
	psa_key_id_t keys[2];
	uint8_t public_keys[2][PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	size_t public_key_lengths[2] = {0U, 0U};
	uint8_t secrets[2][PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE];
	size_t secret_lengths[2] = {0U, 0U};
	uint8_t derived[2][32];

	for (size_t side = 0U; side < 2U; side++) {
		keys[side] = test_generate_ecdh_key(family, bits);
		zassert_equal(tessera_crypto_export_public_key(keys[side], public_keys[side],
							       sizeof(public_keys[side]),
							       &public_key_lengths[side]),
			      PSA_SUCCESS);
	}

	for (size_t side = 0U; side < 2U; side++) {
		const size_t peer = 1U - side;

		zassert_equal(tessera_crypto_raw_key_agreement(
				      PSA_ALG_ECDH, keys[side], public_keys[peer],
				      public_key_lengths[peer], secrets[side],
				      sizeof(secrets[side]), &secret_lengths[side]),
			      PSA_SUCCESS);
		zassert_equal(
			tessera_crypto_key_derivation_setup(&operations[side], TEST_ECDH_HKDF),
			PSA_SUCCESS);
		zassert_equal(tessera_crypto_key_derivation_input_bytes(
				      &operations[side], PSA_KEY_DERIVATION_INPUT_SALT, test_salt,
				      sizeof(test_salt)),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_key_derivation_key_agreement(
				      &operations[side], PSA_KEY_DERIVATION_INPUT_SECRET,
				      keys[side], public_keys[peer], public_key_lengths[peer]),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_key_derivation_input_bytes(
				      &operations[side], PSA_KEY_DERIVATION_INPUT_INFO, test_info,
				      sizeof(test_info)),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_key_derivation_output_bytes(
				      &operations[side], derived[side], sizeof(derived[side])),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_key_derivation_abort(&operations[side]), PSA_SUCCESS);
	}

	zassert_equal(secret_lengths[0], PSA_BITS_TO_BYTES(bits));
	zassert_equal(secret_lengths[1], secret_lengths[0]);
	zassert_mem_equal(secrets[0], secrets[1], secret_lengths[0]);
	zassert_mem_equal(derived[0], derived[1], sizeof(derived[0]));

	for (size_t side = 0U; side < 2U; side++) {
		zassert_equal(tessera_crypto_destroy_key(keys[side]), PSA_SUCCESS);
	}
}

/** @verifies SW-06 */
ZTEST(crypto_interface_derivation, test_key_agreement_takes_local_private_keys_only)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	uint8_t peer_key[65] = {0x04};
	uint8_t secret[32];
	size_t length = 0U;

	test_both_sides_agree(PSA_ECC_FAMILY_SECP_R1, 256U);
	test_both_sides_agree(PSA_ECC_FAMILY_MONTGOMERY, 255U);

	/* The private keys of the secure element take no key agreement. */
	zassert_equal(tessera_crypto_raw_key_agreement(PSA_ALG_ECDH, TESSERA_CRYPTO_KEY_ID_DEVICE,
						       peer_key, sizeof(peer_key), secret,
						       sizeof(secret), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_raw_key_agreement(
			      PSA_ALG_ECDH, TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U), peer_key,
			      sizeof(peer_key), secret, sizeof(secret), &length),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_ECDH_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_key_agreement(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET,
			      TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U), peer_key, sizeof(peer_key)),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	zassert_equal(crypto_module_derive_key_fake.call_count, 0U);
	zassert_equal(crypto_module_get_symmetric_key_fake.call_count, 0U);
}
