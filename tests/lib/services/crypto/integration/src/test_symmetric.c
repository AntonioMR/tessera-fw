/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service against the STSAFE-A120 emulator: configuration of the
 * secure element, and the keys of the symmetric key slots through the cryptographic interface.
 * Each result of the secure element is compared with the local PSA engine and the same key.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120_emulator.h>

#include "crypto_test.h"

/** Slots of the tests. */
#define TEST_SLOT        0U
#define TEST_SECOND_SLOT 15U

/** Keys of the slots of the tests. */
#define TEST_KEY        TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TEST_SLOT)
#define TEST_SECOND_KEY TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TEST_SECOND_SLOT)

/** Zones that the configuration restricts to the host session. */
static const uint8_t test_restricted_zones[] = {1U, 2U, 3U, 4U, 9U, 10U, 11U};

/** Key material: AES-128, AES-256 or a generic secret from its start. */
static const uint8_t test_key_material[32] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
					      0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
					      0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
					      0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};

/** Message of the tests: three blocks. */
static const uint8_t test_message[48] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d,
					 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57,
					 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
					 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
					 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef};

/** Nonce of the authenticated encryptions: 13 bytes for CCM, the first 12 for GCM. */
static const uint8_t test_nonce[13] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
				       0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac};

/** Additional data of the authenticated encryptions. */
static const uint8_t test_additional_data[] = {'b', 'a', 'd', 'g', 'e'};

/**
 * @brief Attributes of a key, of a symmetric key slot or local.
 *
 * @param key Identifier of a key of a symmetric key slot, or PSA_KEY_ID_NULL for a local key.
 * @param type Key type.
 * @param alg Algorithm.
 * @param usage Usages.
 *
 * @return Attributes, the bits taken from the key material.
 */
static psa_key_attributes_t test_attributes(psa_key_id_t key, psa_key_type_t type,
					    psa_algorithm_t alg, psa_key_usage_t usage)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	if (key != PSA_KEY_ID_NULL) {
		psa_set_key_id(&attributes, key);
		psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	}
	psa_set_key_type(&attributes, type);
	psa_set_key_algorithm(&attributes, alg);
	psa_set_key_usage_flags(&attributes, usage);

	return attributes;
}

/**
 * @brief Import the key material into a symmetric key slot, and the same key as a local key.
 *
 * @param key Identifier of the key of the slot.
 * @param type Key type.
 * @param length Length of the key material.
 * @param alg Algorithm.
 * @param usage Usages of the key of the slot.
 *
 * @return The local key, with every usage of its algorithm.
 */
static psa_key_id_t test_import_both(psa_key_id_t key, psa_key_type_t type, size_t length,
				     psa_algorithm_t alg, psa_key_usage_t usage)
{
	const psa_key_attributes_t slot_attributes = test_attributes(key, type, alg, usage);
	const psa_key_attributes_t local_attributes =
		test_attributes(PSA_KEY_ID_NULL, type, alg,
				PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT |
					PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_key_id_t imported = PSA_KEY_ID_NULL;
	psa_key_id_t local = PSA_KEY_ID_NULL;

	zassert_equal(
		tessera_crypto_import_key(&slot_attributes, test_key_material, length, &imported),
		PSA_SUCCESS);
	zassert_equal(imported, key);
	zassert_equal(
		tessera_crypto_import_key(&local_attributes, test_key_material, length, &local),
		PSA_SUCCESS);

	return local;
}

/**
 * @brief Pair the unit and configure its secure element.
 */
static void test_configure_unit(void)
{
	crypto_test_prepare_paired_unit();
	zassert_equal(tessera_crypto_configure_secure_element(), PSA_SUCCESS);
}

/**
 * @brief Number of command frames sent to the secure element since the reset.
 *
 * @return Command frames.
 */
static unsigned int test_commands(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(crypto_test_emulator, &statistics);

	return statistics.commands;
}

/**
 * @brief Encrypt and decrypt with CCM or GCM in a symmetric key slot, and compare with the local
 * key.
 *
 * @param alg PSA_ALG_CCM or PSA_ALG_GCM.
 * @param nonce_length Nonce length of the algorithm.
 */
static void test_aead_round_trip(psa_algorithm_t alg, size_t nonce_length)
{
	uint8_t expected[sizeof(test_message) + 16U];
	uint8_t sealed[sizeof(test_message) + 16U];
	uint8_t opened[sizeof(test_message)];
	size_t expected_length = 0;
	size_t length = 0;
	psa_key_id_t local;

	test_configure_unit();
	local = test_import_both(TEST_KEY, PSA_KEY_TYPE_AES, 16U, alg,
				 PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	zassert_equal(tessera_crypto_aead_encrypt(
			      local, alg, test_nonce, nonce_length, test_additional_data,
			      sizeof(test_additional_data), test_message, sizeof(test_message),
			      expected, sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	(void)tessera_crypto_destroy_key(local);

	zassert_equal(tessera_crypto_aead_encrypt(
			      TEST_KEY, alg, test_nonce, nonce_length, test_additional_data,
			      sizeof(test_additional_data), test_message, sizeof(test_message),
			      sealed, sizeof(sealed), &length),
		      PSA_SUCCESS);
	zassert_equal(length, expected_length);
	zassert_mem_equal(sealed, expected, expected_length);

	zassert_equal(tessera_crypto_aead_decrypt(TEST_KEY, alg, test_nonce, nonce_length,
						  test_additional_data,
						  sizeof(test_additional_data), sealed, length,
						  opened, sizeof(opened), &length),
		      PSA_SUCCESS);
	zassert_equal(length, sizeof(test_message));
	zassert_mem_equal(opened, test_message, sizeof(test_message));

	/* A wrong tag: refused, nothing returned. */
	sealed[expected_length - 1U] ^= 0x01U;
	memset(opened, 0x5a, sizeof(opened));
	zassert_equal(tessera_crypto_aead_decrypt(TEST_KEY, alg, test_nonce, nonce_length,
						  test_additional_data,
						  sizeof(test_additional_data), sealed,
						  expected_length, opened, sizeof(opened), &length),
		      PSA_ERROR_INVALID_SIGNATURE);
	for (size_t index = 0; index < sizeof(opened); index++) {
		zassert_equal(opened[index], 0x5a, "plaintext of a wrong tag");
	}
}

ZTEST_SUITE(crypto_symmetric, NULL, crypto_test_start_module, crypto_test_reset, NULL, NULL);

/** @verifies FR-05, SW-09 */
ZTEST(crypto_symmetric, test_configuration_opens_the_slots_and_protects_the_zones)
{
	struct stsafe_a120_emulator_zone_access_rights rights;
	struct stsafe_a120_emulator_symmetric_key_slot slot;
	unsigned int commands;

	test_configure_unit();

	for (uint8_t index = 0; index < STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT; index++) {
		zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(crypto_test_emulator, index,
								       &slot));
		zassert_false(slot.present);
	}
	for (size_t index = 0; index < ARRAY_SIZE(test_restricted_zones); index++) {
		zassert_ok(stsafe_a120_emulator_get_zone_access(
			crypto_test_emulator, test_restricted_zones[index], &rights));
		zassert_equal(rights.update, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST, "zone %u",
			      test_restricted_zones[index]);
		zassert_false(rights.update_change_right, "zone %u", test_restricted_zones[index]);
		zassert_equal(rights.read, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, "zone %u",
			      test_restricted_zones[index]);
	}

	/* Counter zones are left alone. */
	zassert_ok(stsafe_a120_emulator_get_zone_access(
		crypto_test_emulator, STSAFE_A120_EMULATOR_COUNTER_ZONE, &rights));
	zassert_equal(rights.update, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS);

	/* Done again without harm, and without any change. */
	commands = test_commands();
	zassert_equal(tessera_crypto_configure_secure_element(), PSA_SUCCESS);
	zassert_true(test_commands() > commands);

	/* The keys of the private key slots still work: their zones take the host session. */
	{
		psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
		psa_key_id_t key = PSA_KEY_ID_NULL;

		psa_set_key_id(&attributes, TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(2U));
		psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
		psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
		psa_set_key_bits(&attributes, 256U);
		psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
		psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
		zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_SUCCESS);
		zassert_equal(tessera_crypto_destroy_key(key), PSA_SUCCESS);
	}
}

/** @verifies FR-05, SW-09 */
ZTEST(crypto_symmetric, test_unit_that_is_not_paired_is_not_configured)
{
	struct stsafe_a120_emulator_zone_access_rights rights;
	const psa_key_attributes_t attributes = test_attributes(
		TEST_KEY, PSA_KEY_TYPE_AES, PSA_ALG_ECB_NO_PADDING, PSA_KEY_USAGE_ENCRYPT);
	psa_key_id_t key = PSA_KEY_ID_NULL;

	/* No host keys in the unit, then none in the secure element. */
	zassert_equal(tessera_crypto_configure_secure_element(), PSA_ERROR_DOES_NOT_EXIST);
	crypto_test_provision_unit(crypto_test_unit_host_keys);
	zassert_equal(tessera_crypto_configure_secure_element(), PSA_ERROR_DOES_NOT_EXIST);

	zassert_ok(stsafe_a120_emulator_get_zone_access(crypto_test_emulator, 1U, &rights));
	zassert_equal(rights.update, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS);
	zassert_true(rights.update_change_right);

	/* Not configured: the slots take no key. */
	zassert_equal(tessera_crypto_import_key(&attributes, test_key_material, 16U, &key),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(key, PSA_KEY_ID_NULL);
}

/** @verifies FR-04, FR-05, SW-09 */
ZTEST(crypto_symmetric, test_ecb_key_lives_in_its_slot)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t expected[sizeof(test_message)];
	uint8_t output[sizeof(test_message)];
	size_t expected_length = 0;
	size_t length = 0;
	psa_key_id_t local;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	test_configure_unit();
	local = test_import_both(TEST_KEY, PSA_KEY_TYPE_AES, 32U, PSA_ALG_ECB_NO_PADDING,
				 PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	zassert_equal(tessera_crypto_cipher_encrypt(local, PSA_ALG_ECB_NO_PADDING, test_message,
						    sizeof(test_message), expected,
						    sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	(void)tessera_crypto_destroy_key(local);

	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, test_message,
						    sizeof(test_message), output, sizeof(output),
						    &length),
		      PSA_SUCCESS);
	zassert_equal(length, expected_length);
	zassert_mem_equal(output, expected, expected_length);
	zassert_equal(tessera_crypto_cipher_decrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, expected,
						    expected_length, output, sizeof(output),
						    &length),
		      PSA_SUCCESS);
	zassert_mem_equal(output, test_message, sizeof(test_message));

	/* Its attributes; the slot is taken. */
	zassert_equal(tessera_crypto_get_key_attributes(TEST_KEY, &attributes), PSA_SUCCESS);
	zassert_equal(psa_get_key_type(&attributes), PSA_KEY_TYPE_AES);
	zassert_equal(psa_get_key_bits(&attributes), 256U);
	zassert_equal(psa_get_key_algorithm(&attributes), PSA_ALG_ECB_NO_PADDING);
	zassert_equal(psa_get_key_usage_flags(&attributes),
		      PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	attributes = test_attributes(TEST_KEY, PSA_KEY_TYPE_AES, PSA_ALG_ECB_NO_PADDING,
				     PSA_KEY_USAGE_ENCRYPT);
	zassert_equal(tessera_crypto_import_key(&attributes, test_key_material, 16U, &key),
		      PSA_ERROR_ALREADY_EXISTS);

	/* Destroyed: the slot is free, the key gone. */
	zassert_equal(tessera_crypto_destroy_key(TEST_KEY), PSA_SUCCESS);
	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, test_message,
						    16U, output, sizeof(output), &length),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_destroy_key(TEST_KEY), PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_get_key_attributes(TEST_KEY, &attributes),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_import_key(&attributes, test_key_material, 16U, &key),
		      PSA_SUCCESS);
}

/** @verifies FR-04, SW-09 */
ZTEST(crypto_symmetric, test_ccm_key_matches_the_local_engine)
{
	test_aead_round_trip(PSA_ALG_CCM, 13U);
}

/** @verifies FR-04, SW-09 */
ZTEST(crypto_symmetric, test_gcm_key_matches_the_local_engine)
{
	test_aead_round_trip(PSA_ALG_GCM, 12U);
}

/** @verifies FR-04, SW-09 */
ZTEST(crypto_symmetric, test_cmac_and_hmac_keys_match_the_local_engine)
{
	const psa_algorithm_t hmac = PSA_ALG_HMAC(PSA_ALG_SHA_256);
	uint8_t expected[32];
	uint8_t mac[32];
	size_t expected_length = 0;
	size_t length = 0;
	psa_key_id_t local;

	test_configure_unit();

	local = test_import_both(TEST_KEY, PSA_KEY_TYPE_AES, 16U, PSA_ALG_CMAC,
				 PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
	zassert_equal(tessera_crypto_mac_compute(local, PSA_ALG_CMAC, test_message,
						 sizeof(test_message), expected, sizeof(expected),
						 &expected_length),
		      PSA_SUCCESS);
	(void)tessera_crypto_destroy_key(local);
	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_CMAC, test_message,
						 sizeof(test_message), mac, sizeof(mac), &length),
		      PSA_SUCCESS);
	zassert_equal(length, expected_length);
	zassert_mem_equal(mac, expected, expected_length);
	zassert_equal(tessera_crypto_mac_verify(TEST_KEY, PSA_ALG_CMAC, test_message,
						sizeof(test_message), mac, length),
		      PSA_SUCCESS);
	mac[0] ^= 0x01U;
	zassert_equal(tessera_crypto_mac_verify(TEST_KEY, PSA_ALG_CMAC, test_message,
						sizeof(test_message), mac, length),
		      PSA_ERROR_INVALID_SIGNATURE);

	local = test_import_both(TEST_SECOND_KEY, PSA_KEY_TYPE_HMAC, 20U, hmac,
				 PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
	zassert_equal(tessera_crypto_mac_compute(local, hmac, test_message, sizeof(test_message),
						 expected, sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	(void)tessera_crypto_destroy_key(local);
	zassert_equal(tessera_crypto_mac_compute(TEST_SECOND_KEY, hmac, test_message,
						 sizeof(test_message), mac, sizeof(mac), &length),
		      PSA_SUCCESS);
	zassert_equal(length, expected_length);
	zassert_mem_equal(mac, expected, expected_length);
	zassert_equal(tessera_crypto_mac_verify(TEST_SECOND_KEY, hmac, test_message,
						sizeof(test_message), mac, length),
		      PSA_SUCCESS);
}

/** @verifies FR-05, SW-09 */
ZTEST(crypto_symmetric, test_hkdf_secret_is_kept_with_its_attributes)
{
	const psa_key_attributes_t attributes =
		test_attributes(TEST_SECOND_KEY, PSA_KEY_TYPE_DERIVE, PSA_ALG_HKDF(PSA_ALG_SHA_256),
				PSA_KEY_USAGE_DERIVE);
	psa_key_attributes_t read = PSA_KEY_ATTRIBUTES_INIT;
	struct stsafe_a120_emulator_symmetric_key_slot slot;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	test_configure_unit();
	zassert_equal(tessera_crypto_import_key(&attributes, test_key_material, 24U, &key),
		      PSA_SUCCESS);

	/* In the secure element: a generic secret whose derived keys may leave it. */
	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(crypto_test_emulator,
							       TEST_SECOND_SLOT, &slot));
	zassert_equal(slot.mode, STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF);
	zassert_true(slot.derived_key_to_host);
	zassert_equal(slot.key_length, 24U);
	zassert_mem_equal(slot.key, test_key_material, 24U);

	zassert_equal(tessera_crypto_get_key_attributes(key, &read), PSA_SUCCESS);
	zassert_equal(psa_get_key_type(&read), PSA_KEY_TYPE_DERIVE);
	zassert_equal(psa_get_key_bits(&read), 192U);
	zassert_equal(psa_get_key_algorithm(&read), PSA_ALG_HKDF(PSA_ALG_SHA_256));
	zassert_equal(psa_get_key_usage_flags(&read), PSA_KEY_USAGE_DERIVE);
}

/** @verifies FR-04, SW-09 */
ZTEST(crypto_symmetric, test_key_serves_its_algorithm_and_usages_only)
{
	uint8_t output[sizeof(test_message) + 16U];
	size_t length = 0;
	psa_key_id_t local;
	unsigned int commands;

	test_configure_unit();
	local = test_import_both(TEST_KEY, PSA_KEY_TYPE_AES, 16U, PSA_ALG_GCM,
				 PSA_KEY_USAGE_ENCRYPT);
	(void)tessera_crypto_destroy_key(local);

	/* The table is known after the import: refusals cost no command. */
	commands = test_commands();
	zassert_equal(tessera_crypto_aead_decrypt(TEST_KEY, PSA_ALG_GCM, test_nonce, 12U, NULL, 0,
						  output, 32U, output, sizeof(output), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_aead_encrypt(TEST_KEY, PSA_ALG_CCM, test_nonce, 13U, NULL, 0,
						  test_message, 16U, output, sizeof(output),
						  &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, test_message,
						    16U, output, sizeof(output), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_mac_compute(TEST_KEY, PSA_ALG_CMAC, test_message, 16U, output,
						 sizeof(output), &length),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_cipher_encrypt(TEST_SECOND_KEY, PSA_ALG_ECB_NO_PADDING,
						    test_message, 16U, output, sizeof(output),
						    &length),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(test_commands(), commands);

	/* Its own algorithm and usage: one command. */
	zassert_equal(tessera_crypto_aead_encrypt(TEST_KEY, PSA_ALG_GCM, test_nonce, 12U, NULL, 0,
						  test_message, 16U, output, sizeof(output),
						  &length),
		      PSA_SUCCESS);
	zassert_equal(test_commands(), commands + 1U);
}

/** @verifies SW-09 */
ZTEST(crypto_symmetric, test_table_is_read_again_after_a_stop)
{
	struct stsafe_a120_emulator_symmetric_key_slot slot;
	uint8_t output[16];
	size_t length = 0;
	psa_key_id_t local;

	test_configure_unit();
	local = test_import_both(TEST_KEY, PSA_KEY_TYPE_AES, 16U, PSA_ALG_ECB_NO_PADDING,
				 PSA_KEY_USAGE_ENCRYPT);
	(void)tessera_crypto_destroy_key(local);

	/* The key changes while the service is stopped: an erase by other means. */
	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_ERROR);
	zassert_true(crypto_test_wait_for_quiesced(true));
	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(crypto_test_emulator, TEST_SLOT,
							       &slot));
	zassert_true(slot.present);
	zassert_equal(tessera_crypto_destroy_key(TEST_KEY), PSA_ERROR_BAD_STATE);
	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_true(crypto_test_wait_for_quiesced(false));
	stsafe_a120_emulator_reset(crypto_test_emulator);
	crypto_test_prepare_paired_unit();

	zassert_equal(tessera_crypto_cipher_encrypt(TEST_KEY, PSA_ALG_ECB_NO_PADDING, test_message,
						    16U, output, sizeof(output), &length),
		      PSA_ERROR_INVALID_HANDLE);
}
