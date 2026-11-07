/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the crypto service: multi-part operations of the cryptographic interface, on
 * local keys. Each result is compared with the one-shot function of the PSA engine; the data are
 * longer than one frame of the secure element.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

/** Length of the messages of the tests: more than one frame of the secure element. */
#define TEST_MESSAGE_LENGTH 2048U

/** Lengths of the pieces in which the tests give a message: uneven, the last one the rest. */
static const size_t test_pieces[] = {1U, 63U, 700U, 17U};

/** Message of the tests. */
static uint8_t test_message[TEST_MESSAGE_LENGTH];

/** Additional data of the authenticated encryptions. */
static uint8_t test_additional_data[100];

/** Key material: AES-128, or an HMAC key. */
static const uint8_t test_key_material[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
					      0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};

/** Nonce of the authenticated encryptions: 12 bytes for GCM, 13 for CCM. */
static const uint8_t test_nonce[13] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
				       0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac};

/** Outputs of the tests. */
static uint8_t test_expected[TEST_MESSAGE_LENGTH + 32U];
static uint8_t test_output[TEST_MESSAGE_LENGTH + 32U];

/**
 * @brief Import a volatile local key with every usage of its algorithm.
 *
 * @param type Key type.
 * @param alg Algorithm.
 *
 * @return The key.
 */
static psa_key_id_t test_import(psa_key_type_t type, psa_algorithm_t alg)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	psa_set_key_type(&attributes, type);
	psa_set_key_algorithm(&attributes, alg);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT |
						     PSA_KEY_USAGE_SIGN_MESSAGE |
						     PSA_KEY_USAGE_VERIFY_MESSAGE);
	zassert_equal(tessera_crypto_import_key(&attributes, test_key_material,
						sizeof(test_key_material), &key),
		      PSA_SUCCESS);

	return key;
}

/**
 * @brief Length of a piece of the message: the next of test_pieces, or the rest.
 *
 * @param index Number of the piece.
 * @param left Bytes left in the message.
 *
 * @return Length of the piece.
 */
static size_t test_piece_length(size_t index, size_t left)
{
	return (index < ARRAY_SIZE(test_pieces)) ? MIN(test_pieces[index], left) : left;
}

/**
 * @brief Suite setup: initialise the PSA engine and the message.
 *
 * @return NULL: no fixture.
 */
static void *crypto_interface_multipart_setup(void)
{
	zassert_equal(tessera_crypto_init(), PSA_SUCCESS);
	for (size_t index = 0; index < sizeof(test_message); index++) {
		test_message[index] = (uint8_t)((index * 31U) ^ (index >> 8));
	}
	for (size_t index = 0; index < sizeof(test_additional_data); index++) {
		test_additional_data[index] = (uint8_t)(0xa5U ^ index);
	}

	return NULL;
}

ZTEST_SUITE(crypto_interface_multipart, NULL, crypto_interface_multipart_setup, NULL, NULL, NULL);

/** @verifies SW-06 */
ZTEST(crypto_interface_multipart, test_hash_in_pieces_is_the_one_shot_hash)
{
	tessera_crypto_hash_operation_t operation = TESSERA_CRYPTO_HASH_OPERATION_INIT;
	tessera_crypto_hash_operation_t copy = TESSERA_CRYPTO_HASH_OPERATION_INIT;
	uint8_t expected[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	uint8_t hash[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	size_t length = 0;
	size_t offset = 0;

	zassert_equal(psa_hash_compute(PSA_ALG_SHA_256, test_message, sizeof(test_message),
				       expected, sizeof(expected), &length),
		      PSA_SUCCESS);

	zassert_equal(tessera_crypto_hash_setup(&operation, PSA_ALG_SHA_256), PSA_SUCCESS);
	for (size_t index = 0; offset < sizeof(test_message); index++) {
		const size_t piece = test_piece_length(index, sizeof(test_message) - offset);

		zassert_equal(tessera_crypto_hash_update(&operation, &test_message[offset], piece),
			      PSA_SUCCESS);
		offset += piece;
		if (index == 1U) {
			/* A copy taken in the middle goes on alone. */
			zassert_equal(tessera_crypto_hash_clone(&operation, &copy), PSA_SUCCESS);
		}
	}
	zassert_equal(tessera_crypto_hash_finish(&operation, hash, sizeof(hash), &length),
		      PSA_SUCCESS);
	zassert_equal(length, sizeof(expected));
	zassert_mem_equal(hash, expected, sizeof(expected));

	zassert_equal(tessera_crypto_hash_update(&copy, &test_message[64], offset - 64U),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_hash_verify(&copy, expected, sizeof(expected)), PSA_SUCCESS);

	/* Another message does not verify. */
	zassert_equal(tessera_crypto_hash_setup(&operation, PSA_ALG_SHA_256), PSA_SUCCESS);
	zassert_equal(tessera_crypto_hash_update(&operation, test_message, 10U), PSA_SUCCESS);
	zassert_equal(tessera_crypto_hash_verify(&operation, expected, sizeof(expected)),
		      PSA_ERROR_INVALID_SIGNATURE);
	zassert_equal(tessera_crypto_hash_abort(&operation), PSA_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_multipart, test_cipher_in_pieces_is_the_one_shot_cipher)
{
	tessera_crypto_cipher_operation_t operation = TESSERA_CRYPTO_CIPHER_OPERATION_INIT;
	const psa_algorithm_t alg = PSA_ALG_CBC_PKCS7;
	const psa_key_id_t key = test_import(PSA_KEY_TYPE_AES, alg);
	uint8_t iv[PSA_BLOCK_CIPHER_BLOCK_LENGTH(PSA_KEY_TYPE_AES)];
	size_t iv_length = 0;
	size_t length = 0;
	size_t total = 0;
	size_t offset = 0;
	size_t expected_length = 0;

	/* Encryption in pieces, under a random initial value. */
	zassert_equal(tessera_crypto_cipher_encrypt_setup(&operation, key, alg), PSA_SUCCESS);
	zassert_equal(tessera_crypto_cipher_generate_iv(&operation, iv, sizeof(iv), &iv_length),
		      PSA_SUCCESS);
	for (size_t index = 0; offset < sizeof(test_message); index++) {
		const size_t piece = test_piece_length(index, sizeof(test_message) - offset);

		zassert_equal(tessera_crypto_cipher_update(&operation, &test_message[offset], piece,
							   &test_output[iv_length + total],
							   sizeof(test_output) - iv_length - total,
							   &length),
			      PSA_SUCCESS);
		offset += piece;
		total += length;
	}
	zassert_equal(tessera_crypto_cipher_finish(&operation, &test_output[iv_length + total],
						   sizeof(test_output) - iv_length - total,
						   &length),
		      PSA_SUCCESS);
	total += length;
	zassert_equal(total, sizeof(test_message) + 16U, "padding of a full block");

	/* The one-shot decryption of the initial value and the ciphertext gives the message. */
	memcpy(test_output, iv, iv_length);
	zassert_equal(tessera_crypto_cipher_decrypt(key, alg, test_output, iv_length + total,
						    test_expected, sizeof(test_expected),
						    &expected_length),
		      PSA_SUCCESS);
	zassert_equal(expected_length, sizeof(test_message));
	zassert_mem_equal(test_expected, test_message, sizeof(test_message));

	/* Decryption in pieces, with the initial value set. */
	zassert_equal(tessera_crypto_cipher_decrypt_setup(&operation, key, alg), PSA_SUCCESS);
	zassert_equal(tessera_crypto_cipher_set_iv(&operation, iv, iv_length), PSA_SUCCESS);
	zassert_equal(tessera_crypto_cipher_update(&operation, &test_output[iv_length], total,
						   test_expected, sizeof(test_expected), &length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_cipher_finish(&operation, &test_expected[length],
						   sizeof(test_expected) - length,
						   &expected_length),
		      PSA_SUCCESS);
	zassert_equal(length + expected_length, sizeof(test_message));
	zassert_mem_equal(test_expected, test_message, sizeof(test_message));

	zassert_equal(tessera_crypto_cipher_abort(&operation), PSA_SUCCESS);
	(void)tessera_crypto_destroy_key(key);
}

/**
 * @brief Encrypt the test message in pieces with an AEAD algorithm and compare with the one-shot
 * encryption, then decrypt it in pieces, with the right tag and a wrong one.
 *
 * @param alg AEAD algorithm.
 * @param nonce_length Length of the nonce.
 * @param lengths Declare the lengths first (CCM needs them).
 */
static void test_aead_in_pieces(psa_algorithm_t alg, size_t nonce_length, bool lengths)
{
	tessera_crypto_aead_operation_t operation = TESSERA_CRYPTO_AEAD_OPERATION_INIT;
	const psa_key_id_t key = test_import(PSA_KEY_TYPE_AES, alg);
	uint8_t tag[16];
	size_t expected_length = 0;
	size_t tag_length = 0;
	size_t length = 0;
	size_t total = 0;
	size_t offset = 0;

	zassert_equal(tessera_crypto_aead_encrypt(
			      key, alg, test_nonce, nonce_length, test_additional_data,
			      sizeof(test_additional_data), test_message, sizeof(test_message),
			      test_expected, sizeof(test_expected), &expected_length),
		      PSA_SUCCESS);

	zassert_equal(tessera_crypto_aead_encrypt_setup(&operation, key, alg), PSA_SUCCESS);
	if (lengths) {
		zassert_equal(tessera_crypto_aead_set_lengths(&operation,
							      sizeof(test_additional_data),
							      sizeof(test_message)),
			      PSA_SUCCESS);
	}
	zassert_equal(tessera_crypto_aead_set_nonce(&operation, test_nonce, nonce_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_aead_update_ad(&operation, test_additional_data, 40U),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_aead_update_ad(&operation, &test_additional_data[40],
						    sizeof(test_additional_data) - 40U),
		      PSA_SUCCESS);
	for (size_t index = 0; offset < sizeof(test_message); index++) {
		const size_t piece = test_piece_length(index, sizeof(test_message) - offset);

		zassert_equal(tessera_crypto_aead_update(&operation, &test_message[offset], piece,
							 &test_output[total],
							 sizeof(test_output) - total, &length),
			      PSA_SUCCESS);
		offset += piece;
		total += length;
	}
	zassert_equal(tessera_crypto_aead_finish(&operation, &test_output[total],
						 sizeof(test_output) - total, &length, tag,
						 sizeof(tag), &tag_length),
		      PSA_SUCCESS);
	total += length;
	zassert_equal(total + tag_length, expected_length);
	zassert_mem_equal(test_output, test_expected, total);
	zassert_mem_equal(tag, &test_expected[total], tag_length);

	/* Decryption in pieces: authentic, then a wrong tag. */
	for (int attempt = 0; attempt < 2; attempt++) {
		size_t opened = 0;

		zassert_equal(tessera_crypto_aead_decrypt_setup(&operation, key, alg), PSA_SUCCESS);
		if (lengths) {
			zassert_equal(tessera_crypto_aead_set_lengths(&operation,
								      sizeof(test_additional_data),
								      sizeof(test_message)),
				      PSA_SUCCESS);
		}
		zassert_equal(tessera_crypto_aead_set_nonce(&operation, test_nonce, nonce_length),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_aead_update_ad(&operation, test_additional_data,
							    sizeof(test_additional_data)),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_aead_update(&operation, test_expected, total,
							 test_output, sizeof(test_output), &opened),
			      PSA_SUCCESS);
		tag[0] ^= (attempt == 0) ? 0x00U : 0x01U;
		if (attempt == 0) {
			zassert_equal(tessera_crypto_aead_verify(&operation, &test_output[opened],
								 sizeof(test_output) - opened,
								 &length, tag, tag_length),
				      PSA_SUCCESS);
			zassert_equal(opened + length, sizeof(test_message));
			zassert_mem_equal(test_output, test_message, sizeof(test_message));
		} else {
			zassert_equal(tessera_crypto_aead_verify(&operation, &test_output[opened],
								 sizeof(test_output) - opened,
								 &length, tag, tag_length),
				      PSA_ERROR_INVALID_SIGNATURE);
		}
		zassert_equal(tessera_crypto_aead_abort(&operation), PSA_SUCCESS);
	}

	(void)tessera_crypto_destroy_key(key);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_multipart, test_gcm_in_pieces_is_the_one_shot_gcm)
{
	test_aead_in_pieces(PSA_ALG_GCM, 12U, false);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_multipart, test_ccm_in_pieces_is_the_one_shot_ccm)
{
	test_aead_in_pieces(PSA_ALG_CCM, 13U, true);
}

/** @verifies SW-06 */
ZTEST(crypto_interface_multipart, test_mac_in_pieces_is_the_one_shot_mac)
{
	static const psa_key_type_t types[] = {PSA_KEY_TYPE_AES, PSA_KEY_TYPE_HMAC};
	static const psa_algorithm_t algorithms[] = {PSA_ALG_CMAC, PSA_ALG_HMAC(PSA_ALG_SHA_256)};

	for (size_t index = 0; index < ARRAY_SIZE(algorithms); index++) {
		tessera_crypto_mac_operation_t operation = TESSERA_CRYPTO_MAC_OPERATION_INIT;
		const psa_key_id_t key = test_import(types[index], algorithms[index]);
		uint8_t expected[PSA_MAC_MAX_SIZE];
		uint8_t mac[PSA_MAC_MAX_SIZE];
		size_t expected_length = 0;
		size_t length = 0;

		zassert_equal(tessera_crypto_mac_compute(key, algorithms[index], test_message,
							 sizeof(test_message), expected,
							 sizeof(expected), &expected_length),
			      PSA_SUCCESS);

		zassert_equal(tessera_crypto_mac_sign_setup(&operation, key, algorithms[index]),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_mac_update(&operation, test_message, 1000U),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_mac_update(&operation, &test_message[1000],
							sizeof(test_message) - 1000U),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_mac_sign_finish(&operation, mac, sizeof(mac), &length),
			      PSA_SUCCESS);
		zassert_equal(length, expected_length, "algorithm %zu", index);
		zassert_mem_equal(mac, expected, length);

		zassert_equal(tessera_crypto_mac_verify_setup(&operation, key, algorithms[index]),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_mac_update(&operation, test_message,
							sizeof(test_message) - 1U),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_mac_verify_finish(&operation, mac, length),
			      PSA_ERROR_INVALID_SIGNATURE, "algorithm %zu", index);
		zassert_equal(tessera_crypto_mac_abort(&operation), PSA_SUCCESS);

		(void)tessera_crypto_destroy_key(key);
	}
}

/** @verifies SW-06 */
ZTEST(crypto_interface_multipart, test_keys_of_the_secure_element_take_no_multipart_operation)
{
	static const psa_key_id_t keys[] = {
		TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U),
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(4U),
		TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0U),
	};

	for (size_t index = 0; index < ARRAY_SIZE(keys); index++) {
		tessera_crypto_cipher_operation_t cipher = TESSERA_CRYPTO_CIPHER_OPERATION_INIT;
		tessera_crypto_aead_operation_t aead = TESSERA_CRYPTO_AEAD_OPERATION_INIT;
		tessera_crypto_mac_operation_t mac = TESSERA_CRYPTO_MAC_OPERATION_INIT;

		zassert_equal(tessera_crypto_cipher_encrypt_setup(&cipher, keys[index],
								  PSA_ALG_ECB_NO_PADDING),
			      PSA_ERROR_NOT_SUPPORTED);
		zassert_equal(tessera_crypto_cipher_decrypt_setup(&cipher, keys[index],
								  PSA_ALG_ECB_NO_PADDING),
			      PSA_ERROR_NOT_SUPPORTED);
		zassert_equal(tessera_crypto_aead_encrypt_setup(&aead, keys[index], PSA_ALG_GCM),
			      PSA_ERROR_NOT_SUPPORTED);
		zassert_equal(tessera_crypto_aead_decrypt_setup(&aead, keys[index], PSA_ALG_GCM),
			      PSA_ERROR_NOT_SUPPORTED);
		zassert_equal(tessera_crypto_mac_sign_setup(&mac, keys[index], PSA_ALG_CMAC),
			      PSA_ERROR_NOT_SUPPORTED);
		zassert_equal(tessera_crypto_mac_verify_setup(&mac, keys[index], PSA_ALG_CMAC),
			      PSA_ERROR_NOT_SUPPORTED);

		/* The refused operations stay inactive: they can be set up again. */
		zassert_equal(tessera_crypto_cipher_abort(&cipher), PSA_SUCCESS);
		zassert_equal(tessera_crypto_aead_abort(&aead), PSA_SUCCESS);
		zassert_equal(tessera_crypto_mac_abort(&mac), PSA_SUCCESS);
	}
}
