/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 emulator: symmetric key slots. The frames are sent
 * directly, bypassing STSELib; the results are checked against PSA and published test vectors.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include "stsafe_a120_test.h"

/* Sub-command of Encrypt, Decrypt and Verify MAC, and of Generate MAC. */
#define TEST_SUBCOMMAND     0x02U
#define TEST_MAC_SUBCOMMAND 0x03U

/* Slots of the tests. */
#define TEST_SLOT         3U
#define TEST_SECOND_SLOT  15U
#define TEST_MISSING_SLOT STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT

/* CCM nonce, and the GCM nonce of the tests. */
#define TEST_CCM_NONCE_SIZE 13U
#define TEST_GCM_NONCE_SIZE 12U

/* Usages of a cipher key and of a MAC key. */
#define TEST_CIPHER_USAGES                                                                         \
	(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_ENCRYPTION |                                     \
	 STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_DECRYPTION)
#define TEST_MAC_USAGES                                                                            \
	(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_MAC_GENERATION |                                 \
	 STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION)

/* AES-128 key of NIST SP 800-38A, and a 256-bit key. */
static const uint8_t test_aes_128_key[] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
					   0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t test_aes_256_key[] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
					   0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
					   0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
					   0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};

/* Message of the tests: two blocks. */
static const uint8_t test_message[] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
				       0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
				       0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
				       0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51};

/* Additional data of the authenticated encryptions. */
static const uint8_t test_additional_data[] = {'h', 'e', 'a', 'd', 'e', 'r'};

/* RFC 5869 test case 1: input key, salt, information and output key of HKDF-SHA-256. */
static const uint8_t test_hkdf_input_key[22] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
						0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
						0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
static const uint8_t test_hkdf_salt[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
					 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
static const uint8_t test_hkdf_info[] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
					 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
static const uint8_t test_hkdf_output[] = {
	0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
	0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
	0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};

/* Hash algorithm identifier of SHA-256. */
static const uint8_t test_sha256_identifier[] = {0x00, 0x09, 0x60, 0x86, 0x48, 0x01,
						 0x65, 0x03, 0x04, 0x02, 0x01};

/** Last response of the emulator. */
static struct stsafe_a120_test_response test_response;

/** Command data under construction. */
static uint8_t test_data[STSAFE_A120_TEST_FRAME_SIZE_MAX];

/**
 * @brief Check the status of the last response, and that an error response has no data.
 *
 * @param status Expected status.
 */
static void test_assert_status(uint8_t status)
{
	zassert_equal(test_response.status, status, "status 0x%02x instead of 0x%02x",
		      test_response.status, status);
	zassert_true(test_response.crc_is_valid, "wrong CRC");
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		zassert_equal(test_response.length, 0, "data in an error response");
	}
}

/**
 * @brief Send a command and read its response.
 *
 * @param command Command code.
 * @param length Length of the data in test_data.
 */
static void test_send(uint8_t command, size_t length)
{
	zassert_ok(stsafe_a120_test_command(command, test_data, length, &test_response));
}

/**
 * @brief Send Write symmetric key plaintext.
 *
 * @param lock Lock indicator.
 * @param slot Slot number.
 * @param type Key type.
 * @param mode Mode of operation.
 * @param usage Usage bits.
 * @param parameters Parameters of the mode.
 * @param parameters_length Length of the parameters.
 * @param key Key.
 * @param key_length Length of the key.
 */
static void test_write_key(uint8_t lock, uint8_t slot, uint8_t type, uint8_t mode, uint8_t usage,
			   const uint8_t *parameters, size_t parameters_length, const uint8_t *key,
			   size_t key_length)
{
	size_t length = 0;

	test_data[length++] = STSAFE_A120_EMULATOR_EXTENDED_WRITE_SYMMETRIC_KEY_PLAINTEXT;
	test_data[length++] = lock;
	test_data[length++] = slot;
	test_data[length++] = type;
	test_data[length++] = mode;
	test_data[length++] = 0x00;
	test_data[length++] = usage;
	memcpy(&test_data[length], parameters, parameters_length);
	length += parameters_length;
	memcpy(&test_data[length], key, key_length);
	length += key_length;

	test_send(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, length);
}

/**
 * @brief Allow the plaintext method in a slot, then write an erasable AES key in it.
 *
 * @param slot Slot number.
 * @param mode Mode of operation.
 * @param usage Usage bits.
 * @param tag_length Tag length or shortest MAC, for the modes that take one.
 * @param key AES key.
 * @param key_length 16 or 32 bytes.
 */
static void test_provision_aes_key(uint8_t slot, uint8_t mode, uint8_t usage, uint8_t tag_length,
				   const uint8_t *key, size_t key_length)
{
	const uint8_t type = (key_length == sizeof(test_aes_128_key))
				     ? STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128
				     : STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_256;
	const uint8_t parameters[] = {tag_length, 0x00};
	size_t parameters_length;

	switch (mode) {
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM:
		parameters_length = 2U;
		break;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB:
		parameters_length = 0U;
		break;
	default:
		parameters_length = 1U;
		break;
	}

	zassert_ok(stsafe_a120_emulator_set_symmetric_key_provisioning(
		stsafe_a120_test_emulator, slot,
		STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT));
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, slot, type, mode, usage,
		       parameters, parameters_length, key, key_length);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
}

/**
 * @brief Import a volatile PSA key, as a host that shares the key would.
 *
 * @param type Key type.
 * @param key Key.
 * @param key_length Length of the key.
 * @param algorithm Algorithm.
 * @param usage Usage.
 *
 * @return The key.
 */
static psa_key_id_t test_import(psa_key_type_t type, const uint8_t *key, size_t key_length,
				psa_algorithm_t algorithm, psa_key_usage_t usage)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t identifier = PSA_KEY_ID_NULL;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	psa_set_key_type(&attributes, type);
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, algorithm);
	zassert_equal(psa_import_key(&attributes, key, key_length, &identifier), PSA_SUCCESS);
	psa_reset_key_attributes(&attributes);

	return identifier;
}

/**
 * @brief Build the data of a CCM or GCM Encrypt or Decrypt.
 *
 * @param slot Slot number.
 * @param ccm CCM: a nonce of 13 bytes without its length; GCM: a nonce after its length.
 * @param nonce Nonce.
 * @param nonce_length Length of the nonce.
 * @param input Plaintext, or ciphertext followed by the tag.
 * @param message_length Length of the plaintext or ciphertext.
 * @param tag_length Length of the tag after the ciphertext, 0 to encrypt.
 *
 * @return Length of the data.
 */
static size_t test_aead_data(uint8_t slot, bool ccm, const uint8_t *nonce, size_t nonce_length,
			     const uint8_t *input, size_t message_length, size_t tag_length)
{
	size_t length = 0;

	test_data[length++] = TEST_SUBCOMMAND;
	test_data[length++] = slot;
	if (!ccm) {
		sys_put_be16((uint16_t)nonce_length, &test_data[length]);
		length += sizeof(uint16_t);
	}
	memcpy(&test_data[length], nonce, nonce_length);
	length += nonce_length;
	sys_put_be16(sizeof(test_additional_data), &test_data[length]);
	length += sizeof(uint16_t);
	memcpy(&test_data[length], test_additional_data, sizeof(test_additional_data));
	length += sizeof(test_additional_data);
	/* The length of CCM Decrypt counts the tag. */
	sys_put_be16((uint16_t)(message_length + (ccm ? tag_length : 0U)), &test_data[length]);
	length += sizeof(uint16_t);
	memcpy(&test_data[length], input, message_length + tag_length);

	return length + message_length + tag_length;
}

/**
 * @brief Encrypt with CCM or GCM on the emulator and with PSA, compare, then decrypt on the
 * emulator, with the right tag and with a wrong one.
 *
 * @param mode CCM or GCM.
 * @param nonce_length Length of the nonce.
 */
static void test_aead_round_trip(uint8_t mode, size_t nonce_length)
{
	const bool ccm = (mode == STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM);
	const psa_algorithm_t algorithm = ccm ? PSA_ALG_CCM : PSA_ALG_GCM;
	const uint8_t nonce[TEST_CCM_NONCE_SIZE] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
						    0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c};
	uint8_t expected[sizeof(test_message) + 16U];
	uint8_t sealed[sizeof(test_message) + 16U];
	size_t expected_length = 0;
	psa_key_id_t key;

	test_provision_aes_key(TEST_SLOT, mode, TEST_CIPHER_USAGES, 16U, test_aes_128_key,
			       sizeof(test_aes_128_key));
	key = test_import(PSA_KEY_TYPE_AES, test_aes_128_key, sizeof(test_aes_128_key), algorithm,
			  PSA_KEY_USAGE_ENCRYPT);
	zassert_equal(psa_aead_encrypt(key, algorithm, nonce, nonce_length, test_additional_data,
				       sizeof(test_additional_data), test_message,
				       sizeof(test_message), expected, sizeof(expected),
				       &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(key);

	/* Encrypt: ciphertext and tag, then for CCM the counter presence byte. */
	test_send(STSAFE_A120_EMULATOR_COMMAND_ENCRYPT,
		  test_aead_data(TEST_SLOT, ccm, nonce, nonce_length, test_message,
				 sizeof(test_message), 0U));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, expected_length + (ccm ? 1U : 0U));
	zassert_mem_equal(test_response.data, expected, expected_length);
	if (ccm) {
		zassert_equal(test_response.data[expected_length], 0x00, "counter present");
	}

	/* Decrypt: verification result, then the plaintext. */
	memcpy(sealed, expected, expected_length);
	test_send(STSAFE_A120_EMULATOR_COMMAND_DECRYPT,
		  test_aead_data(TEST_SLOT, ccm, nonce, nonce_length, sealed, sizeof(test_message),
				 16U));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, 1U + sizeof(test_message));
	zassert_equal(test_response.data[0], 0x01, "tag refused");
	zassert_mem_equal(&test_response.data[1], test_message, sizeof(test_message));

	/* A wrong tag: refused, no plaintext. */
	sealed[expected_length - 1U] ^= 0x01U;
	test_send(STSAFE_A120_EMULATOR_COMMAND_DECRYPT,
		  test_aead_data(TEST_SLOT, ccm, nonce, nonce_length, sealed, sizeof(test_message),
				 16U));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.data[0], 0x00, "wrong tag accepted");
	for (size_t index = 0; index < sizeof(test_message); index++) {
		zassert_equal(test_response.data[1U + index], 0, "plaintext of a wrong tag");
	}
}

ZTEST(stsafe_a120_emulator_symmetric, test_new_device_has_empty_slots_closed_to_provisioning)
{
	const uint8_t key_description[] = {0x00};

	test_data[0] = STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_TABLE;
	test_send(STSAFE_A120_EMULATOR_COMMAND_QUERY, 1U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, 1U + STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT);
	zassert_equal(test_response.data[0], STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT);
	for (size_t slot = 0; slot < STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT; slot++) {
		zassert_equal(test_response.data[1U + slot], 0x00, "slot %zu not empty", slot);
	}

	/* Every provisioning method forbidden, the change right held. */
	test_data[0] = STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_PROVISIONING;
	test_data[1] = TEST_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_QUERY, 2U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, 3);
	zassert_equal(test_response.data[0],
		      STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_CHANGE_RIGHT);

	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB, TEST_CIPHER_USAGES,
		       key_description, 0, test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);
}

ZTEST(stsafe_a120_emulator_symmetric, test_provisioning_control_fields_change_once)
{
	/* Put attribute: tag, slot, flags with plaintext and the change right, two key bytes. */
	test_data[0] = STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_PROVISIONING;
	test_data[1] = TEST_SLOT;
	test_data[2] = STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT |
		       STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_CHANGE_RIGHT;
	test_data[3] = 0x00;
	test_data[4] = 0x00;
	test_send(STSAFE_A120_EMULATOR_COMMAND_PUT_ATTRIBUTE, 5U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	/* Plaintext allowed; the change right is spent whatever the new flags say. */
	test_data[0] = STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_PROVISIONING;
	test_data[1] = TEST_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_QUERY, 2U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.data[0], STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT);

	test_data[0] = STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_PROVISIONING;
	test_data[1] = TEST_SLOT;
	test_data[2] = 0x00;
	test_send(STSAFE_A120_EMULATOR_COMMAND_PUT_ATTRIBUTE, 5U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	/* The other slots keep theirs; no slot past the table. */
	test_data[0] = STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_PROVISIONING;
	test_data[1] = TEST_SECOND_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_QUERY, 2U);
	zassert_equal(test_response.data[0],
		      STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_CHANGE_RIGHT);
	test_data[1] = TEST_MISSING_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_QUERY, 2U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND);
	test_send(STSAFE_A120_EMULATOR_COMMAND_PUT_ATTRIBUTE, 5U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND);
}

ZTEST(stsafe_a120_emulator_symmetric, test_key_is_written_once_and_described_in_the_table)
{
	const uint8_t gcm_tag[] = {12U};
	struct stsafe_a120_emulator_symmetric_key_slot content;
	size_t offset = 1U;

	test_provision_aes_key(TEST_SLOT, STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB,
			       TEST_CIPHER_USAGES, 0U, test_aes_256_key, sizeof(test_aes_256_key));
	zassert_ok(stsafe_a120_emulator_set_symmetric_key_provisioning(
		stsafe_a120_test_emulator, TEST_SECOND_SLOT,
		STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT));
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_LOCKED, TEST_SECOND_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_GCM,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_ENCRYPTION, gcm_tag,
		       sizeof(gcm_tag), test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(stsafe_a120_test_emulator, TEST_SLOT,
							       &content));
	zassert_true(content.present);
	zassert_equal(content.mode, STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB);
	zassert_equal(content.key_length, sizeof(test_aes_256_key));
	zassert_mem_equal(content.key, test_aes_256_key, sizeof(test_aes_256_key));

	/* A slot that holds a key is not written again. */
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB, TEST_CIPHER_USAGES, gcm_tag, 0,
		       test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	/* Table: the empty slots in one byte, the two keys with their descriptions. */
	test_data[0] = STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_TABLE;
	test_send(STSAFE_A120_EMULATOR_COMMAND_QUERY, 1U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	for (size_t slot = 0; slot < STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT; slot++) {
		if (slot == TEST_SLOT) {
			/* Present and erasable, AES-256, ECB, encryption and decryption. */
			const uint8_t record[] = {0x05, 0x01, 0x02, 0x00, TEST_CIPHER_USAGES};

			zassert_mem_equal(&test_response.data[offset], record, sizeof(record));
			offset += sizeof(record);
		} else if (slot == TEST_SECOND_SLOT) {
			/* Present and locked, AES-128, GCM, encryption, tag of 12 bytes. */
			const uint8_t record[] = {0x03, 0x00, 0x03, 0x00, 0x08, 12U};

			zassert_mem_equal(&test_response.data[offset], record, sizeof(record));
			offset += sizeof(record);
		} else {
			zassert_equal(test_response.data[offset++], 0x00, "slot %zu", slot);
		}
	}
	zassert_equal(test_response.length, offset);
}

ZTEST(stsafe_a120_emulator_symmetric, test_inconsistent_key_descriptions_are_refused)
{
	const uint8_t ccm_odd_tag[] = {13U, 0x00};
	const uint8_t ccm_counter[] = {16U, 0x80};
	const uint8_t hmac_parameters[] = {32U, 20U};
	const uint8_t long_secret[33] = {0};

	for (uint8_t slot = 0; slot < STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT; slot++) {
		zassert_ok(stsafe_a120_emulator_set_symmetric_key_provisioning(
			stsafe_a120_test_emulator, slot,
			STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT));
	}

	/* An AES key for HMAC, a generic secret for ECB. */
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC, TEST_MAC_USAGES,
		       hmac_parameters, sizeof(hmac_parameters), test_aes_128_key,
		       sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_GENERIC_SECRET,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB, TEST_CIPHER_USAGES, NULL, 0,
		       test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* Usages of another mode, a key of the wrong length, a secret of 33 bytes. */
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB, TEST_MAC_USAGES, NULL, 0,
		       test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_256,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB, TEST_CIPHER_USAGES, NULL, 0,
		       test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_GENERIC_SECRET,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC, TEST_MAC_USAGES,
		       (const uint8_t[]){32U, 33U}, 2U, long_secret, sizeof(long_secret));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* CCM: an odd tag length, a counter in the nonce. */
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM, TEST_CIPHER_USAGES, ccm_odd_tag,
		       sizeof(ccm_odd_tag), test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM, TEST_CIPHER_USAGES, ccm_counter,
		       sizeof(ccm_counter), test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* No slot past the table. Nothing was written. */
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_MISSING_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB, TEST_CIPHER_USAGES, NULL, 0,
		       test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND);
	for (uint8_t slot = 0; slot < STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT; slot++) {
		struct stsafe_a120_emulator_symmetric_key_slot content;

		zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(stsafe_a120_test_emulator,
								       slot, &content));
		zassert_false(content.present, "slot %u written", slot);
	}
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_symmetric, test_ecb_matches_psa)
{
	uint8_t expected[sizeof(test_message)];
	size_t expected_length = 0;
	psa_key_id_t key;

	test_provision_aes_key(TEST_SLOT, STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB,
			       TEST_CIPHER_USAGES, 0U, test_aes_256_key, sizeof(test_aes_256_key));
	key = test_import(PSA_KEY_TYPE_AES, test_aes_256_key, sizeof(test_aes_256_key),
			  PSA_ALG_ECB_NO_PADDING, PSA_KEY_USAGE_ENCRYPT);
	zassert_equal(psa_cipher_encrypt(key, PSA_ALG_ECB_NO_PADDING, test_message,
					 sizeof(test_message), expected, sizeof(expected),
					 &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(key);

	test_data[0] = TEST_SUBCOMMAND;
	test_data[1] = TEST_SLOT;
	memcpy(&test_data[2], test_message, sizeof(test_message));
	test_send(STSAFE_A120_EMULATOR_COMMAND_ENCRYPT, 2U + sizeof(test_message));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, expected_length);
	zassert_mem_equal(test_response.data, expected, expected_length);

	memcpy(&test_data[2], expected, expected_length);
	test_send(STSAFE_A120_EMULATOR_COMMAND_DECRYPT, 2U + expected_length);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_mem_equal(test_response.data, test_message, sizeof(test_message));

	/* Not whole blocks. */
	test_send(STSAFE_A120_EMULATOR_COMMAND_ENCRYPT, 2U + 15U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_symmetric, test_ccm_matches_psa)
{
	test_aead_round_trip(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM, TEST_CCM_NONCE_SIZE);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_symmetric, test_gcm_matches_psa)
{
	test_aead_round_trip(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_GCM, TEST_GCM_NONCE_SIZE);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_symmetric, test_cmac_and_hmac_match_psa)
{
	const uint8_t hmac_parameters[] = {16U, 20U};
	const uint8_t hmac_key[20] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
				      0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
	uint8_t expected[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	size_t expected_length = 0;
	psa_key_id_t key;

	/* CMAC, with a shortest MAC of 8 bytes. */
	test_provision_aes_key(TEST_SLOT, STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC,
			       TEST_MAC_USAGES, 8U, test_aes_128_key, sizeof(test_aes_128_key));
	key = test_import(PSA_KEY_TYPE_AES, test_aes_128_key, sizeof(test_aes_128_key),
			  PSA_ALG_CMAC, PSA_KEY_USAGE_SIGN_MESSAGE);
	zassert_equal(psa_mac_compute(key, PSA_ALG_CMAC, test_message, sizeof(test_message),
				      expected, sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(key);

	test_data[0] = TEST_MAC_SUBCOMMAND;
	test_data[1] = TEST_SLOT;
	test_data[2] = 16U;
	memcpy(&test_data[3], test_message, sizeof(test_message));
	test_send(STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC, 3U + sizeof(test_message));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, expected_length);
	zassert_mem_equal(test_response.data, expected, expected_length);

	/* Verify MAC: a truncated MAC of 8 bytes, right then wrong; 4 bytes is too short. */
	test_data[0] = TEST_SUBCOMMAND;
	test_data[2] = 8U;
	memcpy(&test_data[3], expected, 8U);
	memcpy(&test_data[3U + 8U], test_message, sizeof(test_message));
	test_send(STSAFE_A120_EMULATOR_COMMAND_VERIFY_MAC, 3U + 8U + sizeof(test_message));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, 1);
	zassert_equal(test_response.data[0], 0x01, "right MAC refused");
	test_data[3] ^= 0x80U;
	test_send(STSAFE_A120_EMULATOR_COMMAND_VERIFY_MAC, 3U + 8U + sizeof(test_message));
	zassert_equal(test_response.data[0], 0x00, "wrong MAC accepted");
	test_data[2] = 4U;
	test_send(STSAFE_A120_EMULATOR_COMMAND_VERIFY_MAC, 3U + 4U + sizeof(test_message));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* HMAC-SHA-256 with a generic secret of 20 bytes, MAC of 32 bytes. */
	zassert_ok(stsafe_a120_emulator_set_symmetric_key_provisioning(
		stsafe_a120_test_emulator, TEST_SECOND_SLOT,
		STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT));
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, TEST_SECOND_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_GENERIC_SECRET,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC, TEST_MAC_USAGES,
		       hmac_parameters, sizeof(hmac_parameters), hmac_key, sizeof(hmac_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	key = test_import(PSA_KEY_TYPE_HMAC, hmac_key, sizeof(hmac_key),
			  PSA_ALG_HMAC(PSA_ALG_SHA_256), PSA_KEY_USAGE_SIGN_MESSAGE);
	zassert_equal(psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), test_message,
				      sizeof(test_message), expected, sizeof(expected),
				      &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(key);

	test_data[0] = TEST_MAC_SUBCOMMAND;
	test_data[1] = TEST_SECOND_SLOT;
	test_data[2] = (uint8_t)expected_length;
	memcpy(&test_data[3], test_message, sizeof(test_message));
	test_send(STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC, 3U + sizeof(test_message));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_mem_equal(test_response.data, expected, expected_length);
}

/**
 * @brief Build Derive keys for the RFC 5869 test case: input key from a slot, extraction and
 * expansion, SHA-256, salt and information in the command, one output to the response.
 *
 * @param slot Slot of the input key.
 *
 * @return Length of the data.
 */
static size_t test_derive_data(uint8_t slot)
{
	size_t length = 0;

	test_data[length++] = STSAFE_A120_EMULATOR_EXTENDED_DERIVE_KEYS;
	test_data[length++] = 0x02;
	test_data[length++] = slot;
	test_data[length++] = 0x03;
	memcpy(&test_data[length], test_sha256_identifier, sizeof(test_sha256_identifier));
	length += sizeof(test_sha256_identifier);
	test_data[length++] = 0x00;
	sys_put_be16(sizeof(test_hkdf_salt), &test_data[length]);
	length += sizeof(uint16_t);
	memcpy(&test_data[length], test_hkdf_salt, sizeof(test_hkdf_salt));
	length += sizeof(test_hkdf_salt);
	sys_put_be16(sizeof(test_hkdf_info), &test_data[length]);
	length += sizeof(uint16_t);
	memcpy(&test_data[length], test_hkdf_info, sizeof(test_hkdf_info));
	length += sizeof(test_hkdf_info);
	sys_put_be16(3U, &test_data[length]);
	length += sizeof(uint16_t);
	test_data[length++] = 0x01;
	sys_put_be16(sizeof(test_hkdf_output), &test_data[length]);
	length += sizeof(uint16_t);

	return length;
}

/**
 * @brief Write the input key of RFC 5869 test case 1 as an HKDF secret.
 *
 * @param slot Slot number.
 * @param to_host The derived keys may be returned to the host.
 */
static void test_provision_hkdf_secret(uint8_t slot, bool to_host)
{
	const uint8_t parameters[] = {to_host ? 0x01U : 0x00U, sizeof(test_hkdf_input_key)};

	zassert_ok(stsafe_a120_emulator_set_symmetric_key_provisioning(
		stsafe_a120_test_emulator, slot,
		STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT));
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE, slot,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_GENERIC_SECRET,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_DERIVATION, parameters,
		       sizeof(parameters), test_hkdf_input_key, sizeof(test_hkdf_input_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_symmetric, test_hkdf_matches_rfc_5869)
{
	test_provision_hkdf_secret(TEST_SLOT, true);
	test_send(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, test_derive_data(TEST_SLOT));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(test_hkdf_output));
	zassert_mem_equal(test_response.data, test_hkdf_output, sizeof(test_hkdf_output));

	/* A secret whose derived keys stay in the device: no output to the response. */
	test_provision_hkdf_secret(TEST_SECOND_SLOT, false);
	test_send(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, test_derive_data(TEST_SECOND_SLOT));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);
}

ZTEST(stsafe_a120_emulator_symmetric, test_keys_serve_their_mode_and_usages_only)
{
	test_provision_aes_key(TEST_SLOT, STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB,
			       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_ENCRYPTION, 0U,
			       test_aes_128_key, sizeof(test_aes_128_key));

	/* Encryption only: no decryption. */
	test_data[0] = TEST_SUBCOMMAND;
	test_data[1] = TEST_SLOT;
	memcpy(&test_data[2], test_message, 16U);
	test_send(STSAFE_A120_EMULATOR_COMMAND_DECRYPT, 2U + 16U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_WRONG_KEY_USAGE);

	/* ECB key: no MAC. */
	test_data[0] = TEST_MAC_SUBCOMMAND;
	test_data[2] = 16U;
	test_send(STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC, 3U + 16U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* Empty slot, no slot, unknown sub-command. */
	test_data[0] = TEST_SUBCOMMAND;
	test_data[1] = TEST_SECOND_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_ENCRYPT, 2U + 16U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_KEY_NOT_FOUND);
	test_data[1] = TEST_MISSING_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_ENCRYPT, 2U + 16U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND);
	test_data[0] = 0x01;
	test_data[1] = TEST_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_ENCRYPT, 2U + 16U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED);
}

ZTEST(stsafe_a120_emulator_symmetric, test_erase_frees_all_keys_but_locked_ones)
{
	struct stsafe_a120_emulator_symmetric_key_slot content;

	test_provision_aes_key(TEST_SLOT, STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB,
			       TEST_CIPHER_USAGES, 0U, test_aes_128_key, sizeof(test_aes_128_key));
	test_data[0] = STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY;
	test_data[1] = TEST_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, 2U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(stsafe_a120_test_emulator, TEST_SLOT,
							       &content));
	zassert_false(content.present);

	/* The slot takes a key again; an empty slot is erased without error. */
	test_write_key(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_LOCKED, TEST_SLOT,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128,
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB, TEST_CIPHER_USAGES, NULL, 0,
		       test_aes_128_key, sizeof(test_aes_128_key));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	test_data[0] = STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY;
	test_data[1] = TEST_SECOND_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, 2U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	/* A locked key stays. */
	test_data[1] = TEST_SLOT;
	test_send(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, 2U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);
	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(stsafe_a120_test_emulator, TEST_SLOT,
							       &content));
	zassert_true(content.present);

	/* A reset empties every slot. */
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(stsafe_a120_test_emulator, TEST_SLOT,
							       &content));
	zassert_false(content.present);
}

/**
 * @brief Suite setup before each test: new device, powered through the driver.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_symmetric_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
}

/**
 * @brief Suite teardown after each test: release the power references.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_symmetric_after(void *fixture)
{
	ARG_UNUSED(fixture);

	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

ZTEST_SUITE(stsafe_a120_emulator_symmetric, NULL, NULL, stsafe_a120_emulator_symmetric_before,
	    stsafe_a120_emulator_symmetric_after, NULL);
