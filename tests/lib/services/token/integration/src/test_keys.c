/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service: the keys of the OpenPGP card on the STSAFE-A120
 * emulator, through command APDUs: generation, import of the decryption key, algorithm attributes
 * and GET CHALLENGE.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_integration.h"
#include "token_openpgp.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* Tags of the control reference templates of the keys. */
#define TEST_SIGNATURE      0xB6U
#define TEST_DECRYPTION     0xB8U
#define TEST_AUTHENTICATION 0xA4U

/* Algorithm attributes of the tests. */
static const uint8_t test_ecdsa_p384[] = {0x13, 0x2B, 0x81, 0x04, 0x00, 0x22};
static const uint8_t test_ecdsa_p521[] = {0x13, 0x2B, 0x81, 0x04, 0x00, 0x23};
static const uint8_t test_ecdh_curve25519[] = {0x12, 0x2B, 0x06, 0x01, 0x04, 0x01,
					       0x97, 0x55, 0x01, 0x05, 0x01};

/* A private key on NIST P-256. */
static const uint8_t test_p256_private[32] = {0x1C, 0x3F, 0x5A, 0x77, 0x02, 0x9B, 0x41, 0xE8,
					      0x66, 0x0D, 0xC4, 0x93, 0x2E, 0x58, 0xB1, 0x0A,
					      0x7D, 0x34, 0xF0, 0x85, 0x9E, 0x21, 0x4C, 0x6B,
					      0xD3, 0x17, 0xA8, 0x50, 0x3E, 0xC9, 0x62, 0x04};

/* Public key of the last GENERATE ASYMMETRIC KEY PAIR, and its length. */
static uint8_t test_public[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
static size_t test_public_length;

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *keys_setup(void)
{
	token_integration_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired and configured, the PINs of the tests,
 * and a session with the application selected and PW3 verified.
 *
 * @param fixture Unused.
 */
static void keys_before(void *fixture)
{
	ARG_UNUSED(fixture);

	token_integration_new_secure_element(true, true);
	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
	token_integration_open_session();
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_public_length = 0U;
}

/**
 * @brief After each test: no session.
 *
 * @param fixture Unused.
 */
static void keys_after(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)token_release(TOKEN_TRANSPORT_USB);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
}

/**
 * @brief Run a command APDU and keep its answer.
 *
 * @param command Command APDU.
 * @param length Length of the command.
 *
 * @return Status word at the end of the answer.
 */
static uint16_t test_transmit(const uint8_t *command, size_t length)
{
	zassert_ok(token_integration_run(TOKEN_OPERATION_COMMAND, command, length));
	zassert_true(token_integration_answer_length >= TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(&token_integration_answer[token_integration_answer_length -
						      TOKEN_APDU_STATUS_WORD_SIZE]);
}

/**
 * @brief GENERATE ASYMMETRIC KEY PAIR, and keep the public key of its answer.
 *
 * @param mode P1: 80 to generate, 81 to read.
 * @param reference Tag of the control reference template.
 *
 * @return Status word.
 */
static uint16_t test_generate(uint8_t mode, uint8_t reference)
{
	const uint8_t command[] = {
		0x00, TOKEN_OPENPGP_INSTRUCTION_GENERATE, mode, 0x00, 0x02, reference, 0x00, 0x00};
	const uint16_t status_word = test_transmit(command, sizeof(command));
	size_t offset = 2U;

	if (status_word != TOKEN_APDU_STATUS_SUCCESS) {
		return status_word;
	}

	/* 7F49 L 86 L Q, each length in one byte or after 81. */
	zassert_equal(sys_get_be16(token_integration_answer), 0x7F49U);
	offset += (token_integration_answer[offset] == 0x81U) ? 2U : 1U;
	zassert_equal(token_integration_answer[offset], 0x86U);
	offset++;
	if (token_integration_answer[offset] == 0x81U) {
		offset++;
	}
	test_public_length = token_integration_answer[offset];
	offset++;
	zassert_equal(offset + test_public_length + TOKEN_APDU_STATUS_WORD_SIZE,
		      token_integration_answer_length);
	(void)memcpy(test_public, &token_integration_answer[offset], test_public_length);

	return status_word;
}

/**
 * @brief PUT DATA of algorithm attributes.
 *
 * @param tag Tag: C1, C2 or C3.
 * @param attributes Attributes.
 * @param length Length of the attributes.
 *
 * @return Status word.
 */
static uint16_t test_put_attributes(uint8_t tag, const uint8_t *attributes, size_t length)
{
	uint8_t command[TOKEN_APDU_HEADER_SIZE + 1U + TOKEN_AREA_ATTRIBUTES_SIZE_MAX] = {
		0x00, TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00, tag, (uint8_t)length};

	(void)memcpy(&command[TOKEN_APDU_HEADER_SIZE + 1U], attributes, length);

	return test_transmit(command, TOKEN_APDU_HEADER_SIZE + 1U + length);
}

/**
 * @brief Read the key information (DE) of a key.
 *
 * @param key Index of the key: signature, decryption, authentication.
 *
 * @return Key information.
 */
static uint8_t test_key_information(size_t key)
{
	static const uint8_t get_data[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x00, 0xDE,
					   0x00};

	zassert_equal(test_transmit(get_data, sizeof(get_data)), TOKEN_APDU_STATUS_SUCCESS);

	return token_integration_answer[(2U * key) + 1U];
}

/**
 * @brief Check that a public key is a point of its NIST curve, on the local PSA engine.
 *
 * @param bits Bits of the curve.
 */
static void test_public_key_is_on_the_curve(size_t bits)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	zassert_equal(psa_import_key(&attributes, test_public, test_public_length, &key),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);
}

/**
 * @brief Power the card off and on again, as at a restart of the badge, with PW3 verified.
 */
static void test_restart(void)
{
	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	token_integration_wait_for_availability(false);
	token_integration_return_to_run();
	token_integration_open_session();
}

ZTEST_SUITE(token_keys, NULL, keys_setup, keys_before, keys_after, NULL);

/** @verifies FR-04 */
ZTEST(token_keys, test_signature_key_is_generated_and_kept)
{
	static const uint8_t get_counter[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x00, 0x7A,
					      0x00};
	static const uint8_t counter[] = {0x7A, 0x05, 0x93, 0x03, 0x00, 0x00, 0x00};
	uint8_t generated[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];

	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_NEW, TEST_SIGNATURE),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_public_length, 65U);
	test_public_key_is_on_the_curve(256U);
	(void)memcpy(generated, test_public, test_public_length);
	zassert_equal(test_key_information(0U), TOKEN_AREA_KEY_GENERATED);
	zassert_equal(test_transmit(get_counter, sizeof(get_counter)), TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(token_integration_answer, counter, sizeof(counter));

	/* Kept by the secure element across a restart. */
	test_restart();
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, TEST_SIGNATURE),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_public_length, 65U);
	zassert_mem_equal(test_public, generated, 65U);

	/* The other keys do not exist. */
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, TEST_AUTHENTICATION),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, TEST_DECRYPTION),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
}

/** @verifies FR-04 */
ZTEST(token_keys, test_keys_take_the_curves_of_their_attributes)
{
	uint8_t decryption[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];

	zassert_equal(test_put_attributes(0xC3U, test_ecdsa_p521, sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_NEW, TEST_AUTHENTICATION),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_public_length, TOKEN_AREA_PUBLIC_KEY_SIZE_MAX);
	test_public_key_is_on_the_curve(521U);

	zassert_equal(
		test_put_attributes(0xC2U, test_ecdh_curve25519, sizeof(test_ecdh_curve25519)),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_NEW, TEST_DECRYPTION),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_public_length, 32U);
	(void)memcpy(decryption, test_public, test_public_length);
	zassert_equal(test_key_information(1U), TOKEN_AREA_KEY_GENERATED);

	/* The wrapped decryption key is kept in the OpenPGP area. */
	test_restart();
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, TEST_DECRYPTION),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_public_length, 32U);
	zassert_mem_equal(test_public, decryption, 32U);
}

/** @verifies FR-05 */
ZTEST(token_keys, test_decryption_key_is_imported)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t expected[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	uint8_t command[TOKEN_COMMAND_SIZE_MAX];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t expected_length = 0U;
	size_t length = 0U;

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(
		psa_import_key(&attributes, test_p256_private, sizeof(test_p256_private), &key),
		PSA_SUCCESS);
	zassert_equal(psa_export_public_key(key, expected, sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);
	zassert_equal(expected_length, 65U);

	/* 00 DB 3F FF Lc 4D 81 L B8 00 7F48 04 92 20 99 41 5F48 81 61 d q. */
	command[length++] = 0x00U;
	command[length++] = TOKEN_OPENPGP_INSTRUCTION_IMPORT_KEY;
	command[length++] = 0x3FU;
	command[length++] = 0xFFU;
	command[length++] = 3U + 2U + 3U + 4U + 4U + 32U + 65U;
	command[length++] = 0x4DU;
	command[length++] = 0x81U;
	command[length++] = 2U + 3U + 4U + 4U + 32U + 65U;
	command[length++] = TEST_DECRYPTION;
	command[length++] = 0x00U;
	command[length++] = 0x7FU;
	command[length++] = 0x48U;
	command[length++] = 0x04U;
	command[length++] = 0x92U;
	command[length++] = 32U;
	command[length++] = 0x99U;
	command[length++] = 65U;
	command[length++] = 0x5FU;
	command[length++] = 0x48U;
	command[length++] = 0x81U;
	command[length++] = 32U + 65U;
	(void)memcpy(&command[length], test_p256_private, sizeof(test_p256_private));
	length += sizeof(test_p256_private);
	(void)memcpy(&command[length], expected, expected_length);
	length += expected_length;

	zassert_equal(test_transmit(command, length), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_key_information(1U), TOKEN_AREA_KEY_IMPORTED);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, TEST_DECRYPTION),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_public_length, expected_length);
	zassert_mem_equal(test_public, expected, expected_length);

	/* The signature key is not imported. */
	command[8] = TEST_SIGNATURE;
	zassert_equal(test_transmit(command, length), TOKEN_APDU_STATUS_WRONG_DATA);
}

/** @verifies FR-04 */
ZTEST(token_keys, test_new_attributes_delete_the_key)
{
	static const uint8_t get_attributes[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x00,
						 0xC1, 0x00};

	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_NEW, TEST_SIGNATURE),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_put_attributes(0xC1U, test_ecdsa_p384, sizeof(test_ecdsa_p384)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_key_information(0U), TOKEN_AREA_KEY_ABSENT);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, TEST_SIGNATURE),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_transmit(get_attributes, sizeof(get_attributes)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_answer_length,
		      sizeof(test_ecdsa_p384) + TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_mem_equal(token_integration_answer, test_ecdsa_p384, sizeof(test_ecdsa_p384));

	/* A key of the new curve. */
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_NEW, TEST_SIGNATURE),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_public_length, 97U);
	test_public_key_is_on_the_curve(384U);
}

/** @verifies FR-04 */
ZTEST(token_keys, test_get_challenge_gives_random_bytes)
{
	static const uint8_t get_challenge[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00,
						0x00, 0x10};
	uint8_t first[16];

	zassert_equal(test_transmit(get_challenge, sizeof(get_challenge)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_answer_length, sizeof(first) + TOKEN_APDU_STATUS_WORD_SIZE);
	(void)memcpy(first, token_integration_answer, sizeof(first));
	zassert_equal(test_transmit(get_challenge, sizeof(get_challenge)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(memcmp(first, token_integration_answer, sizeof(first)) != 0);
}
