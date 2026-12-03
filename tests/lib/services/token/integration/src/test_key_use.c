/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service: the use of the keys of the OpenPGP card on the
 * STSAFE-A120 emulator, through command APDUs (PSO:COMPUTE DIGITAL SIGNATURE, PSO:DECIPHER,
 * INTERNAL AUTHENTICATE), and the wait of a command for the confirmation of the user.
 */

#include <errno.h>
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

/* Longest shared secret of the tests: the x coordinate on NIST P-521. */
#define TEST_SECRET_SIZE_MAX 66U

/* Algorithm attributes of NIST P-521 for the decryption key. */
static const uint8_t test_ecdh_p521[] = {0x12, 0x2B, 0x81, 0x04, 0x00, 0x23};

/* Algorithm attributes of Curve25519 for the decryption key. */
static const uint8_t test_ecdh_curve25519[] = {0x12, 0x2B, 0x06, 0x01, 0x04, 0x01,
					       0x97, 0x55, 0x01, 0x05, 0x01};

/* A hash of 48 bytes; a hash of 32 bytes is its first bytes. */
static const uint8_t test_hash[48] = {0x9B, 0x41, 0xE8, 0x66, 0x0D, 0xC4, 0x93, 0x2E, 0x58, 0xB1,
				      0x0A, 0x7D, 0x34, 0xF0, 0x85, 0x9E, 0x21, 0x4C, 0x6B, 0xD3,
				      0x17, 0xA8, 0x50, 0x3E, 0xC9, 0x62, 0x04, 0x1C, 0x3F, 0x5A,
				      0x77, 0x02, 0x6E, 0xC3, 0x02, 0x7F, 0x59, 0xA1, 0x44, 0xE8,
				      0x1C, 0x93, 0x6A, 0xD0, 0x27, 0xBE, 0x58, 0x0D};

/* Public key of the last GENERATE ASYMMETRIC KEY PAIR, and its length. */
static uint8_t test_public[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
static size_t test_public_length;

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *key_use_setup(void)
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
static void key_use_before(void *fixture)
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
 * @brief After each test: no session, no pending request, the application in Run without
 * another confirmation.
 *
 * @param fixture Unused.
 */
static void key_use_after(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)token_release(TOKEN_TRANSPORT_USB);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	token_integration_publish_application_state(false);
	token_integration_purge_events();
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
 * @brief Take the answer of the command that was submitted, and give its status word.
 *
 * @return Status word at the end of the answer.
 */
static uint16_t test_take_status_word(void)
{
	zassert_ok(token_integration_take());
	zassert_true(token_integration_answer_length >= TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(&token_integration_answer[token_integration_answer_length -
						      TOKEN_APDU_STATUS_WORD_SIZE]);
}

/**
 * @brief Build a command APDU with a data field.
 *
 * @param[out] command Command APDU, TOKEN_COMMAND_SIZE_MAX bytes.
 * @param instruction Instruction.
 * @param parameters P1 P2.
 * @param data Data field.
 * @param length Length of the data field, 1 to 255.
 *
 * @return Length of the command APDU.
 */
static size_t test_build(uint8_t *command, uint8_t instruction, uint16_t parameters,
			 const uint8_t *data, size_t length)
{
	command[0] = 0x00U;
	command[1] = instruction;
	sys_put_be16(parameters, &command[2]);
	command[TOKEN_APDU_HEADER_SIZE] = (uint8_t)length;
	(void)memcpy(&command[TOKEN_APDU_HEADER_SIZE + 1U], data, length);

	return TOKEN_APDU_HEADER_SIZE + 1U + length;
}

/**
 * @brief Submit PSO:COMPUTE DIGITAL SIGNATURE of the first bytes of test_hash, without taking
 * its answer.
 *
 * @param hash_length Length of the hash.
 */
static void test_submit_signature(size_t hash_length)
{
	uint8_t command[TOKEN_COMMAND_SIZE_MAX];
	const size_t length =
		test_build(command, TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION,
			   TOKEN_OPENPGP_PSO_COMPUTE_DIGITAL_SIGNATURE, test_hash, hash_length);

	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_COMMAND, command, length));
}

/**
 * @brief PUT DATA of a short value.
 *
 * @param tag Tag of one byte.
 * @param value Value.
 * @param length Length of the value.
 */
static void test_put_data(uint8_t tag, const uint8_t *value, size_t length)
{
	uint8_t command[TOKEN_COMMAND_SIZE_MAX];

	zassert_equal(test_transmit(command, test_build(command, TOKEN_OPENPGP_INSTRUCTION_PUT_DATA,
							tag, value, length)),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/**
 * @brief Read a length of a data object in the answer: one byte up to 7F, or 81 and one byte.
 *
 * @param[in,out] offset Offset of the length, then of the value.
 *
 * @return Length.
 */
static size_t test_answer_length(size_t *offset)
{
	size_t length = token_integration_answer[*offset];

	(*offset)++;
	if (length == 0x81U) {
		length = token_integration_answer[*offset];
		(*offset)++;
	}

	return length;
}

/**
 * @brief Generate a key and keep its public key.
 *
 * @param reference Tag of the control reference template.
 */
static void test_generate(uint8_t reference)
{
	const uint8_t command[] = {0x00,
				   TOKEN_OPENPGP_INSTRUCTION_GENERATE,
				   TOKEN_OPENPGP_GENERATE_NEW,
				   0x00,
				   0x02,
				   reference,
				   0x00,
				   0x00};
	size_t offset = 2U;

	zassert_equal(test_transmit(command, sizeof(command)), TOKEN_APDU_STATUS_SUCCESS);

	/* 7F49 L 86 L Q. */
	zassert_equal(sys_get_be16(token_integration_answer), 0x7F49U);
	(void)test_answer_length(&offset);
	zassert_equal(token_integration_answer[offset], 0x86U);
	offset++;
	test_public_length = test_answer_length(&offset);
	(void)memcpy(test_public, &token_integration_answer[offset], test_public_length);
}

/**
 * @brief Read the signature counter with GET DATA 7A: 7A 05 93 03 and the counter.
 *
 * @return Counter.
 */
static uint32_t test_signature_counter(void)
{
	static const uint8_t get_data[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x00, 0x7A,
					   0x00};

	zassert_equal(test_transmit(get_data, sizeof(get_data)), TOKEN_APDU_STATUS_SUCCESS);

	return sys_get_be24(&token_integration_answer[4]);
}

/**
 * @brief Verify the signature of the last answer with the public key of the last generation, a
 * NIST P-256 key.
 *
 * @param hash_length Length of the signed hash: the first bytes of test_hash.
 */
static void test_check_signature(size_t hash_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	zassert_equal(token_integration_answer_length, 64U + TOKEN_APDU_STATUS_WORD_SIZE);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
	zassert_equal(psa_import_key(&attributes, test_public, test_public_length, &key),
		      PSA_SUCCESS);
	zassert_equal(psa_verify_hash(key, PSA_ALG_ECDSA_ANY, test_hash, hash_length,
				      token_integration_answer, 64U),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);
}

/**
 * @brief Generate the signature key with its user interaction flag on, and verify PW1 (81).
 */
static void test_prepare_signature_with_button(void)
{
	static const uint8_t flag_on[] = {0x01, 0x20};

	test_put_data(0xD6U, flag_on, sizeof(flag_on));
	test_generate(TEST_SIGNATURE);
	zassert_equal(
		token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		TOKEN_APDU_STATUS_SUCCESS);
}

/**
 * @brief Check that the token announces no answer for a while.
 *
 * @param take Result of token_take_answer(): -EAGAIN while the command waits, -ENOENT once it was
 *             given up.
 */
static void test_no_answer(int take)
{
	struct token_event_message event;
	size_t length = 0U;

	zassert_equal(token_integration_next_event(&event, TOKEN_INTEGRATION_SILENCE), -EAGAIN);
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
					sizeof(token_integration_answer), &length),
		      take);
}

/**
 * @brief Size of the header of a data object.
 *
 * @param tag Tag, of one or two bytes.
 * @param length Length of the value.
 *
 * @return Bytes of the tag and of the length.
 */
static size_t test_header_size(uint16_t tag, size_t length)
{
	return ((tag > UINT8_MAX) ? 2U : 1U) + ((length > 0x7FU) ? 2U : 1U);
}

/**
 * @brief Write the header of a data object: its tag, then its length, short or 81 and one byte.
 *
 * @param[out] buffer Buffer.
 * @param tag Tag, of one or two bytes.
 * @param length Length of the value.
 *
 * @return Bytes written.
 */
static size_t test_put_header(uint8_t *buffer, uint16_t tag, size_t length)
{
	size_t offset = 0U;

	if (tag > UINT8_MAX) {
		buffer[offset++] = (uint8_t)(tag >> 8);
	}
	buffer[offset++] = (uint8_t)tag;
	if (length > 0x7FU) {
		buffer[offset++] = 0x81U;
	}
	buffer[offset++] = (uint8_t)length;

	return offset;
}

/**
 * @brief PSO:DECIPHER with a new key pair of a peer, checked against the shared secret that the
 * peer computes on the local PSA engine.
 *
 * @param type Type of the key pair of the peer.
 * @param bits Bits of the key pair.
 */
static void test_decipher(psa_key_type_t type, size_t bits)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t expected[TEST_SECRET_SIZE_MAX];
	uint8_t peer[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	uint8_t cipher[TOKEN_APDU_SHORT_DATA_SIZE_MAX];
	uint8_t command[TOKEN_COMMAND_SIZE_MAX];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t expected_length = 0U;
	size_t template_length;
	size_t peer_length = 0U;
	size_t offset;

	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(psa_generate_key(&attributes, &key), PSA_SUCCESS);
	zassert_equal(psa_export_public_key(key, peer, sizeof(peer), &peer_length), PSA_SUCCESS);
	zassert_equal(psa_raw_key_agreement(PSA_ALG_ECDH, key, test_public, test_public_length,
					    expected, sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);

	/* A6 L 7F49 L 86 L and the point. */
	template_length = test_header_size(0x86U, peer_length) + peer_length;
	offset = test_put_header(cipher, 0xA6U,
				 test_header_size(0x7F49U, template_length) + template_length);
	offset += test_put_header(&cipher[offset], 0x7F49U, template_length);
	offset += test_put_header(&cipher[offset], 0x86U, peer_length);
	(void)memcpy(&cipher[offset], peer, peer_length);
	offset += peer_length;

	zassert_equal(test_transmit(command,
				    test_build(command,
					       TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION,
					       TOKEN_OPENPGP_PSO_DECIPHER, cipher, offset)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_answer_length,
		      expected_length + TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_mem_equal(token_integration_answer, expected, expected_length);
}

ZTEST_SUITE(token_key_use, NULL, key_use_setup, key_use_before, key_use_after, NULL);

/** @verifies FR-04 */
ZTEST(token_key_use, test_signature_waits_for_the_button)
{
	test_prepare_signature_with_button();

	/* The command waits: the token asks the user and keeps the answer. */
	test_submit_signature(32U);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	test_no_answer(-EAGAIN);

	/* A short press: the signature, verified with the public key. */
	token_integration_publish_presence_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SUCCESS);
	test_check_signature(32U);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	zassert_equal(test_signature_counter(), 1U);
}

/** @verifies FR-04 */
ZTEST(token_key_use, test_signature_without_confirmation_answers_6600)
{
	static const enum application_event_type outcomes[] = {
		APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
		APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
		APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
		APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
	};

	test_prepare_signature_with_button();

	for (size_t index = 0U; index < ARRAY_SIZE(outcomes); index++) {
		test_submit_signature(32U);
		token_integration_wait_for_announcement(
			APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
		token_integration_publish_presence_outcome(outcomes[index]);
		zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SECURITY_ISSUE);
		zassert_equal(token_integration_answer_length, TOKEN_APDU_STATUS_WORD_SIZE);
		token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	}

	/* Nothing was signed: the counter is 0, and PW1 is still verified for a signature. */
	zassert_equal(test_signature_counter(), 0U);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* An outcome of the setup does not end the command. */
	test_submit_signature(32U);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	token_integration_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	test_no_answer(-EAGAIN);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	token_integration_publish_presence_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies FR-04 */
ZTEST(token_key_use, test_pending_confirmation_answers_6600_at_once)
{
	test_prepare_signature_with_button();

	/* Another requester waits for the user: the command is answered without a request. */
	token_integration_publish_application_state(true);
	test_submit_signature(32U);
	zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SECURITY_ISSUE);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	zassert_equal(test_signature_counter(), 0U);

	/* Once it ends, the command waits for the user. */
	token_integration_publish_application_state(false);
	test_submit_signature(32U);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	token_integration_publish_presence_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies FR-04 */
ZTEST(token_key_use, test_release_withdraws_the_request)
{
	test_prepare_signature_with_button();

	test_submit_signature(32U);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);

	/* The transport gives the command up: the request is withdrawn, nobody is answered. */
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_no_answer(-ENOENT);

	/* A late confirmation finds no command. */
	token_integration_publish_presence_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	test_no_answer(-ENOENT);

	/* The next session works, and nothing was signed. */
	token_integration_open_session();
	zassert_equal(test_signature_counter(), 0U);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | TOKEN_AREA_PIN_RETRIES);
}

/** @verifies FR-04 */
ZTEST(token_key_use, test_confirmation_of_a_command_given_up_runs_nothing)
{
	test_prepare_signature_with_button();

	test_submit_signature(32U);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);

	/* The user confirms as the transport gives the command up: the token handles the
	 * confirmation first, of a command that nobody waits for any longer.
	 */
	token_integration_publish_presence_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_no_answer(-ENOENT);

	/* Nothing was signed. */
	token_integration_open_session();
	zassert_equal(test_signature_counter(), 0U);
}

/** @verifies FR-04 */
ZTEST(token_key_use, test_leaving_run_answers_the_waiting_command)
{
	test_prepare_signature_with_button();

	test_submit_signature(32U);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);

	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SECURITY_ISSUE);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	token_integration_wait_for_availability(false);

	token_integration_return_to_run();
	token_integration_open_session();
	zassert_equal(test_signature_counter(), 0U);
}

/** @verifies FR-04 */
ZTEST(token_key_use, test_keys_are_used_on_the_secure_element)
{
	uint8_t command[TOKEN_COMMAND_SIZE_MAX];

	zassert_equal(
		token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* INTERNAL AUTHENTICATE with the authentication key, in slot 2 of the secure element. */
	test_generate(TEST_AUTHENTICATION);
	zassert_equal(
		test_transmit(command,
			      test_build(command, TOKEN_OPENPGP_INSTRUCTION_INTERNAL_AUTHENTICATE,
					 0x0000U, test_hash, 32U)),
		TOKEN_APDU_STATUS_SUCCESS);
	test_check_signature(32U);

	/* A signature of a hash longer than the curve, counted. */
	test_generate(TEST_SIGNATURE);
	zassert_equal(test_transmit(command,
				    test_build(command,
					       TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION,
					       TOKEN_OPENPGP_PSO_COMPUTE_DIGITAL_SIGNATURE,
					       test_hash, sizeof(test_hash))),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_check_signature(sizeof(test_hash));
	zassert_equal(test_signature_counter(), 1U);

	/* PSO:DECIPHER with a generated decryption key: NIST P-256 and P-521, then Curve25519. On
	 * NIST P-521, the local operations of the decryption key take the most of the Token queue.
	 */
	test_generate(TEST_DECRYPTION);
	test_decipher(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U);
	test_put_data(0xC2U, test_ecdh_p521, sizeof(test_ecdh_p521));
	test_generate(TEST_DECRYPTION);
	test_decipher(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 521U);
	test_put_data(0xC2U, test_ecdh_curve25519, sizeof(test_ecdh_curve25519));
	test_generate(TEST_DECRYPTION);
	test_decipher(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 255U);
}
