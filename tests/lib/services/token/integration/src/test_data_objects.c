/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service: the data objects of the OpenPGP card on the STSAFE-A120
 * emulator, through command APDUs with command chaining and GET RESPONSE.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_integration.h"
#include "token_openpgp.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* A certificate of the longest size. */
static uint8_t test_certificate[TOKEN_STORE_CERTIFICATE_SIZE_MAX];

/* The certificate read back. */
static uint8_t test_read_back[TOKEN_STORE_CERTIFICATE_SIZE_MAX];

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *data_objects_setup(void)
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
static void data_objects_before(void *fixture)
{
	ARG_UNUSED(fixture);

	token_integration_new_secure_element(true, true);
	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
	token_integration_open_session();
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	for (size_t index = 0U; index < sizeof(test_certificate); index++) {
		test_certificate[index] = (uint8_t)(index * 11U + 7U);
	}
	(void)memset(test_read_back, 0, sizeof(test_read_back));
}

/**
 * @brief After each test: no session.
 *
 * @param fixture Unused.
 */
static void data_objects_after(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)token_release(TOKEN_TRANSPORT_USB);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
}

/**
 * @brief Status word at the end of the answer of the last command.
 *
 * @return Status word.
 */
static uint16_t test_status_word(void)
{
	zassert_true(token_integration_answer_length >= TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(&token_integration_answer[token_integration_answer_length -
						      TOKEN_APDU_STATUS_WORD_SIZE]);
}

/**
 * @brief Run a command APDU and keep its answer.
 *
 * @param command Command APDU.
 * @param length Length of the command.
 *
 * @return Status word of the answer.
 */
static uint16_t test_transmit(const uint8_t *command, size_t length)
{
	zassert_ok(token_integration_run(TOKEN_OPERATION_COMMAND, command, length));

	return test_status_word();
}

/**
 * @brief Write the cardholder certificate of the first occurrence with PUT DATA, in a chain of
 * pieces of at most 255 bytes, as GnuPG writes it.
 *
 * @param certificate Certificate.
 * @param length Length of the certificate.
 */
static void test_put_certificate(const uint8_t *certificate, size_t length)
{
	uint8_t command[TOKEN_COMMAND_SIZE_MAX];
	size_t offset = 0U;

	do {
		const size_t piece = MIN(length - offset, (size_t)TOKEN_APDU_SHORT_DATA_SIZE_MAX);
		const bool last = (offset + piece) == length;

		command[0] = last ? TOKEN_APDU_CLASS_INTERINDUSTRY : TOKEN_APDU_CLASS_CHAINING;
		command[1] = TOKEN_OPENPGP_INSTRUCTION_PUT_DATA;
		command[2] = 0x7FU;
		command[3] = 0x21U;
		command[4] = (uint8_t)piece;
		(void)memcpy(&command[5], &certificate[offset], piece);
		zassert_equal(test_transmit(command, 5U + piece), TOKEN_APDU_STATUS_SUCCESS,
			      "piece at %u", (unsigned int)offset);
		offset += piece;
	} while (offset < length);
}

/**
 * @brief Read the cardholder certificate of the first occurrence with GET DATA, then GET
 * RESPONSE until 9000.
 *
 * @return Length read into test_read_back.
 */
static size_t test_get_certificate(void)
{
	static const uint8_t get_data[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x7F, 0x21,
					   0x00};
	static const uint8_t get_response[] = {0x00, TOKEN_APDU_INSTRUCTION_GET_RESPONSE, 0x00,
					       0x00, 0x00};
	size_t length = 0U;
	uint16_t status_word = test_transmit(get_data, sizeof(get_data));

	for (;;) {
		const size_t part = token_integration_answer_length - TOKEN_APDU_STATUS_WORD_SIZE;

		zassert_true(length + part <= sizeof(test_read_back));
		(void)memcpy(&test_read_back[length], token_integration_answer, part);
		length += part;
		if (status_word == TOKEN_APDU_STATUS_SUCCESS) {
			return length;
		}
		zassert_equal(status_word >> 8, TOKEN_APDU_STATUS_BYTES_REMAINING,
			      "status word 0x%04x", status_word);
		status_word = test_transmit(get_response, sizeof(get_response));
	}
}

ZTEST_SUITE(token_data_objects, NULL, data_objects_setup, data_objects_before, data_objects_after,
	    NULL);

/** @verifies FR-05 */
ZTEST(token_data_objects, test_longest_certificate_is_chained_and_read_in_parts)
{
	test_put_certificate(test_certificate, sizeof(test_certificate));

	zassert_equal(test_get_certificate(), sizeof(test_certificate));
	zassert_mem_equal(test_read_back, test_certificate, sizeof(test_certificate));

	/* Kept by the secure element across a restart. */
	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	token_integration_wait_for_availability(false);
	token_integration_return_to_run();
	token_integration_open_session();
	(void)memset(test_read_back, 0, sizeof(test_read_back));
	zassert_equal(test_get_certificate(), sizeof(test_certificate));
	zassert_mem_equal(test_read_back, test_certificate, sizeof(test_certificate));
}

/** @verifies FR-04 */
ZTEST(token_data_objects, test_data_objects_are_kept_across_a_restart)
{
	static const uint8_t put_url[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_PUT_DATA,
					  0x5F, 0x50,
					  0x08, 'h',
					  't',  't',
					  'p',  's',
					  ':',  '/',
					  '/'};
	static const uint8_t get_url[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x5F, 0x50,
					  0x00};
	static const uint8_t get_application[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x00,
						  0x6E, 0x00};

	zassert_equal(test_transmit(put_url, sizeof(put_url)), TOKEN_APDU_STATUS_SUCCESS);

	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	token_integration_wait_for_availability(false);
	token_integration_return_to_run();
	token_integration_open_session();

	zassert_equal(test_transmit(get_url, sizeof(get_url)), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_answer_length, 8U + TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_mem_equal(token_integration_answer, "https://", 8U);

	/* The application related data come in one response. */
	zassert_equal(test_transmit(get_application, sizeof(get_application)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_answer[0], 0x6EU);
	zassert_equal(token_integration_answer_length, 255U + TOKEN_APDU_STATUS_WORD_SIZE);
}
