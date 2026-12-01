/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the commands of the data objects of the OpenPGP application
 * (GET DATA, GET NEXT DATA, SELECT DATA, PUT DATA), on a fake of the cryptographic interface.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/token.h>

#include "fake_crypto.h"
#include "token_apdu.h"
#include "token_area.h"
#include "token_data.h"
#include "token_openpgp.h"
#include "token_pin.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* Tag list of SELECT DATA for the cardholder certificates. */
static const uint8_t test_certificate_reference[] = {0x60, 0x04, 0x5C, 0x02, 0x7F, 0x21};

/* Application of the session of the tests. */
static struct token_openpgp_session test_session;

/* Response data of the last command, and its length. */
static uint8_t test_data[TOKEN_APDU_DATA_SIZE_MAX];
static size_t test_length;

/* Health of the last response. */
static enum token_openpgp_health test_health;

/* A certificate of the longest size. */
static uint8_t test_certificate[TOKEN_STORE_CERTIFICATE_SIZE_MAX];

/**
 * @brief Run a command of the application.
 *
 * @param instruction Instruction.
 * @param parameter_1 P1.
 * @param parameter_2 P2.
 * @param data Data field, NULL without data.
 * @param data_length Length of the data field.
 *
 * @return Status word of the response.
 */
static uint16_t test_command(uint8_t instruction, uint8_t parameter_1, uint8_t parameter_2,
			     const void *data, size_t data_length)
{
	const struct token_apdu_command command = {
		.instruction = instruction,
		.parameter_1 = parameter_1,
		.parameter_2 = parameter_2,
		.data = data,
		.data_length = data_length,
	};
	struct token_openpgp_response response = {
		.data = test_data,
		.size = sizeof(test_data),
	};

	(void)memset(test_data, 0, sizeof(test_data));
	token_openpgp_handle(&test_session, &command, &response);
	test_length = response.length;
	test_health = response.health;

	return response.status_word;
}

/**
 * @brief GET DATA.
 *
 * @param tag Tag.
 *
 * @return Status word.
 */
static uint16_t test_get_data(uint16_t tag)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_GET_DATA, (uint8_t)(tag >> 8), (uint8_t)tag,
			    NULL, 0U);
}

/**
 * @brief PUT DATA.
 *
 * @param tag Tag.
 * @param data Value, NULL for none.
 * @param length Length of the value.
 *
 * @return Status word.
 */
static uint16_t test_put_data(uint16_t tag, const void *data, size_t length)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, (uint8_t)(tag >> 8), (uint8_t)tag,
			    data, length);
}

/**
 * @brief SELECT DATA of an occurrence of the cardholder certificates.
 *
 * @param occurrence Occurrence: 0 AUT, 1 DEC, 2 SIG.
 *
 * @return Status word.
 */
static uint16_t test_select_certificate(uint8_t occurrence)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT_DATA, occurrence,
			    TOKEN_OPENPGP_SELECT_DATA_NEXT_OCCURRENCE, test_certificate_reference,
			    sizeof(test_certificate_reference));
}

/**
 * @brief VERIFY a PIN.
 *
 * @param reference P2: 82 or 83.
 * @param pin PIN.
 */
static void test_verify(uint8_t reference, const char *pin)
{
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_PRESENT,
				   reference, pin, strlen(pin)),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/**
 * @brief Set the first PINs of the tests, as the setup of the module does.
 */
static void test_set_up(void)
{
	const struct token_setup_pins pins = {
		.user_pin = (const uint8_t *)TEST_USER_PIN,
		.user_pin_length = strlen(TEST_USER_PIN),
		.admin_pin = (const uint8_t *)TEST_ADMIN_PIN,
		.admin_pin_length = strlen(TEST_ADMIN_PIN),
	};

	zassert_ok(token_store_load());
	zassert_ok(token_pin_set_up(&pins));
}

/**
 * @brief Before each test: a paired and configured unit in the factory state, a selected
 * application.
 *
 * @param fixture Unused.
 */
static void openpgp_data_before(void *fixture)
{
	static const uint8_t name[] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01};

	ARG_UNUSED(fixture);

	fake_crypto_reset();
	token_store_forget();
	token_openpgp_reset(&test_session);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT, TOKEN_OPENPGP_SELECT_BY_NAME,
				   TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE, name, sizeof(name)),
		      TOKEN_APDU_STATUS_SUCCESS);
	for (size_t index = 0U; index < sizeof(test_certificate); index++) {
		test_certificate[index] = (uint8_t)(index * 5U + 3U);
	}
}

ZTEST_SUITE(token_openpgp_data, NULL, NULL, openpgp_data_before, NULL, NULL);

/** @verifies FR-04 */
ZTEST(token_openpgp_data, test_factory_state_gives_its_data_objects)
{
	static const uint8_t pw_status[] = {0x00, 0x7F, 0x7F, 0x7F, 0x03, 0x00, 0x03};

	zassert_equal(test_get_data(TOKEN_DATA_TAG_APPLICATION), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 255U);
	zassert_equal(test_data[0], 0x6EU);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_PW_STATUS), TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(test_data, pw_status, sizeof(pw_status));
	zassert_equal(test_get_data(TOKEN_DATA_TAG_AID), TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(test_data, token_openpgp_aid(), TOKEN_OPENPGP_AID_SIZE);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_HISTORICAL_BYTES), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, TOKEN_APDU_HISTORICAL_BYTES_SIZE);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_URL), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 0U);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_CERTIFICATE), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 0U);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);

	/* Nothing is written before the PINs. */
	zassert_equal(test_put_data(TOKEN_DATA_TAG_URL, "https://", 8U),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_CERTIFICATE, test_certificate, 10U),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_put_data(0x0101U, "x", 1U), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_data, test_unit_not_paired_gives_the_factory_state)
{
	test_set_up();
	token_store_forget();
	fake_crypto.paired = false;

	zassert_equal(test_get_data(TOKEN_DATA_TAG_PW_STATUS), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_data[4], 3U);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_CERTIFICATE), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 0U);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_UNCHANGED);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_data, test_data_objects_need_their_pins)
{
	test_set_up();

	/* PW3 for the cardholder related data and the certificates. */
	zassert_equal(test_put_data(TOKEN_DATA_TAG_NAME, "Doe<<Joe", 8U),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_CERTIFICATE, test_certificate, 10U),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_NAME, "Doe<<Joe", 8U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_NAME), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 8U);
	zassert_mem_equal(test_data, "Doe<<Joe", 8U);

	/* 0101 and 0103 with PW1 (82); 0103 is read with it too, 0104 with PW3. */
	zassert_equal(test_put_data(0x0101U, "one", 3U),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_get_data(0x0103U), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN);
	zassert_equal(test_put_data(0x0101U, "one", 3U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_put_data(0x0103U, "three", 5U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_get_data(0x0103U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(test_data, "three", 5U);
	zassert_equal(test_put_data(0x0104U, "four", 4U), TOKEN_APDU_STATUS_SUCCESS);

	/* Without PW3, 0104 is neither read nor written; 0101 is read by anyone. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_RESET,
				   TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, NULL, 0U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_get_data(0x0104U), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_put_data(0x0102U, "two", 3U),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	token_openpgp_reset(&test_session);
	test_session.selected = true;
	zassert_equal(test_get_data(0x0101U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(test_data, "one", 3U);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_data, test_data_objects_are_kept_by_the_secure_element)
{
	test_set_up();
	test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_LOGIN_DATA, "joe", 3U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_PW_STATUS, "\x01", 1U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_put_data(0x00D7U, "\x01\x20", 2U), TOKEN_APDU_STATUS_SUCCESS);

	/* Read again from the secure element. */
	token_store_forget();
	zassert_equal(test_get_data(TOKEN_DATA_TAG_LOGIN_DATA), TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(test_data, "joe", 3U);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_PW_STATUS), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_data[0], 1U);
	zassert_equal(test_get_data(0x00D7U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_data[0], 1U);

	/* Erased by empty data. */
	zassert_equal(test_put_data(TOKEN_DATA_TAG_LOGIN_DATA, NULL, 0U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_LOGIN_DATA), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 0U);
}

/** @verifies SW-06 */
ZTEST(token_openpgp_data, test_malformed_data_objects_are_refused)
{
	test_set_up();
	test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN);

	zassert_equal(test_get_data(0x7F66U), TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_get_data(0x00D3U), TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_APPLICATION, "x", 1U),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_put_data(0x1234U, "x", 1U), TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_SEX, "12", 2U), TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_put_data(0x00D6U, "\x05\x20", 2U), TOKEN_APDU_STATUS_WRONG_DATA);

	/* A flag on until a factory reset. */
	zassert_equal(test_put_data(0x00D6U, "\x02\x20", 2U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_put_data(0x00D6U, "\x00\x20", 2U),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
}

/** @verifies FR-05 */
ZTEST(token_openpgp_data, test_certificates_of_the_three_keys)
{
	test_set_up();
	test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN);

	/* Without SELECT DATA: the first occurrence, AUT. */
	zassert_equal(test_put_data(TOKEN_DATA_TAG_CERTIFICATE, test_certificate, 100U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_select_certificate(2U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_CERTIFICATE, test_certificate,
				    sizeof(test_certificate)),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* GET DATA, then GET NEXT DATA: AUT, DEC (empty), SIG, then none. */
	zassert_equal(test_select_certificate(0U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_CERTIFICATE), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 100U);
	zassert_mem_equal(test_data, test_certificate, 100U);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GET_NEXT_DATA, 0x7FU, 0x21U, NULL, 0U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 0U);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GET_NEXT_DATA, 0x7FU, 0x21U, NULL, 0U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, sizeof(test_certificate));
	zassert_mem_equal(test_data, test_certificate, sizeof(test_certificate));
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GET_NEXT_DATA, 0x7FU, 0x21U, NULL, 0U),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);

	/* Erased by empty data. */
	zassert_equal(test_select_certificate(2U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_CERTIFICATE, NULL, 0U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_CERTIFICATE), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 0U);

	/* SELECT of the application selects the first occurrence again. */
	zassert_equal(test_select_certificate(1U), TOKEN_APDU_STATUS_SUCCESS);
	token_openpgp_reset(&test_session);
	zassert_equal(test_session.certificate_occurrence, 0U);
}

/** @verifies FR-05 */
ZTEST(token_openpgp_data, test_certificate_length_is_written_last)
{
	const size_t length_offset = TOKEN_STORE_CERTIFICATES_OFFSET;

	test_set_up();
	test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_CERTIFICATE, test_certificate, 100U),
		      TOKEN_APDU_STATUS_SUCCESS);
	fake_crypto_clear_log();

	zassert_equal(test_put_data(TOKEN_DATA_TAG_CERTIFICATE, test_certificate, 200U),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* The length set to 0, the certificate, then its length. */
	zassert_equal(fake_crypto.log_count, 3U);
	zassert_equal(fake_crypto.log[0].offset, length_offset);
	zassert_equal(fake_crypto.log[0].first_byte, 0U);
	zassert_equal(fake_crypto.log[1].offset,
		      length_offset + TOKEN_STORE_CERTIFICATE_LENGTH_SIZE);
	zassert_equal(fake_crypto.log[1].length, 200U);
	zassert_equal(fake_crypto.log[2].offset, length_offset);
	zassert_equal(sys_get_be16(&fake_crypto.zone_1[length_offset]), 200U);

	/* A failure on the certificate leaves no certificate, never a part of one. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 1U);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_CERTIFICATE, test_certificate, 300U),
		      TOKEN_APDU_STATUS_MEMORY_FAILURE);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_CERTIFICATE), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 0U);
}

/** @verifies SW-06 */
ZTEST(token_openpgp_data, test_malformed_select_data_is_refused)
{
	static const uint8_t other_tag[] = {0x60, 0x04, 0x5C, 0x02, 0x00, 0x6E};
	static const uint8_t short_list[] = {0x60, 0x03, 0x5C, 0x01, 0x6E};

	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT_DATA, 0x00U, 0x00U,
				   test_certificate_reference, sizeof(test_certificate_reference)),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_select_certificate(3U), TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT_DATA, 0x01U,
				   TOKEN_OPENPGP_SELECT_DATA_NEXT_OCCURRENCE, other_tag,
				   sizeof(other_tag)),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT_DATA, 0x01U,
				   TOKEN_OPENPGP_SELECT_DATA_NEXT_OCCURRENCE, short_list,
				   sizeof(short_list)),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GET_NEXT_DATA, 0x00U, 0x6EU, NULL, 0U),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_session.certificate_occurrence, 0U);
}

/** @verifies FR-05 */
ZTEST(token_openpgp_data, test_faults_of_the_certificates_and_the_data_objects)
{
	test_set_up();
	test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN);

	/* A length that no certificate has. */
	sys_put_be16(TOKEN_STORE_CERTIFICATE_SIZE_MAX + 1U,
		     &fake_crypto.zone_1[TOKEN_STORE_CERTIFICATES_OFFSET]);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_CERTIFICATE),
		      TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	zassert_equal(test_length, 0U);

	/* A read that fails. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_READ, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_get_data(TOKEN_DATA_TAG_CERTIFICATE),
		      TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	token_store_forget();
	zassert_equal(test_get_data(TOKEN_DATA_TAG_APPLICATION),
		      TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	fake_crypto_fail(FAKE_CRYPTO_CALL_READ, PSA_SUCCESS, 0U);

	/* An update that fails. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_URL, "https://", 8U),
		      TOKEN_APDU_STATUS_MEMORY_FAILURE);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
}
