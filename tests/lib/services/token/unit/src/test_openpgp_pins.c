/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the PIN commands of the OpenPGP application (VERIFY, CHANGE
 * REFERENCE DATA, RESET RETRY COUNTER, PUT DATA of the resetting code), on a fake of the
 * cryptographic interface.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/token.h>

#include "fake_crypto.h"
#include "token_apdu.h"
#include "token_area.h"
#include "token_openpgp.h"
#include "token_pin.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN      "123456"
#define TEST_ADMIN_PIN     "12345678"
#define TEST_RESETTING_PIN "87654321"
#define TEST_NEW_USER_PIN  "654321"

/* Status word of VERIFY without data for a PIN not verified with 3 retries. */
#define TEST_THREE_RETRIES (TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | 3U)

/* Application of the session of the tests. */
static struct token_openpgp_session test_session;

/* Response buffer of the tests. */
static uint8_t test_data[TOKEN_APDU_DATA_SIZE_MAX];

/* Health of the last response. */
static enum token_openpgp_health test_health;

/**
 * @brief Run a command of the application.
 *
 * @param instruction Instruction.
 * @param parameter_1 P1.
 * @param parameter_2 P2.
 * @param data Data field as text, NULL without data.
 *
 * @return Status word of the response.
 */
static uint16_t test_command(uint8_t instruction, uint8_t parameter_1, uint8_t parameter_2,
			     const char *data)
{
	const struct token_apdu_command command = {
		.instruction = instruction,
		.parameter_1 = parameter_1,
		.parameter_2 = parameter_2,
		.data = (const uint8_t *)data,
		.data_length = (data == NULL) ? 0U : strlen(data),
	};
	struct token_openpgp_response response = {
		.data = test_data,
		.size = sizeof(test_data),
		.health = TOKEN_OPENPGP_HEALTH_FAULTY,
	};

	token_openpgp_handle(&test_session, &command, &response);
	zassert_equal(response.length, 0U);
	test_health = response.health;

	return response.status_word;
}

/**
 * @brief VERIFY.
 *
 * @param reference P2: 81, 82 or 83.
 * @param pin PIN as text, NULL without data.
 *
 * @return Status word.
 */
static uint16_t test_verify(uint8_t reference, const char *pin)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_PRESENT,
			    reference, pin);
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
 * @brief Select the application of the session.
 */
static void test_select(void)
{
	static const uint8_t name[] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01};
	const struct token_apdu_command command = {
		.instruction = TOKEN_OPENPGP_INSTRUCTION_SELECT,
		.parameter_1 = TOKEN_OPENPGP_SELECT_BY_NAME,
		.parameter_2 = TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE,
		.data = name,
		.data_length = sizeof(name),
	};
	struct token_openpgp_response response = {
		.data = test_data,
		.size = sizeof(test_data),
	};

	token_openpgp_handle(&test_session, &command, &response);
	zassert_equal(response.status_word, TOKEN_APDU_STATUS_SUCCESS);
}

/**
 * @brief Before each test: a paired and configured unit in the factory state, a selected
 * application.
 *
 * @param fixture Unused.
 */
static void openpgp_pins_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_crypto_reset();
	token_store_forget();
	token_openpgp_reset(&test_session);
	test_select();
}

ZTEST_SUITE(token_openpgp_pins, NULL, NULL, openpgp_pins_before, NULL, NULL);

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_factory_state_refuses_the_pin_commands)
{
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, NULL),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA, 0x00U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   TEST_USER_PIN TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(
		test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00U, 0xD3U, TEST_RESETTING_PIN),
		TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);

	/* Nothing to forget: VERIFY with P1 FF still answers. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_RESET,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_UNCHANGED);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_unit_not_paired_stays_in_the_factory_state)
{
	test_set_up();
	token_store_forget();
	fake_crypto.paired = false;

	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	/* Not a fault. */
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_UNCHANGED);
}

/** @verifies SW-06 */
ZTEST(token_openpgp_pins, test_pin_commands_need_the_selection)
{
	test_set_up();
	token_openpgp_reset(&test_session);

	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_MAC], 2U);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_verify_presents_the_pins)
{
	test_set_up();

	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL), TEST_THREE_RETRIES);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	zassert_true(test_session.user_pin_verified);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* 81 and 82 are verified each on its own. */
	zassert_false(test_session.user_pin_signature_verified);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TEST_THREE_RETRIES);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(test_session.user_pin_signature_verified);

	/* PW3. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, NULL),
		      TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | 2U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(test_session.admin_pin_verified);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_verify_ends_the_verification)
{
	test_set_up();
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* P1 FF. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_RESET,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_false(test_session.user_pin_verified);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL), TEST_THREE_RETRIES);

	/* A wrong PIN. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_false(test_session.user_pin_verified);

	/* The end of the session. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	token_openpgp_reset(&test_session);
	zassert_false(test_session.admin_pin_verified);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_three_wrong_pins_block_the_pin)
{
	test_set_up();

	for (uint8_t retries = 2U; retries < 3U; retries--) {
		zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_NEW_USER_PIN),
			      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
		zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
			      TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | retries);
	}

	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED);
	zassert_false(test_session.user_pin_verified);

	/* PW3 is not blocked. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(token_openpgp_pins, test_malformed_verify_is_refused)
{
	char too_long[TOKEN_PIN_SIZE_MAX + 2U];

	(void)memset(too_long, 'a', sizeof(too_long) - 1U);
	too_long[sizeof(too_long) - 1U] = '\0';
	test_set_up();

	zassert_equal(test_verify(0x84U, TEST_USER_PIN), TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, 0x01U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_RESET,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, too_long),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);

	/* None of them counted a wrong PIN. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL), TEST_THREE_RETRIES);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_change_reference_data_changes_the_pin)
{
	test_set_up();

	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA, 0x00U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   TEST_USER_PIN TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* PW3, to a longer one. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA, 0x00U,
				   TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN "admin-pin-2"),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, "admin-pin-2"),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_change_reference_data_checks_both_pins)
{
	test_set_up();

	/* A wrong current PIN is counted. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA, 0x00U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   "000000" TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	/* Data shorter than the current PIN: a wrong PIN too. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA, 0x00U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, "12345"),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | 1U);

	/* A right current PIN with a new one that is too short: the PIN stays. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA, 0x00U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   TEST_USER_PIN "12345"),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* Wrong parameters: PW1 is 81 only, P1 is 00 only. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA, 0x00U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN,
				   TEST_USER_PIN TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA, 0x01U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   TEST_USER_PIN TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_admin_pin_resets_the_user_pin)
{
	test_set_up();
	for (int attempt = 0; attempt < 3; attempt++) {
		(void)test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, "000000");
	}

	/* Not without PW3. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);

	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, "12345"),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* Unblocked, with the new value. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL), TEST_THREE_RETRIES);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_resetting_code_resets_the_user_pin)
{
	test_set_up();

	/* Not set: blocked. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_WITH_RESETTING_CODE,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   TEST_RESETTING_PIN TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED);

	/* Set with PUT DATA after PW3. */
	zassert_equal(
		test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00U, 0xD3U, TEST_RESETTING_PIN),
		TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00U, 0xD3U, "1234567"),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(
		test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00U, 0xD3U, TEST_RESETTING_PIN),
		TOKEN_APDU_STATUS_SUCCESS);
	token_openpgp_reset(&test_session);
	test_select();

	/* A wrong resetting code is counted; the right one gives a new PW1. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_WITH_RESETTING_CODE,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   "00000000" TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_WITH_RESETTING_CODE,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   TEST_RESETTING_PIN "12345"),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_WITH_RESETTING_CODE,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   TEST_RESETTING_PIN TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* Erased by empty data. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00U, 0xD3U, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_WITH_RESETTING_CODE,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
				   TEST_RESETTING_PIN TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED);
}

/** @verifies SW-06 */
ZTEST(token_openpgp_pins, test_malformed_reset_retry_counter_is_refused)
{
	test_set_up();

	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
				   TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER, 0x01U,
				   TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(
		test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00U, 0xD4U, TEST_RESETTING_PIN),
		TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_command(0xFFU, 0x00U, 0x00U, NULL),
		      TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_pins, test_faults_of_the_secure_element)
{
	test_set_up();

	/* The count of a wrong presentation is not stored: memory failure. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_MEMORY_FAILURE);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	zassert_false(test_session.user_pin_verified);

	/* The area cannot be read. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	fake_crypto_fail(FAKE_CRYPTO_CALL_READ, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);

	/* The HMAC of a new PIN. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_READ, PSA_SUCCESS, 0U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	fake_crypto_fail(FAKE_CRYPTO_CALL_MAC, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(
		test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00U, 0xD3U, TEST_RESETTING_PIN),
		TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);

	/* A stopped crypto service is not a fault of the token. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_MAC, PSA_ERROR_BAD_STATE, 0U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
}
