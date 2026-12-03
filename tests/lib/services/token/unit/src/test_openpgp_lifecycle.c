/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the commands of the life cycle of the OpenPGP application
 * (TERMINATE DF, ACTIVATE FILE) and the terminated card, on a fake of the cryptographic
 * interface.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/token.h>

#include "fake_crypto.h"
#include "token_apdu.h"
#include "token_area.h"
#include "token_data.h"
#include "token_key.h"
#include "token_openpgp.h"
#include "token_pin.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* Length of the wrong PINs that GnuPG presents to block PW1 and PW3 before a factory reset. */
#define TEST_GNUPG_WRONG_PIN_SIZE 32U

/* Byte of the wrong PINs of GnuPG. */
#define TEST_GNUPG_WRONG_PIN_BYTE 0x40U

/* Name of the OpenPGP application for SELECT. */
static const uint8_t test_name[] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01};

/* Name of another application. */
static const uint8_t test_other_name[] = {0xA0, 0x00, 0x00, 0x03, 0x08, 0x00};

/* Application of the session of the tests. */
static struct token_openpgp_session test_session;

/* Response data of the last command. */
static uint8_t test_data[TOKEN_APDU_DATA_SIZE_MAX];

/* Health and confirmation of the last response. */
static enum token_openpgp_health test_health;
static enum token_openpgp_confirmation test_confirmation;

/**
 * @brief Run a command of the application, before or after the confirmation of the user.
 *
 * @param instruction Instruction.
 * @param parameter_1 P1.
 * @param parameter_2 P2.
 * @param data Data field, NULL without data.
 * @param data_length Length of the data field.
 * @param confirmed The user confirmed the command: token_openpgp_handle_confirmed().
 *
 * @return Status word of the response.
 */
static uint16_t test_run(uint8_t instruction, uint8_t parameter_1, uint8_t parameter_2,
			 const void *data, size_t data_length, bool confirmed)
{
	const struct token_apdu_command command = {
		.instruction = instruction,
		.parameter_1 = parameter_1,
		.parameter_2 = parameter_2,
		.data = data,
		.data_length = data_length,
		.expected_length = TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX,
	};
	struct token_openpgp_response response = {
		.data = test_data,
		.size = sizeof(test_data),
		.confirmation = TOKEN_OPENPGP_CONFIRMATION_KEY_USE,
	};

	if (confirmed) {
		token_openpgp_handle_confirmed(&test_session, &command, &response);
	} else {
		token_openpgp_handle(&test_session, &command, &response);
	}
	test_health = response.health;
	test_confirmation = response.confirmation;

	return response.status_word;
}

/**
 * @brief Run a command of the application, before any confirmation.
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
	return test_run(instruction, parameter_1, parameter_2, data, data_length, false);
}

/**
 * @brief SELECT of the OpenPGP application.
 *
 * @return Status word.
 */
static uint16_t test_select(void)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT, TOKEN_OPENPGP_SELECT_BY_NAME,
			    TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE, test_name, sizeof(test_name));
}

/**
 * @brief TERMINATE DF.
 *
 * @param confirmed The user confirmed the command.
 *
 * @return Status word.
 */
static uint16_t test_terminate(bool confirmed)
{
	return test_run(TOKEN_OPENPGP_INSTRUCTION_TERMINATE_DF, 0x00U, 0x00U, NULL, 0U, confirmed);
}

/**
 * @brief ACTIVATE FILE.
 *
 * @return Status word.
 */
static uint16_t test_activate(void)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_ACTIVATE_FILE, 0x00U, 0x00U, NULL, 0U);
}

/**
 * @brief VERIFY a PIN.
 *
 * @param reference P2: 81, 82 or 83.
 * @param pin PIN, NULL to read the state of the PIN.
 *
 * @return Status word.
 */
static uint16_t test_verify(uint8_t reference, const char *pin)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_PRESENT,
			    reference, pin, (pin != NULL) ? strlen(pin) : 0U);
}

/**
 * @brief GET DATA of the application related data.
 *
 * @return Status word.
 */
static uint16_t test_get_data(void)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x00U,
			    (uint8_t)TOKEN_DATA_TAG_APPLICATION, NULL, 0U);
}

/**
 * @brief Set the first PINs of the tests, as the setup of the module does, and generate the
 * signature key.
 */
static void test_set_up(void)
{
	const struct token_setup_pins pins = {
		.user_pin = (const uint8_t *)TEST_USER_PIN,
		.user_pin_length = strlen(TEST_USER_PIN),
		.admin_pin = (const uint8_t *)TEST_ADMIN_PIN,
		.admin_pin_length = strlen(TEST_ADMIN_PIN),
	};
	uint8_t public_key[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t length = 0U;

	zassert_ok(token_store_load());
	zassert_ok(token_pin_set_up(&pins));
	zassert_ok(
		token_key_generate(TOKEN_KEY_SIGNATURE, public_key, sizeof(public_key), &length));
}

/**
 * @brief Whether the card is terminated, as the secure element keeps it.
 *
 * @return true for a terminating or terminated card.
 */
static bool test_card_is_terminated(void)
{
	token_store_forget();
	zassert_ok(token_store_load());

	return token_area_is_terminated(token_store_area());
}

/**
 * @brief Before each test: a paired and configured unit in the factory state, a selected
 * application.
 *
 * @param fixture Unused.
 */
static void openpgp_lifecycle_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_crypto_reset();
	token_store_forget();
	token_openpgp_reset(&test_session);
	zassert_equal(test_select(), TOKEN_APDU_STATUS_SUCCESS);
}

ZTEST_SUITE(token_openpgp_lifecycle, NULL, NULL, openpgp_lifecycle_before, NULL, NULL);

/** @verifies REG-08 */
ZTEST(token_openpgp_lifecycle, test_terminate_needs_pw3_or_its_block)
{
	const uint8_t data = 0x00U;

	/* The factory state has nothing to reset. */
	zassert_equal(test_terminate(false), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_confirmation, TOKEN_OPENPGP_CONFIRMATION_NONE);

	/* PW1 does not do. */
	test_set_up();
	zassert_equal(test_terminate(false), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_terminate(false), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_confirmation, TOKEN_OPENPGP_CONFIRMATION_NONE);

	/* Malformed. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_TERMINATE_DF, 0x01U, 0x00U, NULL, 0U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_TERMINATE_DF, 0x00U, 0x01U, NULL, 0U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_TERMINATE_DF, 0x00U, 0x00U, &data, 1U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);

	/* After PW3: the user must confirm, and nothing is written meanwhile. */
	fake_crypto_clear_log();
	(void)test_terminate(false);
	zassert_equal(test_confirmation, TOKEN_OPENPGP_CONFIRMATION_FACTORY_RESET);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_DESTROY], 0U);
	zassert_false(test_card_is_terminated());

	/* With PW3 blocked, in a new session. */
	token_openpgp_reset(&test_session);
	zassert_equal(test_select(), TOKEN_APDU_STATUS_SUCCESS);
	for (size_t attempt = 0U; attempt < TOKEN_AREA_PIN_RETRIES; attempt++) {
		zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, "87654321"),
			      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	}
	(void)test_terminate(false);
	zassert_equal(test_confirmation, TOKEN_OPENPGP_CONFIRMATION_FACTORY_RESET);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_lifecycle, test_confirmed_terminate_erases_the_card)
{
	const uint8_t data = 0x00U;

	test_set_up();
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	zassert_equal(test_terminate(true), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_confirmation, TOKEN_OPENPGP_CONFIRMATION_NONE);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	zassert_true(test_card_is_terminated());
	zassert_false(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);
	zassert_false(test_session.user_pin_signature_verified);
	zassert_false(test_session.user_pin_verified);
	zassert_false(test_session.admin_pin_verified);

	/* The terminated card: SELECT still selects it, with a warning. */
	zassert_equal(test_select(), TOKEN_APDU_STATUS_TERMINATED);
	zassert_true(test_session.selected);

	/* Another application is not found, without the warning. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT, TOKEN_OPENPGP_SELECT_BY_NAME,
				   TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE, test_other_name,
				   sizeof(test_other_name)),
		      TOKEN_APDU_STATUS_NOT_FOUND);

	/* Every other command but ACTIVATE FILE is refused. */
	zassert_equal(test_get_data(), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_terminate(false), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_confirmation, TOKEN_OPENPGP_CONFIRMATION_NONE);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x00U, NULL, 0U),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_ACTIVATE_FILE, 0x00U, 0x01U, NULL, 0U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_ACTIVATE_FILE, 0x01U, 0x00U, NULL, 0U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(
		test_command(TOKEN_OPENPGP_INSTRUCTION_ACTIVATE_FILE, 0x00U, 0x00U, &data, 1U),
		TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_true(test_card_is_terminated());

	/* ACTIVATE FILE: the factory state. */
	zassert_equal(test_activate(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_false(test_card_is_terminated());
	zassert_true(token_area_is_factory(token_store_area()));
	zassert_equal(test_select(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_get_data(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_lifecycle, test_gnupg_factory_reset)
{
	static const uint8_t references[] = {TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
					     TOKEN_OPENPGP_REFERENCE_ADMIN_PIN};
	uint8_t wrong_pin[TEST_GNUPG_WRONG_PIN_SIZE];

	test_set_up();
	(void)memset(wrong_pin, TEST_GNUPG_WRONG_PIN_BYTE, sizeof(wrong_pin));

	/* SELECT, PW1 and PW3 blocked with four wrong PINs each, TERMINATE DF, ACTIVATE FILE. */
	zassert_equal(test_select(), TOKEN_APDU_STATUS_SUCCESS);
	for (size_t index = 0U; index < ARRAY_SIZE(references); index++) {
		for (size_t attempt = 0U; attempt < TOKEN_AREA_PIN_RETRIES; attempt++) {
			zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY,
						   TOKEN_OPENPGP_VERIFY_PRESENT, references[index],
						   wrong_pin, sizeof(wrong_pin)),
				      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
		}
		zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY,
					   TOKEN_OPENPGP_VERIFY_PRESENT, references[index],
					   wrong_pin, sizeof(wrong_pin)),
			      TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED);
	}
	(void)test_terminate(false);
	zassert_equal(test_confirmation, TOKEN_OPENPGP_CONFIRMATION_FACTORY_RESET);
	zassert_equal(test_terminate(true), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_activate(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_false(test_card_is_terminated());
	zassert_true(token_area_is_factory(token_store_area()));

	/* A card left terminated: GnuPG reads 6285 at the selection, then sends ACTIVATE FILE. */
	test_set_up();
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_terminate(true), TOKEN_APDU_STATUS_SUCCESS);
	token_openpgp_reset(&test_session);
	zassert_equal(test_activate(), TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
	zassert_equal(test_select(), TOKEN_APDU_STATUS_TERMINATED);
	zassert_equal(test_activate(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(token_area_is_factory(token_store_area()));
}

/** @verifies REG-08 */
ZTEST(token_openpgp_lifecycle, test_activate_without_effect)
{
	/* The factory state. */
	zassert_equal(test_activate(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(token_area_is_factory(token_store_area()));

	/* An operational card keeps its PINs and keys. */
	test_set_up();
	fake_crypto_clear_log();
	zassert_equal(test_activate(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);

	/* A unit that is not paired. */
	token_store_forget();
	fake_crypto.paired = false;
	zassert_equal(test_select(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_activate(), TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies REG-08 */
ZTEST(token_openpgp_lifecycle, test_faults_of_the_factory_reset)
{
	test_set_up();
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* The erase stops: the card stays terminated, its erase not finished. */
	fake_crypto_clear_log();
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 2U);
	zassert_equal(test_terminate(true), TOKEN_APDU_STATUS_MEMORY_FAILURE);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	zassert_true(test_card_is_terminated());
	zassert_true(token_area_is_terminating(token_store_area()));
	zassert_equal(test_select(), TOKEN_APDU_STATUS_TERMINATED);

	/* ACTIVATE FILE finishes the erase. */
	zassert_equal(test_activate(), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	zassert_true(token_area_is_factory(token_store_area()));
	zassert_false(fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].present);
}
