/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service: the factory reset of the OpenPGP card on the
 * STSAFE-A120 emulator, through command APDUs (TERMINATE DF, ACTIVATE FILE), with the
 * confirmation of the user, and its end after a power loss.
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
#include <tessera/crypto_interface.h>
#include <tessera/security_log.h>
#include <tessera/test/security_log_reports.h>
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_integration.h"
#include "token_key.h"
#include "token_openpgp.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* Command APDUs of the tests. */
static const uint8_t test_terminate[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_TERMINATE_DF, 0x00, 0x00};
static const uint8_t test_activate[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_ACTIVATE_FILE, 0x00, 0x00};
static const uint8_t test_select[] = {0x00,
				      TOKEN_OPENPGP_INSTRUCTION_SELECT,
				      TOKEN_OPENPGP_SELECT_BY_NAME,
				      0x00,
				      0x06,
				      0xD2,
				      0x76,
				      0x00,
				      0x01,
				      0x24,
				      0x01};
static const uint8_t test_get_data[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x00, 0x6E, 0x00};
static const uint8_t test_generate_signature[] = {0x00,
						  TOKEN_OPENPGP_INSTRUCTION_GENERATE,
						  TOKEN_OPENPGP_GENERATE_NEW,
						  0x00,
						  0x02,
						  0xB6,
						  0x00,
						  0x00};
static const uint8_t test_read_signature[] = {0x00,
					      TOKEN_OPENPGP_INSTRUCTION_GENERATE,
					      TOKEN_OPENPGP_GENERATE_READ,
					      0x00,
					      0x02,
					      0xB6,
					      0x00,
					      0x00};

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *lifecycle_setup(void)
{
	token_integration_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired and configured, the PINs of the tests, a
 * signature key, and a session with the application selected and PW3 verified.
 *
 * @param fixture Unused.
 */
static void lifecycle_before(void *fixture)
{
	ARG_UNUSED(fixture);

	token_integration_new_secure_element(true, true);
	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
	token_integration_open_session();
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_ok(token_integration_run(TOKEN_OPERATION_COMMAND, test_generate_signature,
					 sizeof(test_generate_signature)));
}

/**
 * @brief After each test: no session, no pending request.
 *
 * @param fixture Unused.
 */
static void lifecycle_after(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)token_release(TOKEN_TRANSPORT_USB);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	token_integration_purge_events();
}

/**
 * @brief Run a command APDU and give the status word at the end of its answer.
 *
 * @param command Command APDU.
 * @param length Length of the command.
 *
 * @return Status word.
 */
static uint16_t test_transmit(const uint8_t *command, size_t length)
{
	zassert_ok(token_integration_run(TOKEN_OPERATION_COMMAND, command, length));
	zassert_true(token_integration_answer_length >= TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(&token_integration_answer[token_integration_answer_length -
						      TOKEN_APDU_STATUS_WORD_SIZE]);
}

/**
 * @brief Submit TERMINATE DF and wait until the token asks the user for the factory reset.
 */
static void test_submit_terminate(void)
{
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_COMMAND, test_terminate,
				sizeof(test_terminate)));
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET);
}

/**
 * @brief Take the answer of the command that was submitted, a bare status word.
 *
 * @return Status word.
 */
static uint16_t test_take_status_word(void)
{
	zassert_ok(token_integration_take());
	zassert_equal(token_integration_answer_length, TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(token_integration_answer);
}

/**
 * @brief Check that the private key slot of the signature key of the secure element is empty.
 */
static void test_signature_slot_is_empty(void)
{
	uint8_t public_key[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t length = 0U;

	zassert_equal(tessera_crypto_export_public_key(
			      TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TOKEN_KEY_SLOT_SIGNATURE),
			      public_key, sizeof(public_key), &length),
		      PSA_ERROR_INVALID_HANDLE);
}

/**
 * @brief Bring the terminated card back to its factory state, set it up again, and check that its
 * keys are gone.
 */
static void test_activate_and_set_up_again(void)
{
	zassert_equal(test_transmit(test_activate, sizeof(test_activate)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(token_integration_read_setup().factory);

	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
	token_integration_open_session();
	zassert_equal(test_transmit(test_read_signature, sizeof(test_read_signature)),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
}

/**
 * @brief Check the last step of a factory reset of the token in the security event log.
 *
 * @param step Expected step, an enum security_log_factory_reset.
 */
static void test_assert_last_factory_reset(uint32_t step)
{
	struct test_security_log_report report;

	zassert_true(test_security_log_reports_last_of(SECURITY_LOG_EVENT_FACTORY_RESET,
						       SECURITY_LOG_FUNCTION_TOKEN, &report));
	zassert_equal(report.value, step);
}

ZTEST_SUITE(token_lifecycle, NULL, lifecycle_setup, lifecycle_before, lifecycle_after, NULL);

/** @verifies REG-08, FW-25 */
ZTEST(token_lifecycle, test_factory_reset_waits_for_the_button)
{
	struct token_event_message event;

	/* TERMINATE DF waits for the user, whatever the user interaction flags. */
	test_submit_terminate();
	zassert_equal(token_integration_next_event(&event, TOKEN_INTEGRATION_SILENCE), -EAGAIN);

	/* A short press: the card is terminated and erased. */
	token_integration_publish_request_outcome(APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET,
						  APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SUCCESS);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_signature_slot_is_empty();

	/* Terminated: SELECT warns, and only ACTIVATE FILE is taken. */
	zassert_equal(test_transmit(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_TERMINATED);
	zassert_equal(test_transmit(test_get_data, sizeof(test_get_data)),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_false(token_integration_read_setup().factory);
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_FACTORY_RESET,
							 SECURITY_LOG_FUNCTION_TOKEN),
		      1U);
	test_assert_last_factory_reset(SECURITY_LOG_FACTORY_RESET_ERASED);

	test_activate_and_set_up_again();
	test_assert_last_factory_reset(SECURITY_LOG_FACTORY_RESET_ACTIVATED);
}

/** @verifies REG-08 */
ZTEST(token_lifecycle, test_factory_reset_without_confirmation_keeps_the_card)
{
	/* Rejected: nothing is erased. */
	test_submit_terminate();
	token_integration_publish_request_outcome(APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET,
						  APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);
	zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SECURITY_ISSUE);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	zassert_equal(test_transmit(test_read_signature, sizeof(test_read_signature)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_transmit(test_get_data, sizeof(test_get_data)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_FACTORY_RESET,
							 SECURITY_LOG_FUNCTION_TOKEN),
		      0U, "nothing erased");

	/* The outcome of another request does not end the wait. */
	test_submit_terminate();
	token_integration_publish_presence_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET);
	token_integration_publish_request_outcome(APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET,
						  APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_equal(test_take_status_word(), TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies REG-08, FW-25 */
ZTEST(token_lifecycle, test_erase_cut_by_a_power_loss_finishes_at_the_next_start)
{
	static const uint8_t terminating = TOKEN_AREA_LIFE_CYCLE_TERMINATING;

	/* The power fails right after the terminating state was recorded. */
	zassert_equal(tessera_crypto_update_data_zone(TOKEN_AREA_DATA_ZONE,
						      TOKEN_AREA_ZONE_OFFSET +
							      TOKEN_AREA_HEADER_OFFSET +
							      TOKEN_AREA_LIFE_CYCLE_OFFSET,
						      &terminating, sizeof(terminating)),
		      PSA_SUCCESS);
	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	token_integration_wait_for_availability(false);

	/* The next start finishes the erase. */
	token_integration_return_to_run();
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(test_transmit(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_TERMINATED);
	test_signature_slot_is_empty();
	test_assert_last_factory_reset(SECURITY_LOG_FACTORY_RESET_COMPLETED_AFTER_POWER_LOSS);

	test_activate_and_set_up_again();
}
