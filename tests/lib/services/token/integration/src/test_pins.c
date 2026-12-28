/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service: the PINs of the OpenPGP card on the STSAFE-A120
 * emulator, through command APDUs.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/security_log.h>
#include <tessera/test/security_log_reports.h>
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_integration.h"
#include "token_openpgp.h"

/* PINs of the tests. */
#define TEST_USER_PIN     "123456"
#define TEST_ADMIN_PIN    "12345678"
#define TEST_NEW_USER_PIN "654321"
#define TEST_WRONG_PIN    "000000"

/* Transfers refused to make the secure element fail every command of a test. */
#define TEST_REFUSED_TRANSFERS 1000U

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *pins_setup(void)
{
	token_integration_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired and configured, the PINs of the tests,
 * and a session with the application selected.
 *
 * @param fixture Unused.
 */
static void pins_before(void *fixture)
{
	ARG_UNUSED(fixture);

	token_integration_new_secure_element(true, true);
	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
	token_integration_open_session();
}

/**
 * @brief After each test: the secure element answers, no session.
 *
 * @param fixture Unused.
 */
static void pins_after(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_refuse_next_transfers(token_integration_emulator, 0U);
	(void)token_release(TOKEN_TRANSPORT_USB);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
}

/**
 * @brief Restart the badge as far as the token sees it: the application leaves Run, the crypto
 * service releases the secure element, the token drops its copy of the OpenPGP area and its
 * sessions; then Run again, and a new session.
 */
static void test_restart(void)
{
	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	token_integration_wait_for_availability(false);
	token_integration_return_to_run();
	token_integration_open_session();
}

/**
 * @brief Check the wrong and blocked PINs that the token recorded in the security event log.
 *
 * @param pin PIN, an enum security_log_pin.
 * @param wrong Wrong PINs recorded.
 * @param last_retries Retries left of the last wrong PIN recorded.
 * @param blocked Blocked PINs recorded.
 */
static void test_assert_pin_events(uint8_t pin, size_t wrong, uint32_t last_retries, size_t blocked)
{
	struct test_security_log_report report;

	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_WRONG, pin), wrong);
	zassert_true(test_security_log_reports_last_of(SECURITY_LOG_EVENT_PIN_WRONG, pin, &report));
	zassert_equal(report.value, last_retries);
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_BLOCKED, pin),
		      blocked);
}

/**
 * @brief Check the last change of a PIN that the token recorded in the security event log.
 *
 * @param pin PIN, an enum security_log_pin.
 * @param change Expected change, an enum security_log_pin_change.
 */
static void test_assert_pin_changed(uint8_t pin, uint32_t change)
{
	struct test_security_log_report report;

	zassert_true(
		test_security_log_reports_last_of(SECURITY_LOG_EVENT_PIN_CHANGED, pin, &report),
		"no change of PIN %u recorded", pin);
	zassert_equal(report.value, change);
}

ZTEST_SUITE(token_pins, NULL, pins_setup, pins_before, pins_after, NULL);

/** @verifies REG-08, FW-25 */
ZTEST(token_pins, test_wrong_pins_are_kept_across_a_restart)
{
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_WRONG_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_WRONG_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);

	test_restart();

	/* The secure element kept the two wrong PINs: one retry left. */
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | 1U);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_WRONG_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);

	test_restart();

	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED);

	/* Security event log: two wrong PINs with their retries, the third one blocks PW1, and the
	 * presentation of the blocked PIN is not an event.
	 */
	test_assert_pin_events(SECURITY_LOG_PIN_TOKEN_USER, 2U, 1U, 1U);
}

/** @verifies REG-08 */
ZTEST(token_pins, test_verified_pins_end_with_the_session)
{
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* Powered off and on. */
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
	token_integration_open_session();
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | 3U);
}

/** @verifies REG-08, FW-25 */
ZTEST(token_pins, test_admin_pin_unblocks_the_user_pin)
{
	/* RESET RETRY COUNTER after PW3 with a new PW1. */
	static const uint8_t reset_retry_counter[] = {0x00,
						      TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER,
						      TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN,
						      TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
						      0x06,
						      '6',
						      '5',
						      '4',
						      '3',
						      '2',
						      '1'};

	for (int attempt = 0; attempt < 3; attempt++) {
		(void)token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_WRONG_PIN);
	}
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED);

	zassert_equal(
		token_integration_status_word(reset_retry_counter, sizeof(reset_retry_counter)),
		TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(
		token_integration_status_word(reset_retry_counter, sizeof(reset_retry_counter)),
		TOKEN_APDU_STATUS_SUCCESS);

	test_restart();

	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_assert_pin_changed(SECURITY_LOG_PIN_TOKEN_USER,
				SECURITY_LOG_PIN_CHANGE_RESET_WITH_ADMIN_PIN);
}

/** @verifies REG-08, FW-25 */
ZTEST(token_pins, test_changed_pin_is_stored)
{
	/* CHANGE REFERENCE DATA of PW1: the current PIN, then the new one. */
	static const uint8_t change[] = {0x00,
					 TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA,
					 TOKEN_OPENPGP_CHANGE_CURRENT_AND_NEW,
					 TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE,
					 0x0C,
					 '1',
					 '2',
					 '3',
					 '4',
					 '5',
					 '6',
					 '6',
					 '5',
					 '4',
					 '3',
					 '2',
					 '1'};

	zassert_equal(token_integration_status_word(change, sizeof(change)),
		      TOKEN_APDU_STATUS_SUCCESS);

	test_restart();

	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_NEW_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_assert_pin_changed(SECURITY_LOG_PIN_TOKEN_USER, SECURITY_LOG_PIN_CHANGE_CHANGED);
}

/** @verifies FW-25 */
ZTEST(token_pins, test_resetting_code_set_and_cleared_by_the_admin_is_recorded)
{
	/* PUT DATA of the resetting code: 8 characters, then none. */
	static const uint8_t set_code[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_PUT_DATA,
					   0x00, (uint8_t)TOKEN_OPENPGP_TAG_RESETTING_CODE,
					   0x08, '8',
					   '7',  '6',
					   '5',  '4',
					   '3',  '2',
					   '1'};
	static const uint8_t clear_code[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, 0x00,
					     (uint8_t)TOKEN_OPENPGP_TAG_RESETTING_CODE};

	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	zassert_equal(token_integration_status_word(set_code, sizeof(set_code)),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_assert_pin_changed(SECURITY_LOG_PIN_TOKEN_RESETTING_CODE, SECURITY_LOG_PIN_CHANGE_SET);

	zassert_equal(token_integration_status_word(clear_code, sizeof(clear_code)),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_assert_pin_changed(SECURITY_LOG_PIN_TOKEN_RESETTING_CODE,
				SECURITY_LOG_PIN_CHANGE_CLEARED);
}

/** @verifies REG-08 */
ZTEST(token_pins, test_fault_of_the_secure_element_clears_the_health)
{
	zassert_true(token_integration_wait_for_health(true));

	/* The count of the wrong PIN cannot be stored: memory failure. */
	stsafe_a120_emulator_refuse_next_transfers(token_integration_emulator,
						   TEST_REFUSED_TRANSFERS);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_MEMORY_FAILURE);
	zassert_true(token_integration_wait_for_health(false));
	stsafe_a120_emulator_refuse_next_transfers(token_integration_emulator, 0U);

	/* The secure element answers again: the next access restores the health. */
	token_integration_new_secure_element(true, true);
	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
	zassert_true(token_integration_wait_for_health(true));
}
