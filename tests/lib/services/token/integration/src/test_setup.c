/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service: the setup of the first PINs, confirmed by the user, on
 * the STSAFE-A120 emulator.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/security_log.h>
#include <tessera/test/security_log_reports.h>
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_integration.h"
#include "token_openpgp.h"

/* PINs of the tests. */
#define TEST_USER_PIN      "123456"
#define TEST_ADMIN_PIN     "12345678"
#define TEST_RESETTING_PIN "87654321"

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *setup_setup(void)
{
	token_integration_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired and configured, the card in its factory
 * state.
 *
 * @param fixture Unused.
 */
static void setup_before(void *fixture)
{
	ARG_UNUSED(fixture);

	token_integration_new_secure_element(true, true);
}

/**
 * @brief After each test: no session, no confirmation of another requester.
 *
 * @param fixture Unused.
 */
static void setup_after(void *fixture)
{
	ARG_UNUSED(fixture);

	token_integration_publish_application_state(false);
	(void)token_release(TOKEN_TRANSPORT_USB);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
}

ZTEST_SUITE(token_setup, NULL, setup_setup, setup_before, setup_after, NULL);

/** @verifies REG-08, FW-25 */
ZTEST(token_setup, test_setup_waits_for_the_user_then_stores_the_pins)
{
	struct token_setup_state state;

	zassert_true(token_integration_read_setup().factory);

	/* The request waits for the user: the card stays in its factory state. */
	zassert_ok(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN,
						   TEST_RESETTING_PIN, NULL));
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);
	state = token_integration_read_setup();
	zassert_true(state.factory);
	zassert_equal(state.status, TOKEN_SETUP_STATUS_PENDING);
	token_integration_open_session();
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);

	/* Confirmed: stored, and the request withdrawn. */
	token_integration_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	state = token_integration_read_setup();
	zassert_false(state.factory);
	zassert_equal(state.status, TOKEN_SETUP_STATUS_DONE);

	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* Once only. */
	zassert_equal(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL),
		      -EALREADY);

	/* Security event log: one setup done, never a PIN. */
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_SETUP,
							 SECURITY_LOG_OUTCOME_SUCCEEDED),
		      1U);
	zassert_equal(test_security_log_reports_count(), 1U);
}

/** @verifies REG-08, FW-25 */
ZTEST(token_setup, test_setup_without_confirmation_leaves_the_factory_state)
{
	static const struct {
		enum application_event_type outcome;
		enum token_setup_status status;
	} outcomes[] = {
		{APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED, TOKEN_SETUP_STATUS_REJECTED},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT, TOKEN_SETUP_STATUS_TIMED_OUT},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED, TOKEN_SETUP_STATUS_CANCELLED},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY, TOKEN_SETUP_STATUS_BUSY},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(outcomes); index++) {
		struct token_setup_state state;

		zassert_ok(
			token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL));
		token_integration_wait_for_announcement(
			APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);
		token_integration_publish_outcome(outcomes[index].outcome);
		token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

		state = token_integration_read_setup();
		zassert_true(state.factory);
		zassert_equal(state.status, outcomes[index].status, "outcome %u",
			      (unsigned int)index);
	}

	/* Security event log: the rejected and timed out setups, not the cancelled or busy ones. */
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_SETUP,
							 SECURITY_LOG_OUTCOME_REJECTED),
		      1U);
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_SETUP,
							 SECURITY_LOG_OUTCOME_TIMED_OUT),
		      1U);
	zassert_equal(test_security_log_reports_count(), 2U);

	/* The next request is confirmed. */
	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
}

/** @verifies REG-08 */
ZTEST(token_setup, test_one_request_waits_at_a_time)
{
	/* A confirmation of another requester is pending. */
	token_integration_publish_application_state(true);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	zassert_equal(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL),
		      -EBUSY);
	token_integration_publish_application_state(false);
	k_sleep(TOKEN_INTEGRATION_SILENCE);

	/* The setup itself is pending. */
	zassert_ok(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL));
	zassert_equal(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL),
		      -EBUSY);
	token_integration_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
}

/** @verifies REG-08 */
ZTEST(token_setup, test_leaving_run_cancels_the_setup)
{
	zassert_ok(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL));
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);

	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_ERROR);
	token_integration_wait_for_availability(false);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

	/* Unavailable outside Run. */
	zassert_equal(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL),
		      -ESHUTDOWN);
	zassert_equal(
		token_read_setup(&(struct token_setup_state){0}, TOKEN_INTEGRATION_CALL_TIMEOUT),
		-ESHUTDOWN);

	token_integration_return_to_run();
	zassert_equal(token_integration_read_setup().status, TOKEN_SETUP_STATUS_CANCELLED);

	/* A late outcome of the cancelled request is ignored. */
	token_integration_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	zassert_true(token_integration_read_setup().factory);
}

/** @verifies REG-08 */
ZTEST(token_setup, test_pins_out_of_their_limits_are_refused)
{
	static const char too_long[TOKEN_PIN_SIZE_MAX + 2U] = {[0 ... TOKEN_PIN_SIZE_MAX] = 'a'};
	enum token_pin invalid_pin = TOKEN_PIN_COUNT;

	zassert_equal(token_integration_request_setup("12345", TEST_ADMIN_PIN, NULL, &invalid_pin),
		      -ERANGE);
	zassert_equal(invalid_pin, TOKEN_PIN_USER);
	zassert_equal(token_integration_request_setup(too_long, TEST_ADMIN_PIN, NULL, &invalid_pin),
		      -ERANGE);
	zassert_equal(invalid_pin, TOKEN_PIN_USER);
	zassert_equal(token_integration_request_setup(TEST_USER_PIN, "1234567", NULL, &invalid_pin),
		      -ERANGE);
	zassert_equal(invalid_pin, TOKEN_PIN_ADMIN);
	zassert_equal(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, "1234567",
						      &invalid_pin),
		      -ERANGE);
	zassert_equal(invalid_pin, TOKEN_PIN_RESETTING_CODE);
	zassert_equal(
		token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, "1234567", NULL),
		-ERANGE);

	zassert_equal(token_request_setup(NULL, NULL, TOKEN_INTEGRATION_CALL_TIMEOUT), -EINVAL);
	zassert_equal(token_request_setup(&(struct token_setup_pins){.user_pin_length = 6U}, NULL,
					  TOKEN_INTEGRATION_CALL_TIMEOUT),
		      -EINVAL);
	zassert_equal(token_read_setup(NULL, TOKEN_INTEGRATION_CALL_TIMEOUT), -EINVAL);

	/* Nothing was asked. */
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	zassert_true(token_integration_read_setup().factory);
}

/** @verifies REG-08 */
ZTEST(token_setup, test_unit_not_ready_refuses_the_setup)
{
	/* Not paired: the card stays in its factory state. */
	token_integration_new_secure_element(false, false);
	zassert_equal(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL),
		      -EPERM);
	zassert_true(token_integration_read_setup().factory);
	token_integration_open_session();
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);

	/* Paired, but its symmetric key slots take no key. */
	token_integration_new_secure_element(true, false);
	zassert_equal(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL),
		      -EPERM);

	/* Neither is a fault. */
	zassert_true(token_integration_wait_for_health(true));
}
