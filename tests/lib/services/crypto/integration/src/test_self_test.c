/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service: self-test of an image in test mode, in Init.
 */

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/drivers/stsafe_a120_emulator.h>

#include "crypto_test.h"

/** Time given to the service to react to a state that must not start a self-test. */
#define CRYPTO_TEST_NO_REACTION_MS 100

ZTEST_SUITE(crypto_self_test, NULL, crypto_test_start_module, crypto_test_reset, NULL, NULL);

/** @verifies FW-13 */
ZTEST(crypto_self_test, test_image_in_test_mode_checks_the_secure_element_in_init)
{
	crypto_test_publish_init(true);

	zassert_true(crypto_test_wait_for_self_test(true));
	zassert_true(crypto_test_read_state().healthy);
	zassert_true(crypto_test_commands() > 0U, "no Echo sent");
}

/** @verifies FW-13 */
ZTEST(crypto_self_test, test_secure_element_not_answering_fails_the_self_test)
{
	/* More refusals than the attempts of a transfer: the Echo fails. */
	stsafe_a120_emulator_refuse_next_transfers(crypto_test_emulator,
						   CONFIG_TESSERA_STSAFE_A120_RETRY_COUNT + 1U);
	crypto_test_publish_init(true);

	zassert_true(crypto_test_wait_for_self_test(true));
	zassert_false(crypto_test_read_state().healthy);

	/* The next self-test, in a later Init, finds the secure element again. */
	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_true(crypto_test_wait_for_self_test(false));
	crypto_test_publish_init(true);
	zassert_true(crypto_test_wait_for_self_test(true));
	zassert_true(crypto_test_read_state().healthy);
}

/** @verifies FW-13 */
ZTEST(crypto_self_test, test_confirmed_image_starts_without_a_transfer)
{
	crypto_test_publish_init(false);
	k_sleep(K_MSEC(CRYPTO_TEST_NO_REACTION_MS));

	zassert_false(crypto_test_read_state().self_test_done);
	zassert_equal(crypto_test_power_ups(), 0U);
	zassert_equal(crypto_test_commands(), 0U);
}

ZTEST(crypto_self_test, test_self_test_runs_once_in_init)
{
	unsigned int commands;

	crypto_test_publish_init(true);
	zassert_true(crypto_test_wait_for_self_test(true));
	commands = crypto_test_commands();

	/* The application publishes Init again, with another fact: no second Echo. */
	crypto_test_publish_init(true);
	k_sleep(K_MSEC(CRYPTO_TEST_NO_REACTION_MS));

	zassert_equal(crypto_test_commands(), commands);
}

ZTEST(crypto_self_test, test_self_test_report_ends_with_init)
{
	crypto_test_publish_init(true);
	zassert_true(crypto_test_wait_for_self_test(true));

	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);

	zassert_true(crypto_test_wait_for_self_test(false));
}
