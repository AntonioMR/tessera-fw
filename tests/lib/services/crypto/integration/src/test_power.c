/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service: power of the secure element and reaction to the
 * application state.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120_emulator.h>

#include "crypto_test.h"

/** Priority of the thread that calls an operation while the test changes the state. */
#define CRYPTO_TEST_CALLER_PRIORITY 5

/** Stack size of that thread. */
#define CRYPTO_TEST_CALLER_STACK_SIZE 1024

/** Longest wait for the power-off after the idle time. */
#define CRYPTO_TEST_POWER_OFF_TIMEOUT_MS (CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS + 100)

static K_THREAD_STACK_DEFINE(crypto_test_caller_stack, CRYPTO_TEST_CALLER_STACK_SIZE);
static struct k_thread crypto_test_caller_thread;

/** Status of the operation of the caller thread. */
static psa_status_t crypto_test_caller_status;

/**
 * @brief Caller thread: check the pairing.
 *
 * @param first Unused.
 * @param second Unused.
 * @param third Unused.
 */
static void crypto_test_caller(void *first, void *second, void *third)
{
	ARG_UNUSED(first);
	ARG_UNUSED(second);
	ARG_UNUSED(third);

	crypto_test_caller_status = tessera_crypto_check_secure_element_pairing();
}

ZTEST_SUITE(crypto_power, NULL, crypto_test_start_module, crypto_test_reset, NULL, NULL);

/** @verifies SW-09 */
ZTEST(crypto_power, test_close_operations_share_one_power_up)
{
	crypto_test_prepare_paired_unit();

	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);
	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);

	zassert_equal(crypto_test_power_ups(), 1);
	zassert_true(stsafe_a120_emulator_is_powered(crypto_test_emulator));
}

/** @verifies SW-09, FW-22 */
ZTEST(crypto_power, test_secure_element_is_switched_off_after_the_idle_time)
{
	int64_t end_of_operation;

	crypto_test_prepare_paired_unit();

	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);
	end_of_operation = k_uptime_get();
	zassert_true(stsafe_a120_emulator_is_powered(crypto_test_emulator));

	zassert_true(crypto_test_wait_for_power(false, CRYPTO_TEST_POWER_OFF_TIMEOUT_MS));
	zassert_true(k_uptime_get() - end_of_operation >=
		     CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS - 1);

	/* The next operation powers it up again, in the power sequence of the device. */
	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);
	zassert_equal(crypto_test_power_ups(), 2);
	zassert_equal(stsafe_a120_emulator_violations(crypto_test_emulator), 0);
}

/** @verifies FW-07, FW-09 */
ZTEST(crypto_power, test_every_stop_state_switches_off_and_refuses_operations)
{
	static const enum application_lifecycle_state stop_states[] = {
		APPLICATION_LIFECYCLE_STATE_ERROR,
		APPLICATION_LIFECYCLE_STATE_REVERT,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
		APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
		APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
	};

	crypto_test_prepare_paired_unit();

	for (size_t index = 0; index < ARRAY_SIZE(stop_states); index++) {
		zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);
		zassert_true(stsafe_a120_emulator_is_powered(crypto_test_emulator));

		crypto_test_publish_application_state(stop_states[index]);
		zassert_true(crypto_test_wait_for_quiesced(true), "state %d", stop_states[index]);
		zassert_false(stsafe_a120_emulator_is_powered(crypto_test_emulator));

		zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_ERROR_BAD_STATE);
		zassert_false(stsafe_a120_emulator_is_powered(crypto_test_emulator));

		crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
		zassert_true(crypto_test_wait_for_quiesced(false));
	}

	zassert_equal(stsafe_a120_emulator_violations(crypto_test_emulator), 0);
}

/** @verifies FW-09 */
ZTEST(crypto_power, test_quiesce_waits_for_the_operation_in_progress)
{
	crypto_test_prepare_paired_unit();

	(void)k_thread_create(&crypto_test_caller_thread, crypto_test_caller_stack,
			      K_THREAD_STACK_SIZEOF(crypto_test_caller_stack), crypto_test_caller,
			      NULL, NULL, NULL, CRYPTO_TEST_CALLER_PRIORITY, 0, K_NO_WAIT);

	/* The operation has started: the device is powering up. */
	for (int elapsed = 0; elapsed < CRYPTO_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		if (crypto_test_read_state().activity == CRYPTO_ACTIVITY_BUSY) {
			break;
		}
		k_sleep(K_MSEC(1));
	}
	zassert_equal(crypto_test_read_state().activity, CRYPTO_ACTIVITY_BUSY);

	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);

	zassert_ok(
		k_thread_join(&crypto_test_caller_thread, K_MSEC(CRYPTO_TEST_REACTION_TIMEOUT_MS)));
	zassert_equal(crypto_test_caller_status, PSA_SUCCESS);
	zassert_true(crypto_test_wait_for_quiesced(true));
	zassert_false(stsafe_a120_emulator_is_powered(crypto_test_emulator));
	zassert_equal(stsafe_a120_emulator_violations(crypto_test_emulator), 0);
}
