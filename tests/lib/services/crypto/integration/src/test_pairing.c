/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service: pairing of the secure element, status codes, busy
 * state and health.
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/stsafe_a120_emulator.h>

#include "crypto_test.h"

/** Mask number of an STSAFE-A110, which STSELib also accepts. */
#define CRYPTO_TEST_STSAFE_A110_MASK_NUMBER 0x4600U

ZTEST_SUITE(crypto_pairing, NULL, crypto_test_start_module, crypto_test_reset, NULL, NULL);

ZTEST(crypto_pairing, test_operation_before_start_is_refused)
{
	zassert_equal(crypto_test_status_before_start, PSA_ERROR_BAD_STATE);
}

/** @verifies SW-09 */
ZTEST(crypto_pairing, test_pairing_writes_the_host_keys_of_the_unit)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	crypto_test_provision_unit(crypto_test_unit_host_keys);

	zassert_equal(tessera_crypto_pair_secure_element(), PSA_SUCCESS);

	stsafe_a120_emulator_get_host_key_slot(crypto_test_emulator, &slot);
	zassert_true(slot.provisioned);
	zassert_mem_equal(slot.keys, crypto_test_unit_host_keys,
			  PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE);
	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);
}

ZTEST(crypto_pairing, test_unit_without_host_keys_is_not_paired)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	zassert_equal(tessera_crypto_pair_secure_element(), PSA_ERROR_DOES_NOT_EXIST);
	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_ERROR_DOES_NOT_EXIST);

	stsafe_a120_emulator_get_host_key_slot(crypto_test_emulator, &slot);
	zassert_false(slot.provisioned);
	zassert_true(crypto_test_read_state().healthy);
}

ZTEST(crypto_pairing, test_unpaired_secure_element_is_reported)
{
	crypto_test_provision_unit(crypto_test_unit_host_keys);

	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_ERROR_DOES_NOT_EXIST);
	zassert_true(crypto_test_read_state().healthy);
}

ZTEST(crypto_pairing, test_paired_secure_element_is_not_paired_again)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	crypto_test_provision_unit(crypto_test_unit_host_keys);
	crypto_test_pair_device(crypto_test_other_host_keys);

	zassert_equal(tessera_crypto_pair_secure_element(), PSA_ERROR_ALREADY_EXISTS);

	stsafe_a120_emulator_get_host_key_slot(crypto_test_emulator, &slot);
	zassert_mem_equal(slot.keys, crypto_test_other_host_keys,
			  PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE);
}

/** @verifies SW-09 */
ZTEST(crypto_pairing, test_secure_element_of_another_unit_is_refused)
{
	crypto_test_provision_unit(crypto_test_unit_host_keys);
	crypto_test_pair_device(crypto_test_other_host_keys);

	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_ERROR_NOT_PERMITTED);

	/* A refusal is an answer of the secure element, not a fault. */
	zassert_true(crypto_test_read_state().healthy);
}

/** @verifies FR-07 */
ZTEST(crypto_pairing, test_operation_is_published_as_busy)
{
	crypto_test_prepare_paired_unit();

	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);

	zassert_equal(crypto_test_busy_publications(), 1);
	zassert_equal(crypto_test_read_state().activity, CRYPTO_ACTIVITY_IDLE);
}

ZTEST(crypto_pairing, test_silent_secure_element_is_a_fault_until_the_next_success)
{
	crypto_test_prepare_paired_unit();
	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);

	/* More refusals than the attempts of a transfer: the operation lasts longer than the
	 * request timeout, and the caller gives up.
	 */
	stsafe_a120_emulator_refuse_next_transfers(crypto_test_emulator,
						   CONFIG_TESSERA_STSAFE_A120_RETRY_COUNT + 1U);
	zassert_equal(tessera_crypto_check_secure_element_pairing(),
		      PSA_ERROR_COMMUNICATION_FAILURE);

	/* The operation still runs to its end. */
	zassert_true(crypto_test_wait_for_health(false));
	zassert_equal(crypto_test_read_state().activity, CRYPTO_ACTIVITY_IDLE);

	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);
	zassert_true(crypto_test_read_state().healthy);
}

ZTEST(crypto_pairing, test_other_device_is_a_hardware_failure)
{
	crypto_test_prepare_paired_unit();
	stsafe_a120_emulator_set_mask_number(crypto_test_emulator,
					     CRYPTO_TEST_STSAFE_A110_MASK_NUMBER);

	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_ERROR_HARDWARE_FAILURE);
	zassert_false(crypto_test_read_state().healthy);

	/* The next operation identifies the device again. */
	stsafe_a120_emulator_set_mask_number(crypto_test_emulator,
					     STSAFE_A120_EMULATOR_DEFAULT_MASK_NUMBER);
	zassert_equal(tessera_crypto_check_secure_element_pairing(), PSA_SUCCESS);
	zassert_true(crypto_test_read_state().healthy);
}
