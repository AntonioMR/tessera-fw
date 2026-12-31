/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service: marker of the erase of the user data, and erase of the
 * zones of the keys, on the raw content of the emulated secure element.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/user_data_erase.h>

#include "crypto_test.h"

/** Zone and offset of the marker: the last bytes of the zone of data zone 1. */
#define TEST_MARKER_ZONE   11U
#define TEST_MARKER_OFFSET 2928U
#define TEST_MARKER_SIZE   16U

/** Byte that fills the zones before an erase. */
#define TEST_CONTENT 0xA5U

/** Bytes compared at a time. */
#define TEST_CHUNK_SIZE 64U

/** Longest wait for the result of a step: each access without an answer takes 1 s. */
#define TEST_STEP_TIMEOUT_MS 10000

/** Time given to the service to do nothing. */
#define TEST_NO_REACTION_MS 100

/** More refusals than the transfers of any test: the secure element does not answer. */
#define TEST_SILENT_TRANSFERS 100000U

/** Private key slot whose zone cannot be written in a test. */
#define TEST_LOCKED_ZONE 2U

/** A zone of the secure element and its size. */
struct test_zone {
	/** Zone. */
	uint8_t zone;
	/** Size in bytes. */
	size_t size;
};

/** Zones of the keys, which the crypto service erases: private key slots 1 to 4, trusted keys. */
static const struct test_zone test_key_zones[] = {
	{1U, 1000U}, {2U, 1000U}, {3U, 1000U}, {4U, 1000U}, {10U, 3072U},
};

/** Zones that the crypto service leaves: the device certificate and the data zones. */
static const struct test_zone test_other_zones[] = {
	{0U, 1000U},
	{9U, 5120U},
	{11U, TEST_MARKER_OFFSET},
};

/**
 * @brief Fill a zone of the emulated secure element.
 *
 * @param zone Zone.
 */
static void test_fill(const struct test_zone *zone)
{
	uint8_t content[TEST_CHUNK_SIZE];

	memset(content, TEST_CONTENT, sizeof(content));
	for (size_t offset = 0U; offset < zone->size; offset += sizeof(content)) {
		zassert_ok(stsafe_a120_emulator_write_zone(
			crypto_test_emulator, zone->zone, offset, content,
			MIN(sizeof(content), zone->size - offset)));
	}
}

/**
 * @brief Tell whether every byte of a zone of the emulated secure element has a value.
 *
 * @param zone Zone.
 * @param value Value.
 *
 * @retval true  Every byte has it.
 * @retval false Some byte does not.
 */
static bool test_zone_is(const struct test_zone *zone, uint8_t value)
{
	uint8_t content[TEST_CHUNK_SIZE];

	for (size_t offset = 0U; offset < zone->size; offset += sizeof(content)) {
		const size_t length = MIN(sizeof(content), zone->size - offset);

		zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator, zone->zone, offset,
							  content, length));
		for (size_t index = 0U; index < length; index++) {
			if (content[index] != value) {
				return false;
			}
		}
	}

	return true;
}

/**
 * @brief Tell whether the place of the marker holds something.
 *
 * @retval true  Some byte is not 0.
 * @retval false Every byte is 0.
 */
static bool test_marker_is_present(void)
{
	const uint8_t none[TEST_MARKER_SIZE] = {0};
	uint8_t content[TEST_MARKER_SIZE];

	zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator, TEST_MARKER_ZONE,
						  TEST_MARKER_OFFSET, content, sizeof(content)));

	return memcmp(content, none, sizeof(content)) != 0;
}

/**
 * @brief Publish a step of the erase and wait for the result of the service.
 *
 * @param step Step.
 *
 * @return State of the service with the result.
 */
static struct crypto_state_message test_run_step(enum user_data_erase_step step)
{
	struct crypto_state_message state = {0};

	crypto_test_publish_erase(step);
	for (int elapsed = 0; elapsed < TEST_STEP_TIMEOUT_MS; elapsed++) {
		state = crypto_test_read_state();
		if ((state.erase_step == step) &&
		    (state.erase_result != USER_DATA_ERASE_RESULT_NONE)) {
			return state;
		}
		k_sleep(K_MSEC(1));
	}
	zassert_unreachable("no result of step %d", (int)step);

	return state;
}

/**
 * @brief Simulate a start-up of a confirmed image, and wait until the service has looked for the
 * marker.
 *
 * @return State of the service.
 */
static struct crypto_state_message test_start_up(void)
{
	struct crypto_state_message state;

	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(crypto_test_wait_for_quiesced(true));
	crypto_test_publish_init(false);
	zassert_true(crypto_test_wait_for_quiesced(false));

	state = crypto_test_read_state();
	zassert_true(state.erase_marker_checked);

	return state;
}

ZTEST_SUITE(crypto_erase, NULL, crypto_test_start_module, crypto_test_reset, NULL, NULL);

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_first_step_writes_the_marker_and_erases_the_zones_of_the_keys)
{
	struct crypto_state_message state;

	crypto_test_prepare_paired_unit();
	ARRAY_FOR_EACH_PTR(test_key_zones, zone) {
		test_fill(zone);
	}
	ARRAY_FOR_EACH_PTR(test_other_zones, zone) {
		test_fill(zone);
	}

	state = test_run_step(USER_DATA_ERASE_STEP_BEGIN);

	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_DONE);
	zassert_true(state.erase_marked);
	zassert_true(test_marker_is_present());
	ARRAY_FOR_EACH_PTR(test_key_zones, zone) {
		zassert_true(test_zone_is(zone, 0U), "zone %u not erased", zone->zone);
	}
	ARRAY_FOR_EACH_PTR(test_other_zones, zone) {
		zassert_true(test_zone_is(zone, TEST_CONTENT), "zone %u changed", zone->zone);
	}
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_marker_stays_across_start_ups_until_the_last_step)
{
	struct crypto_state_message state;

	crypto_test_prepare_paired_unit();
	zassert_false(test_start_up().erase_marked);

	(void)test_run_step(USER_DATA_ERASE_STEP_BEGIN);
	zassert_true(test_start_up().erase_marked);

	/* The erase runs again from its first step. */
	state = test_run_step(USER_DATA_ERASE_STEP_BEGIN);
	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_DONE);

	state = test_run_step(USER_DATA_ERASE_STEP_END);
	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_DONE);
	zassert_false(state.erase_marked);
	zassert_false(test_marker_is_present());
	zassert_false(test_start_up().erase_marked);
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_other_content_in_the_place_of_the_marker_is_no_marker)
{
	const struct test_zone marker_zone = {TEST_MARKER_ZONE, 2944U};

	crypto_test_prepare_paired_unit();
	test_fill(&marker_zone);

	zassert_false(test_start_up().erase_marked);
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_unit_that_is_not_paired_erases_nothing)
{
	struct crypto_state_message state;

	test_fill(&test_key_zones[0]);
	zassert_false(test_start_up().erase_marked);

	state = test_run_step(USER_DATA_ERASE_STEP_BEGIN);

	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_FAILED);
	zassert_false(state.erase_marked);
	zassert_true(state.healthy);
	zassert_true(test_zone_is(&test_key_zones[0], TEST_CONTENT));
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_zone_that_cannot_be_erased_fails_the_step_and_not_the_others)
{
	struct crypto_state_message state;

	crypto_test_prepare_paired_unit();
	ARRAY_FOR_EACH_PTR(test_key_zones, zone) {
		test_fill(zone);
	}
	zassert_ok(stsafe_a120_emulator_set_zone_access(crypto_test_emulator, TEST_LOCKED_ZONE,
							STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS,
							STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER));

	state = test_run_step(USER_DATA_ERASE_STEP_BEGIN);

	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_FAILED);
	zassert_true(state.erase_marked, "the erase goes on");
	ARRAY_FOR_EACH_PTR(test_key_zones, zone) {
		zassert_equal(test_zone_is(zone, 0U), zone->zone != TEST_LOCKED_ZONE, "zone %u",
			      zone->zone);
	}
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_erase_without_an_answer_of_the_secure_element_does_not_start)
{
	struct crypto_state_message state;

	crypto_test_prepare_paired_unit();
	stsafe_a120_emulator_refuse_next_transfers(crypto_test_emulator, TEST_SILENT_TRANSFERS);

	state = test_run_step(USER_DATA_ERASE_STEP_BEGIN);

	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_FAILED);
	zassert_false(state.erase_marked);
	zassert_false(state.healthy);
	zassert_false(test_marker_is_present());
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_erase_that_did_not_end_goes_on_without_writing_the_marker_again)
{
	struct crypto_state_message state;

	crypto_test_prepare_paired_unit();
	(void)test_run_step(USER_DATA_ERASE_STEP_BEGIN);
	zassert_true(test_start_up().erase_marked);
	ARRAY_FOR_EACH_PTR(test_key_zones, zone) {
		test_fill(zone);
	}
	zassert_ok(stsafe_a120_emulator_set_zone_access(crypto_test_emulator, TEST_MARKER_ZONE,
							STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS,
							STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER));

	state = test_run_step(USER_DATA_ERASE_STEP_BEGIN);

	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_DONE);
	zassert_true(state.erase_marked);
	ARRAY_FOR_EACH_PTR(test_key_zones, zone) {
		zassert_true(test_zone_is(zone, 0U), "zone %u not erased", zone->zone);
	}
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_erase_that_did_not_end_keeps_its_marker_without_an_answer)
{
	struct crypto_state_message state;

	crypto_test_prepare_paired_unit();
	(void)test_run_step(USER_DATA_ERASE_STEP_BEGIN);
	zassert_true(test_start_up().erase_marked);
	stsafe_a120_emulator_refuse_next_transfers(crypto_test_emulator, TEST_SILENT_TRANSFERS);

	state = test_run_step(USER_DATA_ERASE_STEP_BEGIN);

	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_FAILED);
	zassert_true(state.erase_marked, "the erase has started: it goes on");
	zassert_true(test_marker_is_present());
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_start_up_goes_on_without_an_answer_of_the_secure_element)
{
	struct crypto_state_message state;

	crypto_test_prepare_paired_unit();
	stsafe_a120_emulator_refuse_next_transfers(crypto_test_emulator, TEST_SILENT_TRANSFERS);

	state = test_start_up();

	zassert_false(state.erase_marked);
	zassert_true(state.healthy, "the first operation finds the fault");
}

/** @verifies REG-08, FW-26, FW-13 */
ZTEST(crypto_erase, test_image_in_test_mode_looks_for_the_marker_once_confirmed)
{
	crypto_test_prepare_paired_unit();
	(void)test_run_step(USER_DATA_ERASE_STEP_BEGIN);

	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(crypto_test_wait_for_quiesced(true));
	crypto_test_publish_init(true);
	zassert_true(crypto_test_wait_for_self_test(true));
	zassert_false(crypto_test_read_state().erase_marker_checked);
	zassert_false(crypto_test_read_state().erase_marked);

	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_true(crypto_test_wait_for_self_test(false));
	zassert_true(crypto_test_read_state().erase_marker_checked);
	zassert_true(crypto_test_read_state().erase_marked);
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_erased_private_key_slot_takes_a_new_key)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	crypto_test_prepare_paired_unit();
	psa_set_key_id(&attributes, TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U));
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_SUCCESS);

	(void)test_run_step(USER_DATA_ERASE_STEP_BEGIN);

	zassert_equal(tessera_crypto_destroy_key(key), PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_SUCCESS);
}

/** @verifies REG-08, FW-26 */
ZTEST(crypto_erase, test_step_runs_once_and_other_steps_do_nothing)
{
	unsigned int commands;

	crypto_test_prepare_paired_unit();
	(void)test_run_step(USER_DATA_ERASE_STEP_BEGIN);
	commands = crypto_test_commands();

	crypto_test_publish_erase(USER_DATA_ERASE_STEP_BEGIN);
	crypto_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	crypto_test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);
	k_sleep(K_MSEC(TEST_NO_REACTION_MS));
	zassert_equal(crypto_test_commands(), commands);

	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	k_sleep(K_MSEC(TEST_NO_REACTION_MS));
	zassert_equal(crypto_test_read_state().erase_step, USER_DATA_ERASE_STEP_NONE);
	zassert_equal(crypto_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);
}
