/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC content service: erase of the vCard in the erase of the user data,
 * on the raw memory of the emulated tag.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/nfc.h>
#include <tessera/user_data_erase.h>

#include "nfc_tag_content.h"
#include "nfc_test.h"

/** Longest wait for the result: every run of the erase with a busy RF interface, and a margin. */
#define NFC_TEST_ERASE_TIMEOUT_MS 10000

/** Time when the reader frees the RF interface: later than the retry time of one operation. */
#define NFC_TEST_LONG_READER_MS (CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS + 500)

/** Time given to the service to do nothing. */
#define NFC_TEST_NO_REACTION_MS 100

/** Tag content read from the emulator. */
static uint8_t nfc_test_tag[NFC_TAG_CONTENT_SIZE];

/** Tag content without a vCard. */
static uint8_t nfc_test_empty[NFC_TAG_CONTENT_SIZE];

/**
 * @brief Free the RF interface: the reader leaves. Handler of a delayed reader.
 *
 * @param work Unused.
 */
static void nfc_test_reader_leaves(struct k_work *work)
{
	ARG_UNUSED(work);

	st25dv_emulator_set_rf_busy(nfc_test_emulator, false);
}

/** A reader that leaves while the service erases the vCard. */
static K_WORK_DELAYABLE_DEFINE(nfc_test_leaving_reader, nfc_test_reader_leaves);

/**
 * @brief Publish a step of the erase of the user data, as the application does.
 *
 * @param step Step.
 */
static void nfc_test_publish_erase(enum user_data_erase_step step)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.user_data_erase_step = (uint8_t)step,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Wait for the result of the service in the erase.
 *
 * @return Result, USER_DATA_ERASE_RESULT_NONE without one within NFC_TEST_ERASE_TIMEOUT_MS.
 */
static enum user_data_erase_result nfc_test_wait_for_erase(void)
{
	for (int elapsed = 0; elapsed < NFC_TEST_ERASE_TIMEOUT_MS; elapsed++) {
		const enum user_data_erase_result result = nfc_test_read_state().erase_result;

		if (result != USER_DATA_ERASE_RESULT_NONE) {
			return result;
		}
		k_sleep(K_MSEC(1));
	}

	return USER_DATA_ERASE_RESULT_NONE;
}

/**
 * @brief Check that the tag holds the content without a vCard, every other byte 0.
 */
static void nfc_test_check_tag_is_empty(void)
{
	zassert_ok(nfc_tag_content_build(NULL, 0, nfc_test_empty));
	zassert_ok(st25dv_emulator_read_memory(nfc_test_emulator, 0, nfc_test_tag,
					       sizeof(nfc_test_tag)));
	zassert_mem_equal(nfc_test_tag, nfc_test_empty, sizeof(nfc_test_tag));
}

/**
 * @brief Suite setup before each test: a provisioned unit whose tag holds the test vCard.
 *
 * @param fixture Unused.
 */
static void nfc_test_before_erase(void *fixture)
{
	nfc_test_reset(fixture);
	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));
}

/**
 * @brief Suite teardown after each test: no reader, and the application in Run.
 *
 * @param fixture Unused.
 */
static void nfc_test_after_erase(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)k_work_cancel_delayable(&nfc_test_leaving_reader);
	st25dv_emulator_set_rf_busy(nfc_test_emulator, false);
	nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	k_sleep(K_MSEC(NFC_TEST_NO_REACTION_MS));
}

ZTEST_SUITE(nfc_erase, NULL, nfc_test_start_module, nfc_test_before_erase, nfc_test_after_erase,
	    NULL);

/** @verifies REG-08, FW-26, FR-03 */
ZTEST(nfc_erase, test_services_step_erases_the_vcard_and_keeps_the_configuration)
{
	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	nfc_test_check_tag_is_empty();
	zassert_true(nfc_test_read_state().configured);
}

/** @verifies REG-08, FW-26 */
ZTEST(nfc_erase, test_other_steps_erase_nothing_and_have_no_result)
{
	const unsigned int programmed_rows = nfc_test_programmed_rows();

	nfc_test_publish_erase(USER_DATA_ERASE_STEP_BEGIN);
	k_sleep(K_MSEC(NFC_TEST_NO_REACTION_MS));
	zassert_equal(nfc_test_programmed_rows(), programmed_rows);
	zassert_equal(nfc_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);

	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);

	nfc_test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);
	k_sleep(K_MSEC(NFC_TEST_NO_REACTION_MS));
	zassert_equal(nfc_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);
}

/** @verifies REG-08, FW-26 */
ZTEST(nfc_erase, test_erase_can_run_again)
{
	unsigned int programmed_rows;

	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	programmed_rows = nfc_test_programmed_rows();

	nfc_test_publish_erase(USER_DATA_ERASE_STEP_BEGIN);
	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	k_sleep(K_MSEC(NFC_TEST_NO_REACTION_MS));
	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	zassert_equal(nfc_test_programmed_rows(), programmed_rows, "the tag is already empty");
}

/** @verifies REG-08, FW-26 */
ZTEST(nfc_erase, test_content_of_an_interrupted_write_is_erased)
{
	uint8_t content[NFC_TAG_CONTENT_SIZE];

	nfc_test_fill_pattern(content, sizeof(content), 4);
	zassert_ok(st25dv_emulator_write_memory(nfc_test_emulator, 0, content, sizeof(content)));

	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	nfc_test_check_tag_is_empty();
}

/** @verifies REG-08, FW-26, SW-08 */
ZTEST(nfc_erase, test_erase_waits_for_a_reader_longer_than_an_operation)
{
	st25dv_emulator_set_rf_busy(nfc_test_emulator, true);
	(void)k_work_schedule(&nfc_test_leaving_reader, K_MSEC(NFC_TEST_LONG_READER_MS));

	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	nfc_test_check_tag_is_empty();
}

/** @verifies REG-08, FW-26 */
ZTEST(nfc_erase, test_reader_that_stays_fails_the_erase_and_a_later_one_succeeds)
{
	st25dv_emulator_set_rf_busy(nfc_test_emulator, true);
	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_FAILED);
	zassert_true(nfc_test_read_state().healthy, "a busy tag is not a fault");

	st25dv_emulator_set_rf_busy(nfc_test_emulator, false);
	nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	k_sleep(K_MSEC(NFC_TEST_NO_REACTION_MS));
	zassert_equal(nfc_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);

	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	nfc_test_check_tag_is_empty();
}

/** @verifies REG-08, FW-26 */
ZTEST(nfc_erase, test_no_vcard_is_written_until_the_erase_ends)
{
	nfc_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(nfc_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	nfc_test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);

	zassert_equal(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT),
		      -ESHUTDOWN);
	nfc_test_check_tag_is_empty();

	nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));
}
