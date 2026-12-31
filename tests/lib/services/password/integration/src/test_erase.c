/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the password keyboard service: erase of the passwords in the erase of the
 * user data, on the raw content of the emulated secure element.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/password.h>
#include <tessera/user_data_erase.h>

#include "password_slot.h"
#include "password_test.h"

/** Longest wait for the result: each access without an answer takes 1 s. */
#define PASSWORD_TEST_ERASE_TIMEOUT_MS 5000

/** Time given to the service to do nothing. */
#define PASSWORD_TEST_NO_REACTION_MS 100

/** More refusals than the transfers of a test: the secure element does not answer. */
#define PASSWORD_TEST_SILENT_TRANSFERS 100000U

/** Byte of an area that the service did not write. */
#define PASSWORD_TEST_FOREIGN_BYTE 0xA5U

/**
 * @brief Publish a step of the erase of the user data, as the application does.
 *
 * @param step Step.
 */
static void password_test_publish_erase(enum user_data_erase_step step)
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
 * @return Result, USER_DATA_ERASE_RESULT_NONE without one in time.
 */
static enum user_data_erase_result password_test_wait_for_erase(void)
{
	for (int elapsed = 0; elapsed < PASSWORD_TEST_ERASE_TIMEOUT_MS; elapsed++) {
		const enum user_data_erase_result result = password_test_read_state().erase_result;

		if (result != USER_DATA_ERASE_RESULT_NONE) {
			return result;
		}
		k_sleep(K_MSEC(1));
	}

	return USER_DATA_ERASE_RESULT_NONE;
}

/**
 * @brief Before each test: a new paired secure element with a password in every slot.
 *
 * @param fixture Unused.
 */
static void password_test_before_erase(void *fixture)
{
	password_test_before(fixture);
	for (uint8_t slot = 0U; slot < PASSWORD_SLOT_COUNT; slot++) {
		password_test_write(slot);
	}
}

/**
 * @brief After each test: the secure element answers, and the application is in Run.
 *
 * @param fixture Unused.
 */
static void password_test_after_erase(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_refuse_next_transfers(password_test_emulator, 0U);
	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_USB_POWERED);
	k_sleep(K_MSEC(PASSWORD_TEST_NO_REACTION_MS));
}

ZTEST_SUITE(password_erase, NULL, password_test_setup, password_test_before_erase,
	    password_test_after_erase, NULL);

/** @verifies REG-08, FW-26, FR-15 */
ZTEST(password_erase, test_services_step_erases_every_password)
{
	password_test_assert_state(true, true, BIT_MASK(PASSWORD_SLOT_COUNT));

	password_test_publish_erase(USER_DATA_ERASE_STEP_BEGIN);
	k_sleep(K_MSEC(PASSWORD_TEST_NO_REACTION_MS));
	password_test_assert_state(true, true, BIT_MASK(PASSWORD_SLOT_COUNT));
	zassert_equal(password_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);

	password_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(password_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	password_test_assert_zone_zero(PASSWORD_SLOT_AREA_OFFSET, PASSWORD_TEST_AREA_USED_SIZE);
	password_test_assert_state(true, true, 0U);
	zassert_equal(password_test_read_state().typable_slots, 0U);

	password_test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);
	k_sleep(K_MSEC(PASSWORD_TEST_NO_REACTION_MS));
	zassert_equal(password_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);
}

/** @verifies REG-08, FW-26 */
ZTEST(password_erase, test_area_that_is_not_valid_is_erased)
{
	uint8_t foreign[PASSWORD_SLOT_AREA_HEADER_SIZE + PASSWORD_SLOT_RECORD_HEADER_SIZE];

	memset(foreign, PASSWORD_TEST_FOREIGN_BYTE, sizeof(foreign));
	zassert_ok(stsafe_a120_emulator_write_zone(
		password_test_emulator, PASSWORD_TEST_DEVICE_ZONE, PASSWORD_SLOT_AREA_OFFSET,
		foreign, sizeof(foreign)));

	password_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(password_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	password_test_assert_zone_zero(PASSWORD_SLOT_AREA_OFFSET, PASSWORD_TEST_AREA_USED_SIZE);
	password_test_assert_state(true, true, 0U);
}

/** @verifies REG-08, FW-26 */
ZTEST(password_erase, test_secure_element_without_an_answer_fails_and_a_later_erase_succeeds)
{
	stsafe_a120_emulator_refuse_next_transfers(password_test_emulator,
						   PASSWORD_TEST_SILENT_TRANSFERS);
	password_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(password_test_wait_for_erase(), USER_DATA_ERASE_RESULT_FAILED);
	password_test_assert_state(false, false, 0U);

	/* The crypto service gave up on the access, which still runs to its end. */
	zassert_true(password_test_wait_for_crypto_health(false));
	stsafe_a120_emulator_refuse_next_transfers(password_test_emulator, 0U);
	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_USB_POWERED);
	k_sleep(K_MSEC(PASSWORD_TEST_NO_REACTION_MS));
	zassert_equal(password_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);

	password_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(password_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	password_test_assert_zone_zero(PASSWORD_SLOT_AREA_OFFSET, PASSWORD_TEST_AREA_USED_SIZE);
	password_test_assert_state(true, true, 0U);
}

/** @verifies REG-08, FW-26 */
ZTEST(password_erase, test_no_password_is_written_until_the_erase_ends)
{
	password_test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(password_test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	password_test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);

	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, PASSWORD_TEST_TIMEOUT),
		      -ESHUTDOWN);
	password_test_assert_zone_zero(PASSWORD_SLOT_AREA_OFFSET, PASSWORD_TEST_AREA_USED_SIZE);

	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_USB_POWERED);
	password_test_write(0U);
	password_test_assert_state(true, true, BIT(0));
}
