/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security event log in the erase of the user data: the events of before
 * are erased, and the erase is recorded at once. With a large bucket and with one of 4 writes.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/security_log.h>
#include <tessera/user_data_erase.h>

#include "security_log_internal.h"
#include "security_log_test.h"

#if defined(CONFIG_SECURITY_LOG_TEST_CONFIRMED) || defined(CONFIG_SECURITY_LOG_TEST_BUCKET)

/** First detail of the events of these tests, which no other test records. */
#define TEST_FIRST_DETAIL 100U

/** Events that leave the bucket of 4 writes empty, and some of them waiting. */
#define TEST_EVENTS 6U

/**
 * @brief Publish a step of the erase of the user data, as the application does, and leave the
 * services the time to handle it.
 *
 * @param step Step.
 * @param failed_parts Failed parts of the steps before.
 */
static void test_publish_erase(enum user_data_erase_step step, uint8_t failed_parts)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.user_data_erase_step = (uint8_t)step,
		.user_data_erase_failed_parts = failed_parts,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);
}

/**
 * @brief Record events that do not merge.
 *
 * @param first Detail of the first one.
 */
static void test_record_events(uint8_t first)
{
	for (uint8_t index = 0U; index < TEST_EVENTS; index++) {
		security_log_test_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED,
					 (uint8_t)(first + index), SECURITY_LOG_CHANGE_WRITTEN, 0U);
	}
}

/**
 * @brief Check that the log holds one event, the record of an erase, in the storage.
 *
 * @param sequence Expected sequence number.
 * @param failed_parts Expected detail.
 */
static void test_assert_only_the_record(uint32_t sequence, uint8_t failed_parts)
{
	struct security_log_event event;
	struct security_log_page page;

	zassert_ok(security_log_test_stored_event(sequence, &event), "not in the storage");
	zassert_equal(event.type, SECURITY_LOG_EVENT_USER_DATA_ERASED);
	zassert_equal(event.detail, failed_parts);
	zassert_equal(event.count, 1U);

	zassert_ok(security_log_read(1U, &page, SECURITY_LOG_TEST_TIMEOUT));
	zassert_equal(page.count, 1U, "%u events", page.count);
	zassert_equal(page.events[0].sequence, sequence);
	zassert_equal(page.latest, sequence);
}

/** @verifies REG-08, FW-26, FW-25 */
ZTEST(security_log, test_erase_of_the_user_data_leaves_its_record_only)
{
	const uint8_t failed_parts = (uint8_t)BIT(USER_DATA_ERASE_PART_VCARD);
	struct security_log_event event;
	uint32_t latest;

	test_record_events(TEST_FIRST_DETAIL);

	test_publish_erase(USER_DATA_ERASE_STEP_BEGIN, 0U);
	/* An event of the erase itself waits, and goes with the others. */
	security_log_test_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED,
				 TEST_FIRST_DETAIL + TEST_EVENTS, SECURITY_LOG_CHANGE_ERASED, 0U);
	latest = security_log_test_latest();
	k_sleep(SECURITY_LOG_TEST_AFTER_REFILL);
	zassert_equal(security_log_test_stored_event(latest, &event), -ENOENT,
		      "written before the erase of the storage");
	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES, 0U);
	zassert_equal(security_log_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);

	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE, failed_parts);

	zassert_equal(security_log_test_read_state().erase_result, USER_DATA_ERASE_RESULT_DONE);
	test_assert_only_the_record(latest + 1U, failed_parts);

	test_publish_erase(USER_DATA_ERASE_STEP_END, failed_parts);
	zassert_equal(security_log_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);

	/* A second erase of the same start-up leaves a new record. */
	test_publish_erase(USER_DATA_ERASE_STEP_BEGIN, 0U);
	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE, 0U);
	zassert_equal(security_log_test_read_state().erase_result, USER_DATA_ERASE_RESULT_DONE);
	test_assert_only_the_record(latest + 2U, 0U);

	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
}

/** @verifies REG-08, FW-26, FW-25 */
ZTEST(security_log, test_storage_that_is_not_erased_is_recorded_after_the_events)
{
	struct security_log_event event;
	uint32_t latest;

	test_record_events(TEST_FIRST_DETAIL + 20U);
	latest = security_log_test_latest();
	(void)atomic_set(&security_log_test_failing_erases, 1);

	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE, 0U);

	zassert_equal(security_log_test_read_state().erase_result, USER_DATA_ERASE_RESULT_DONE);
	zassert_ok(security_log_test_stored_event(latest, &event), "the events stay");
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.type, SECURITY_LOG_EVENT_USER_DATA_ERASED);
	zassert_equal(event.detail, BIT(USER_DATA_ERASE_PART_STORAGE));

	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
}

/** @verifies REG-08, FW-26, FW-25 */
ZTEST(security_log, test_record_of_an_erase_that_is_not_written_is_reported)
{
	uint32_t latest;

	test_record_events(TEST_FIRST_DETAIL + 40U);
	latest = security_log_test_latest();

	/* The schema version of the settings service, then the record. */
	(void)atomic_set(&security_log_test_failing_writes, 2);
	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE, 0U);
	zassert_equal(security_log_test_read_state().erase_result, USER_DATA_ERASE_RESULT_FAILED);

	/* The record is still written later. */
	(void)atomic_set(&security_log_test_failing_writes, 0);
	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	k_sleep(SECURITY_LOG_TEST_AFTER_REFILL);
	test_assert_only_the_record(latest + 1U, 0U);
}

#endif /* CONFIG_SECURITY_LOG_TEST_CONFIRMED || CONFIG_SECURITY_LOG_TEST_BUCKET */
