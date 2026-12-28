/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the outcome of the updates: what the application records in the security event
 * log at its start-up, and the firmware record it keeps.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/security_log.h>

#include "application_update.h"

/** Version that ran at the last start-up. */
#define TEST_OLD SECURITY_LOG_VERSION(1, 4, 0)

/** Version of an update. */
#define TEST_NEW SECURITY_LOG_VERSION(1, 5, 0)

/** Events of the evaluation of a test. */
static struct application_update_event test_events[APPLICATION_UPDATE_EVENTS_MAX];

/** Firmware record of this start-up, from the evaluation of a test. */
static struct security_log_firmware test_next;

/**
 * @brief Facts of a confirmed image of the version TEST_OLD, without an update, and an empty
 * secondary slot.
 *
 * @return The facts.
 */
static struct application_update_facts test_facts(void)
{
	return (struct application_update_facts){
		.image_confirmed = true,
		.running = TEST_OLD,
	};
}

/**
 * @brief Firmware record of a start-up of the version TEST_OLD.
 *
 * @param pending An uploaded image of the version TEST_NEW waits for its outcome.
 *
 * @return The record.
 */
static struct security_log_firmware test_record(bool pending)
{
	return (struct security_log_firmware){
		.running_known = true,
		.running = TEST_OLD,
		.pending = pending,
		.pending_version = pending ? TEST_NEW : 0U,
	};
}

/**
 * @brief Check an event of the evaluation.
 *
 * @param index Index of the event.
 * @param type Expected type.
 * @param detail Expected detail.
 * @param value Expected first value.
 * @param value2 Expected second value.
 */
static void test_assert_event(size_t index, enum security_log_event_type type, uint8_t detail,
			      uint32_t value, uint32_t value2)
{
	zassert_equal(test_events[index].type, type);
	zassert_equal(test_events[index].detail, detail);
	zassert_equal(test_events[index].value, value);
	zassert_equal(test_events[index].value2, value2);
}

ZTEST_SUITE(application_update, NULL, NULL, NULL, NULL, NULL);

ZTEST(application_update, test_version_leaves_the_build_number_out)
{
	const struct application_image_version version = {
		.major = 2U,
		.minor = 3U,
		.revision = 0x1234U,
		.build_number = 99U,
	};

	zassert_equal(application_update_version(&version), 0x02031234U);
}

/** @verifies FW-25 */
ZTEST(application_update, test_first_start_up_records_nothing_and_keeps_the_version)
{
	const struct application_update_facts facts = test_facts();
	const struct security_log_firmware record = {0};

	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 0U);
	zassert_true(test_next.running_known);
	zassert_equal(test_next.running, TEST_OLD);
	zassert_false(test_next.pending);
}

/** @verifies FW-25 */
ZTEST(application_update, test_same_version_records_nothing_and_changes_nothing)
{
	const struct application_update_facts facts = test_facts();
	const struct security_log_firmware record = test_record(false);

	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 0U);
	zassert_true(application_update_records_equal(&test_next, &record));
}

/** @verifies FW-25 */
ZTEST(application_update, test_new_version_is_an_installed_update)
{
	struct application_update_facts facts = test_facts();
	const struct security_log_firmware record = test_record(true);

	facts.running = TEST_NEW;
	facts.image_confirmed = false;
	facts.secondary_holds_image = true;

	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 1U);
	test_assert_event(0U, SECURITY_LOG_EVENT_FIRMWARE_INSTALLED,
			  SECURITY_LOG_INSTALLATION_TEST_CONFIRMED, TEST_NEW, TEST_OLD);
	zassert_equal(test_next.running, TEST_NEW);
	zassert_false(test_next.pending, "the uploaded image is installed");
	zassert_equal(test_next.pending_version, 0U);

	facts.image_confirmed = true;
	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 1U);
	test_assert_event(0U, SECURITY_LOG_EVENT_FIRMWARE_INSTALLED,
			  SECURITY_LOG_INSTALLATION_NEW_VERSION, TEST_NEW, TEST_OLD);
}

/** @verifies FW-25 */
ZTEST(application_update, test_revert_is_recorded_and_ends_the_pending_upload)
{
	struct application_update_facts facts = test_facts();
	const struct security_log_firmware record = test_record(true);

	facts.reverted = true;
	facts.reverted_version_known = true;
	facts.reverted_version = TEST_NEW;
	facts.secondary_holds_image = true;

	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 1U);
	test_assert_event(0U, SECURITY_LOG_EVENT_UPDATE_REVERTED, 1U, TEST_NEW, TEST_OLD);
	zassert_false(test_next.pending);

	facts.reverted_version_known = false;
	facts.reverted_version = 0U;
	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 1U);
	test_assert_event(0U, SECURITY_LOG_EVENT_UPDATE_REVERTED, 0U, 0U, TEST_OLD);
}

/** @verifies FW-25 */
ZTEST(application_update, test_upload_still_in_the_secondary_slot_waits)
{
	struct application_update_facts facts = test_facts();
	const struct security_log_firmware record = test_record(true);

	facts.secondary_holds_image = true;

	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 0U);
	zassert_true(test_next.pending);
	zassert_equal(test_next.pending_version, TEST_NEW);
	zassert_true(application_update_records_equal(&test_next, &record));
}

/** @verifies FW-25 */
ZTEST(application_update, test_upload_gone_without_an_installation_was_refused)
{
	const struct application_update_facts facts = test_facts();
	const struct security_log_firmware record = test_record(true);

	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 1U);
	test_assert_event(0U, SECURITY_LOG_EVENT_UPDATE_REFUSED, 0U, TEST_NEW, TEST_OLD);
	zassert_false(test_next.pending);
	zassert_equal(test_next.pending_version, 0U);
}

/** @verifies FW-25 */
ZTEST(application_update, test_other_version_installed_and_the_upload_refused)
{
	struct application_update_facts facts = test_facts();
	const struct security_log_firmware record = test_record(true);

	facts.running = SECURITY_LOG_VERSION(1, 4, 1);

	zassert_equal(application_update_evaluate(&facts, &record, &test_next, test_events), 2U);
	test_assert_event(0U, SECURITY_LOG_EVENT_FIRMWARE_INSTALLED,
			  SECURITY_LOG_INSTALLATION_NEW_VERSION, SECURITY_LOG_VERSION(1, 4, 1),
			  TEST_OLD);
	test_assert_event(1U, SECURITY_LOG_EVENT_UPDATE_REFUSED, 0U, TEST_NEW,
			  SECURITY_LOG_VERSION(1, 4, 1));
}

ZTEST(application_update, test_records_differ_in_any_value)
{
	const struct security_log_firmware record = test_record(true);
	struct security_log_firmware other = record;

	zassert_true(application_update_records_equal(&record, &other));
	other.running_known = false;
	zassert_false(application_update_records_equal(&record, &other));
	other = record;
	other.running++;
	zassert_false(application_update_records_equal(&record, &other));
	other = record;
	other.pending = false;
	zassert_false(application_update_records_equal(&record, &other));
	other = record;
	other.pending_version++;
	zassert_false(application_update_records_equal(&record, &other));
}
