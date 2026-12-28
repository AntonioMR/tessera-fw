/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the password keyboard service on the crypto service, the STSAFE-A120
 * driver and its emulator: the slots in data zone 1 of a paired secure element.
 *
 * The expected bytes follow the layout of password_slot.h: "Contraseña-1" is 12 characters in 13
 * bytes, and its first 9 characters are 10 bytes.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/password.h>
#include <tessera/security_log.h>
#include <tessera/test/security_log_reports.h>

#include "password_slot.h"
#include "password_test.h"

ZTEST_SUITE(password_service, NULL, password_test_setup, password_test_before, NULL, NULL);

ZTEST(password_service, test_a_zone_of_zeros_holds_empty_slots)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	memset(statuses, 0xa5, sizeof(statuses));
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	for (size_t slot = 0U; slot < PASSWORD_SLOT_COUNT; slot++) {
		zassert_false(statuses[slot].stored, "slot %zu", slot);
		zassert_equal(statuses[slot].settings.omitted_count, 0U, "slot %zu", slot);
		zassert_false(statuses[slot].settings.enter, "slot %zu", slot);
	}
	password_test_assert_state(true, true, 0U);
}

/**
 * @brief Check the changes of a slot that the password keyboard recorded in the security event
 * log.
 *
 * @param slot Slot, or SECURITY_LOG_DETAIL_ALL_SLOTS.
 * @param change Change of the last event of the slot, an enum security_log_change.
 * @param count Events of the slot.
 */
static void test_assert_password_events(uint8_t slot, uint32_t change, size_t count)
{
	struct test_security_log_report report;

	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PASSWORD_CHANGED, slot),
		      count);
	zassert_true(test_security_log_reports_last_of(SECURITY_LOG_EVENT_PASSWORD_CHANGED, slot,
						       &report));
	zassert_equal(report.value, change);
}

/** @verifies FR-15, FW-25 */
ZTEST(password_service, test_write_stores_the_record_in_the_secure_element)
{
	uint8_t record[PASSWORD_SLOT_RECORD_SIZE];
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	password_test_write(1U);

	password_test_read_zone(PASSWORD_SLOT_RECORD_OFFSET(1U), record, sizeof(record));
	zassert_mem_equal(record, password_test_record_header, PASSWORD_SLOT_RECORD_HEADER_SIZE);
	zassert_mem_equal(&record[PASSWORD_SLOT_RECORD_HEADER_SIZE], password_test_password,
			  sizeof(password_test_password));
	for (size_t index = PASSWORD_SLOT_RECORD_HEADER_SIZE + sizeof(password_test_password);
	     index < sizeof(record); index++) {
		zassert_equal(record[index], 0U, "byte %zu", index);
	}
	password_test_assert_state(true, true, BIT(1));

	/* The list gives the settings, never the password. */
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_true(statuses[1].stored);
	zassert_equal(statuses[1].settings.layout, PASSWORD_LAYOUT_SPANISH_SPAIN);
	zassert_equal(statuses[1].settings.omitted_count, 3U);
	zassert_true(statuses[1].settings.enter);
	zassert_false(statuses[0].stored);
	zassert_false(statuses[2].stored);
	zassert_false(statuses[3].stored);

	/* A new password replaces the previous one, with its own settings. */
	zassert_ok(password_write(1U, (const uint8_t *)"Pa~ss", 5U,
				  (struct password_slot_settings){
					  .layout = PASSWORD_LAYOUT_ENGLISH_UNITED_STATES,
					  .omitted_count = 1U,
				  },
				  NULL, PASSWORD_TEST_TIMEOUT));
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_equal(statuses[1].settings.layout, PASSWORD_LAYOUT_ENGLISH_UNITED_STATES);
	zassert_equal(statuses[1].settings.omitted_count, 1U);
	zassert_false(statuses[1].settings.enter);
	password_test_assert_zone_zero(PASSWORD_SLOT_PASSWORD_OFFSET(1U) + 5U,
				       PASSWORD_SLOT_RECORD_SIZE -
					       PASSWORD_SLOT_RECORD_HEADER_SIZE - 5U);

	/* Security event log: each write of the slot, never the password. */
	test_assert_password_events(1U, SECURITY_LOG_CHANGE_WRITTEN, 2U);
	zassert_equal(test_security_log_reports_count(), 2U);
}

/** @verifies FR-15 */
ZTEST(password_service, test_write_checks_the_password_before_the_secure_element)
{
	static const uint8_t too_long[PASSWORD_SIZE_MAX + 1U] = {0x61};
	const unsigned int commands = password_test_commands();
	size_t error_position = SIZE_MAX;

	zassert_equal(password_write(0U, (const uint8_t *)"Pa~ss", 5U, password_test_settings,
				     &error_position, PASSWORD_TEST_TIMEOUT),
		      -ENOTSUP);
	zassert_equal(error_position, 2U);
	zassert_equal(password_write(0U, (const uint8_t *)"ab\xc3", 3U, password_test_settings,
				     &error_position, PASSWORD_TEST_TIMEOUT),
		      -EILSEQ);
	zassert_equal(error_position, 2U);
	zassert_equal(password_write(0U, (const uint8_t *)"abc", 3U, password_test_settings,
				     &error_position, PASSWORD_TEST_TIMEOUT),
		      -ERANGE);
	zassert_equal(password_write(0U, password_test_password, 0U, password_test_settings, NULL,
				     PASSWORD_TEST_TIMEOUT),
		      -ENODATA);
	zassert_equal(password_write(0U, too_long, sizeof(too_long), password_test_settings, NULL,
				     PASSWORD_TEST_TIMEOUT),
		      -EMSGSIZE);
	zassert_equal(password_write(PASSWORD_SLOT_COUNT, password_test_password,
				     sizeof(password_test_password), password_test_settings, NULL,
				     PASSWORD_TEST_TIMEOUT),
		      -EINVAL);
	zassert_equal(
		password_write(0U, NULL, 1U, password_test_settings, NULL, PASSWORD_TEST_TIMEOUT),
		-EINVAL);
	zassert_equal(
		password_write(0U, password_test_password, sizeof(password_test_password),
			       (struct password_slot_settings){.layout = PASSWORD_LAYOUT_COUNT},
			       NULL, PASSWORD_TEST_TIMEOUT),
		-EINVAL);

	/* None of them reached the secure element, or the security event log. */
	zassert_equal(password_test_commands(), commands);
	password_test_assert_zone_zero(PASSWORD_SLOT_AREA_OFFSET, PASSWORD_TEST_AREA_USED_SIZE);
	zassert_equal(test_security_log_reports_count(), 0U);
}

/** @verifies FR-15, FW-25 */
ZTEST(password_service, test_clear_erases_one_slot)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];
	uint8_t record[PASSWORD_SLOT_RECORD_SIZE];

	password_test_write(0U);
	password_test_write(2U);
	password_test_assert_state(true, true, BIT(0) | BIT(2));

	zassert_ok(password_clear(0U, PASSWORD_TEST_TIMEOUT));
	password_test_assert_zone_zero(PASSWORD_SLOT_RECORD_OFFSET(0U), PASSWORD_SLOT_RECORD_SIZE);
	password_test_read_zone(PASSWORD_SLOT_RECORD_OFFSET(2U), record, sizeof(record));
	zassert_mem_equal(record, password_test_record_header, PASSWORD_SLOT_RECORD_HEADER_SIZE);
	password_test_assert_state(true, true, BIT(2));

	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_false(statuses[0].stored);
	zassert_true(statuses[2].stored);

	/* An empty slot, and a slot that does not exist. */
	zassert_ok(password_clear(0U, PASSWORD_TEST_TIMEOUT));
	zassert_equal(password_clear(PASSWORD_SLOT_COUNT, PASSWORD_TEST_TIMEOUT), -EINVAL);

	/* Security event log: the write and every clear that ran, of an empty slot too. */
	test_assert_password_events(0U, SECURITY_LOG_CHANGE_ERASED, 3U);
	zassert_equal(test_security_log_reports_count(), 4U, "two writes, two clears");
}

/** @verifies FR-15 */
ZTEST(password_service, test_clear_all_erases_every_slot_and_formats_the_area)
{
	static const uint8_t foreign[PASSWORD_SLOT_AREA_HEADER_SIZE] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	};
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];
	uint8_t record[PASSWORD_SLOT_RECORD_SIZE];

	password_test_write(3U);

	/* Data of another format: the service reads nothing and writes nothing over it. */
	zassert_ok(stsafe_a120_emulator_write_zone(
		password_test_emulator, PASSWORD_TEST_DEVICE_ZONE, PASSWORD_SLOT_AREA_OFFSET,
		foreign, sizeof(foreign)));
	zassert_equal(password_list(statuses, PASSWORD_TEST_TIMEOUT), -EBADMSG);
	password_test_assert_state(false, false, 0U);
	zassert_equal(password_clear(3U, PASSWORD_TEST_TIMEOUT), -EBADMSG);
	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, PASSWORD_TEST_TIMEOUT),
		      -EBADMSG);
	password_test_assert_zone_zero(PASSWORD_SLOT_RECORD_OFFSET(0U), PASSWORD_SLOT_RECORD_SIZE);
	password_test_read_zone(PASSWORD_SLOT_RECORD_OFFSET(3U), record, sizeof(record));
	zassert_mem_equal(record, password_test_record_header, PASSWORD_SLOT_RECORD_HEADER_SIZE);

	/* Clearing all formats the area again. */
	zassert_ok(password_clear_all(PASSWORD_TEST_TIMEOUT));
	password_test_assert_zone_zero(PASSWORD_SLOT_AREA_OFFSET, PASSWORD_TEST_AREA_USED_SIZE);
	password_test_assert_state(true, true, 0U);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	for (size_t slot = 0U; slot < PASSWORD_SLOT_COUNT; slot++) {
		zassert_false(statuses[slot].stored, "slot %zu", slot);
	}

	/* Security event log: the refused clear is no event, the clear of all is one. */
	test_assert_password_events(SECURITY_LOG_DETAIL_ALL_SLOTS, SECURITY_LOG_CHANGE_ERASED, 1U);
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PASSWORD_CHANGED, 3U),
		      1U, "the write only");
}

ZTEST(password_service, test_a_damaged_record_is_reported_and_cleared)
{
	/* 12 characters in 5 bytes. */
	static const uint8_t damaged[PASSWORD_SLOT_RECORD_HEADER_SIZE] = {
		0x01, 0x05, 0x0c, 0x00, 0x05, 0x00, 0x00, 0x00,
	};
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	zassert_ok(stsafe_a120_emulator_write_zone(
		password_test_emulator, PASSWORD_TEST_DEVICE_ZONE, PASSWORD_SLOT_RECORD_OFFSET(2U),
		damaged, sizeof(damaged)));
	zassert_equal(password_list(statuses, PASSWORD_TEST_TIMEOUT), -EBADMSG);
	password_test_assert_state(false, false, 0U);

	zassert_ok(password_clear(2U, PASSWORD_TEST_TIMEOUT));
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_false(statuses[2].stored);
	password_test_assert_state(true, true, 0U);
}

ZTEST(password_service, test_an_unpaired_unit_has_no_slots)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	password_test_new_secure_element(false);

	zassert_equal(password_list(statuses, PASSWORD_TEST_TIMEOUT), -EPERM);
	password_test_assert_state(true, false, 0U);
	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, PASSWORD_TEST_TIMEOUT),
		      -EPERM);
	zassert_equal(password_clear_all(PASSWORD_TEST_TIMEOUT), -EPERM);
}

ZTEST(password_service, test_a_secure_element_that_does_not_answer)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	password_test_write(0U);

	stsafe_a120_emulator_refuse_next_transfers(password_test_emulator,
						   CONFIG_TESSERA_STSAFE_A120_RETRY_COUNT + 1U);
	zassert_equal(password_list(statuses, PASSWORD_TEST_TIMEOUT), -EIO);
	password_test_assert_state(false, false, 0U);

	/* The crypto service gave up on the read, which still runs to its end: wait for it. */
	zassert_true(password_test_wait_for_crypto_health(false));

	/* The next access succeeds and sets the health again. */
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_true(statuses[0].stored);
	password_test_assert_state(true, true, BIT(0));
}

ZTEST(password_service, test_list_refuses_no_output)
{
	zassert_equal(password_list(NULL, PASSWORD_TEST_TIMEOUT), -EINVAL);
}

ZTEST(password_service, test_requests_before_the_start_are_refused)
{
	ARRAY_FOR_EACH(password_test_results_before_start, index) {
		zassert_equal(password_test_results_before_start[index], -ENODEV, "request %zu",
			      index);
	}
}

/** @verifies FR-15 */
ZTEST(password_service, test_a_request_runs_to_its_end_when_its_caller_gives_up)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	/*
	 * The test thread is cooperative: a caller that does not wait gives up before the
	 * request runs, and the next caller finds the request slot still held.
	 */
	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, K_NO_WAIT),
		      -EAGAIN);
	zassert_equal(password_clear(0U, K_NO_WAIT), -EAGAIN);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_true(statuses[0].stored);

	zassert_equal(password_clear(0U, K_NO_WAIT), -EAGAIN);
	zassert_equal(password_clear_all(K_NO_WAIT), -EAGAIN);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_false(statuses[0].stored);

	password_test_write(1U);
	zassert_equal(password_clear_all(K_NO_WAIT), -EAGAIN);
	zassert_equal(password_list(statuses, K_NO_WAIT), -EAGAIN);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_false(statuses[1].stored);

	zassert_equal(password_list(statuses, K_NO_WAIT), -EAGAIN);
	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, K_NO_WAIT),
		      -EAGAIN);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	password_test_assert_state(true, true, 0U);
}
