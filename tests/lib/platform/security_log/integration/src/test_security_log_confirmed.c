/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security event log with a confirmed image: the events, the merged
 * repetitions, the pages after the ring wraps, the firmware record, the quiesce, an erase of the
 * settings storage and a failed write. Each test records events whose type and detail no other
 * test records, since repetitions of a start-up merge.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>

#include "security_log_internal.h"
#include "security_log_test.h"

#if defined(CONFIG_SECURITY_LOG_TEST_CONFIRMED)

/** Events of the test of the pages: more than the slots of the ring. */
#define TEST_WRAP_EVENTS (SECURITY_LOG_SLOTS + 6U)

/** Sequence number of a foreign event, beyond every event of the suite, in slot 6. */
#define TEST_FOREIGN_SEQUENCE 1007U

/**
 * @brief An event that another firmware could have left in the storage.
 *
 * @param sequence Sequence number.
 * @param type Type.
 *
 * @return The event.
 */
static struct security_log_event test_foreign_event(uint32_t sequence, uint8_t type)
{
	return (struct security_log_event){
		.sequence = sequence,
		.boot = 1U,
		.type = type,
		.count = 1U,
	};
}

ZTEST(security_log, test_state_at_start_is_healthy_with_nothing_pending)
{
	zassert_true(security_log_test_state_at_start.healthy);
	zassert_false(security_log_test_state_at_start.writes_pending);
	zassert_false(security_log_test_state_at_start.quiesced);
}

/** @verifies FW-25 */
ZTEST(security_log, test_event_is_written_at_once_with_its_start_up_and_uptime)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_event event;

	security_log_test_record(SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_TOKEN_USER, 2U, 0U);

	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.boot, 1U, "the first start-up of a new storage");
	zassert_true(event.uptime <= (k_uptime_get_32() / MSEC_PER_SEC));
	zassert_equal(event.time, 0U);
	zassert_equal(event.type, SECURITY_LOG_EVENT_PIN_WRONG);
	zassert_equal(event.detail, SECURITY_LOG_PIN_TOKEN_USER);
	zassert_equal(event.count, 1U);
	zassert_equal(event.value, 2U);
	zassert_equal(event.value2, 0U);
	zassert_equal(security_log_test_latest(), latest + 1U);
	zassert_true(security_log_test_read_state().healthy);
	zassert_false(security_log_test_read_state().writes_pending);
}

/** @verifies FW-25 */
ZTEST(security_log, test_repetition_is_merged_and_its_count_written_after_the_interval)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_event event;

	security_log_test_record(SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_TOKEN_ADMIN, 2U,
				 0U);
	security_log_test_record(SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_TOKEN_ADMIN, 1U,
				 0U);
	security_log_test_record(SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_TOKEN_ADMIN, 0U,
				 0U);

	zassert_equal(security_log_test_latest(), latest + 1U, "one event for the three");
	zassert_ok(security_log_test_read_event(latest + 1U, &event));
	zassert_equal(event.count, 3U);
	zassert_equal(event.value, 0U, "the value of the latest repetition");
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.count, 1U, "the merged count waits for the interval");
	zassert_true(security_log_test_read_state().writes_pending);

	k_sleep(SECURITY_LOG_TEST_AFTER_MERGE_INTERVAL);

	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.count, 3U);
	zassert_equal(event.value, 0U);
	zassert_false(security_log_test_read_state().writes_pending);
}

/** @verifies FW-25 */
ZTEST(security_log, test_pages_give_the_latest_events_after_the_ring_wraps)
{
	struct security_log_page page;
	uint32_t expected;
	uint32_t from = 1U;
	uint32_t read = 0U;
	uint32_t latest;

	for (uint32_t index = 0U; index < TEST_WRAP_EVENTS; index++) {
		security_log_test_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED, (uint8_t)index,
					 SECURITY_LOG_CHANGE_WRITTEN, 0U);
	}
	latest = security_log_test_latest();
	zassert_true(latest >= TEST_WRAP_EVENTS);
	expected = latest - SECURITY_LOG_SLOTS + 1U;

	do {
		zassert_ok(security_log_read(from, &page, SECURITY_LOG_TEST_TIMEOUT));
		zassert_equal(page.latest, latest);
		zassert_true(page.healthy);
		for (size_t index = 0U; index < page.count; index++) {
			zassert_equal(page.events[index].sequence, expected, "gap before %u",
				      expected);
			expected++;
			read++;
		}
		from = page.next;
	} while (from <= page.latest);

	zassert_equal(read, SECURITY_LOG_SLOTS, "the slots of the ring, the latest event last");
	zassert_equal(expected, latest + 1U);
}

/** @verifies FW-25 */
ZTEST(security_log, test_firmware_record_is_written_and_read_back)
{
	const struct security_log_firmware firmware = {
		.running_known = true,
		.running = SECURITY_LOG_VERSION(1, 2, 3),
		.pending = true,
		.pending_version = SECURITY_LOG_VERSION(1, 3, 0),
	};
	struct security_log_firmware read;

	zassert_ok(security_log_firmware_set(&firmware, SECURITY_LOG_TEST_TIMEOUT));

	zassert_ok(security_log_firmware_get(&read, SECURITY_LOG_TEST_TIMEOUT));
	security_log_test_assert_firmware(&read, &firmware);
	zassert_ok(security_log_storage_read_firmware(&read));
	security_log_test_assert_firmware(&read, &firmware);
	zassert_false(security_log_test_read_state().writes_pending);
}

/** @verifies FW-25 */
ZTEST(security_log, test_reboot_writes_a_merged_count_at_once_and_quiesces)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_event event;

	security_log_test_record(SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_SECURITY_KEY, 7U,
				 0U);
	security_log_test_record(SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_SECURITY_KEY, 6U,
				 0U);
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.count, 1U);

	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_REBOOT, false);

	zassert_true(security_log_test_read_state().quiesced);
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.count, 2U);
	zassert_equal(event.value, 6U);

	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	zassert_false(security_log_test_read_state().quiesced);
}

/** @verifies FW-25 */
ZTEST(security_log, test_erase_of_the_settings_storage_keeps_the_sequence_numbers)
{
	const struct security_log_firmware firmware = {
		.running_known = false,
		.pending = true,
		.pending_version = SECURITY_LOG_VERSION(2, 0, 1),
	};
	struct security_log_firmware read;
	struct security_log_event event;
	struct security_log_page page;
	uint32_t latest;

	zassert_ok(security_log_firmware_set(&firmware, SECURITY_LOG_TEST_TIMEOUT));
	security_log_test_record(SECURITY_LOG_EVENT_VCARD_CHANGED, SECURITY_LOG_CHANGE_WRITTEN, 0U,
				 0U);
	latest = security_log_test_latest();
	zassert_ok(security_log_test_stored_event(latest, &event));

	zassert_ok(settings_service_erase(SECURITY_LOG_TEST_TIMEOUT));
	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);

	zassert_equal(security_log_test_stored_event(latest, &event), -ENOENT);
	zassert_ok(security_log_read(1U, &page, SECURITY_LOG_TEST_TIMEOUT));
	zassert_equal(page.count, 0U, "no event of the user stays");
	zassert_equal(page.latest, latest);

	/* The firmware record holds no user data: it is written again. */
	zassert_ok(security_log_storage_read_firmware(&read));
	security_log_test_assert_firmware(&read, &firmware);

	security_log_test_record(SECURITY_LOG_EVENT_VCARD_CHANGED, SECURITY_LOG_CHANGE_ERASED, 0U,
				 0U);
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.detail, SECURITY_LOG_CHANGE_ERASED);
}

/** @verifies FW-25 */
ZTEST(security_log, test_each_erase_of_a_start_up_starts_the_log_again)
{
	struct security_log_event event;
	struct security_log_page page;
	uint32_t latest;

	for (unsigned int erase = 0U; erase < 2U; erase++) {
		security_log_test_record(SECURITY_LOG_EVENT_VCARD_CHANGED,
					 SECURITY_LOG_CHANGE_WRITTEN, erase, 0U);
		latest = security_log_test_latest();
		zassert_ok(security_log_test_stored_event(latest, &event));

		zassert_ok(settings_service_erase(SECURITY_LOG_TEST_TIMEOUT));
		k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);

		zassert_equal(security_log_test_stored_event(latest, &event), -ENOENT);
		zassert_ok(security_log_read(1U, &page, SECURITY_LOG_TEST_TIMEOUT));
		zassert_equal(page.count, 0U, "an event stays after erase %u", erase + 1U);
		zassert_equal(page.latest, latest, "the sequence numbers go on");
	}
}

/** @verifies FW-25 */
ZTEST(security_log, test_failed_write_marks_the_log_unhealthy_until_a_retry_succeeds)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_state_message state;
	struct security_log_event event;

	(void)atomic_set(&security_log_test_failing_writes, 1);
	security_log_test_record(SECURITY_LOG_EVENT_PIN_BLOCKED, SECURITY_LOG_PIN_TOKEN_USER,
				 SECURITY_LOG_PIN_BLOCK_UNTIL_RESET, 0U);

	state = security_log_test_read_state();
	zassert_false(state.healthy);
	zassert_true(state.writes_pending);
	zassert_equal(security_log_test_stored_event(latest + 1U, &event), -ENOENT);
	zassert_ok(security_log_test_read_event(latest + 1U, &event), "the event waits in RAM");

	k_sleep(SECURITY_LOG_TEST_AFTER_REFILL);

	state = security_log_test_read_state();
	zassert_true(state.healthy);
	zassert_false(state.writes_pending);
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.type, SECURITY_LOG_EVENT_PIN_BLOCKED);
}

ZTEST(security_log, test_failed_write_of_the_firmware_record_is_reported)
{
	const struct security_log_firmware firmware = {
		.running_known = true,
		.running = SECURITY_LOG_VERSION(3, 1, 0),
	};
	struct security_log_firmware read;

	(void)atomic_set(&security_log_test_failing_writes, 1);
	zassert_equal(security_log_firmware_set(&firmware, SECURITY_LOG_TEST_TIMEOUT), -EIO);
	zassert_false(security_log_test_read_state().healthy);

	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);
	security_log_test_record(SECURITY_LOG_EVENT_BOOTLOADER_REQUEST, 0U, 0U, 0U);

	zassert_true(security_log_test_read_state().healthy);
	zassert_ok(security_log_storage_read_firmware(&read));
	security_log_test_assert_firmware(&read, &firmware);
}

/** @verifies FW-25 */
ZTEST(security_log, test_failed_write_of_a_merged_count_is_tried_again)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_event event;

	security_log_test_record(SECURITY_LOG_EVENT_PIN_BLOCKED, SECURITY_LOG_PIN_SECURITY_KEY,
				 SECURITY_LOG_PIN_BLOCK_UNTIL_POWER_CYCLE, 0U);
	security_log_test_record(SECURITY_LOG_EVENT_PIN_BLOCKED, SECURITY_LOG_PIN_SECURITY_KEY,
				 SECURITY_LOG_PIN_BLOCK_UNTIL_POWER_CYCLE, 0U);
	(void)atomic_set(&security_log_test_failing_writes, 1);

	k_sleep(SECURITY_LOG_TEST_AFTER_MERGE_INTERVAL);
	zassert_false(security_log_test_read_state().healthy);
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.count, 1U);

	k_sleep(SECURITY_LOG_TEST_AFTER_REFILL);
	zassert_true(security_log_test_read_state().healthy);
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.count, 2U);
}

ZTEST(security_log, test_error_state_keeps_writing_the_events)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_event event;

	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_ERROR, false);
	security_log_test_record(SECURITY_LOG_EVENT_IMAGE_UPLOADED, 0U,
				 SECURITY_LOG_VERSION(1, 4, 0), 0U);

	zassert_false(security_log_test_read_state().quiesced);
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));

	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
}

/** @verifies FW-25 */
ZTEST(security_log, test_lost_report_is_counted_in_an_event)
{
	struct security_log_event event;
	uint32_t latest;

	/* A report that cannot be published in time is lost: the channel is held. */
	zassert_ok(zbus_chan_claim(&security_log_report_channel, K_NO_WAIT));
	security_log_record(SECURITY_LOG_EVENT_ACCESS_WINDOW, SECURITY_LOG_OUTCOME_REJECTED, 0U,
			    0U);
	zassert_ok(zbus_chan_finish(&security_log_report_channel));

	security_log_test_record(SECURITY_LOG_EVENT_ACCESS_WINDOW, SECURITY_LOG_OUTCOME_SUCCEEDED,
				 0U, 0U);
	latest = security_log_test_latest();

	zassert_ok(security_log_test_stored_event(latest, &event));
	zassert_equal(event.type, SECURITY_LOG_EVENT_EVENTS_SUPPRESSED);
	zassert_equal(event.value, 0U);
	zassert_equal(event.value2, 1U, "one report lost");
	zassert_ok(security_log_test_stored_event(latest - 1U, &event));
	zassert_equal(event.detail, SECURITY_LOG_OUTCOME_SUCCEEDED);
}

ZTEST(security_log, test_reported_suppressed_events_are_never_merged)
{
	const uint32_t latest = security_log_test_latest();

	security_log_test_record(SECURITY_LOG_EVENT_EVENTS_SUPPRESSED, 0U, 5U, 0U);
	security_log_test_record(SECURITY_LOG_EVENT_EVENTS_SUPPRESSED, 0U, 5U, 0U);

	zassert_equal(security_log_test_latest(), latest + 2U);
}

ZTEST(security_log, test_request_whose_caller_does_not_wait_still_runs)
{
	const struct security_log_firmware firmware = {
		.running_known = true,
		.running = SECURITY_LOG_VERSION(4, 0, 0),
	};
	struct security_log_firmware read;
	struct security_log_page page;

	zassert_equal(security_log_read(1U, &page, K_NO_WAIT), -EAGAIN);
	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);
	zassert_equal(security_log_firmware_get(&read, K_NO_WAIT), -EAGAIN);
	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);
	zassert_equal(security_log_firmware_set(&firmware, K_NO_WAIT), -EAGAIN);
	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);

	zassert_ok(security_log_firmware_get(&read, SECURITY_LOG_TEST_TIMEOUT));
	security_log_test_assert_firmware(&read, &firmware);
}

/** @verifies FW-25 */
ZTEST(security_log, test_foreign_entries_of_the_tree_are_ignored)
{
	static const uint8_t short_value[3] = {1U, 2U, 3U};
	struct security_log_event event =
		test_foreign_event(TEST_FOREIGN_SEQUENCE, SECURITY_LOG_EVENT_PIN_WRONG);
	uint8_t data[SECURITY_LOG_EVENT_SIZE];
	struct security_log_firmware firmware;
	struct security_log_page page;

	/* Keys of the tree that are not slots, and slots that hold no event of their own. */
	zassert_ok(settings_save_one("tessera/log", short_value, sizeof(short_value)));
	zassert_ok(settings_save_one("tessera/log/99", short_value, sizeof(short_value)));
	zassert_ok(settings_save_one("tessera/log/1234", short_value, sizeof(short_value)));
	zassert_ok(settings_save_one("tessera/log/abc", short_value, sizeof(short_value)));
	zassert_ok(settings_save_one("tessera/log/7/extra", short_value, sizeof(short_value)));
	zassert_ok(settings_save_one("tessera/log/5", short_value, sizeof(short_value)));
	security_log_event_encode(&event, data);
	zassert_ok(settings_save_one("tessera/log/6", data, sizeof(data)));
	event.sequence = 0U;
	security_log_event_encode(&event, data);
	zassert_ok(settings_save_one("tessera/log/8", data, sizeof(data)));
	zassert_ok(settings_save_one("tessera/log/firmware", short_value, sizeof(short_value)));

	zassert_equal(security_log_storage_read_slot(5U, &event), -ENOENT);
	zassert_equal(security_log_storage_read_slot(6U, &event), -ENOENT,
		      "an event of another slot");
	zassert_equal(security_log_storage_read_slot(8U, &event), -ENOENT);
	zassert_ok(security_log_storage_read_firmware(&firmware));
	zassert_false(firmware.running_known);

	zassert_ok(security_log_read(TEST_FOREIGN_SEQUENCE, &page, SECURITY_LOG_TEST_TIMEOUT));
	zassert_equal(page.count, 0U, "the event of another slot is not read");
}

/** @verifies FW-25 */
ZTEST(security_log, test_uploaded_image_becomes_the_pending_version)
{
	const uint32_t version = SECURITY_LOG_VERSION(5, 1, 2);
	struct security_log_firmware firmware;

	security_log_test_record(SECURITY_LOG_EVENT_IMAGE_UPLOADED, 0U, version, 0U);

	zassert_ok(security_log_firmware_get(&firmware, SECURITY_LOG_TEST_TIMEOUT));
	zassert_true(firmware.pending);
	zassert_equal(firmware.pending_version, version);
	zassert_ok(security_log_storage_read_firmware(&firmware));
	zassert_true(firmware.pending);
	zassert_equal(firmware.pending_version, version);
}

#endif /* CONFIG_SECURITY_LOG_TEST_CONFIRMED */
