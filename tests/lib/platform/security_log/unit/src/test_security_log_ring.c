/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security event log without the module and the settings storage: the catalog,
 * which a later firmware may only extend, the format of the storage, the retained state, and the
 * logic of the ring.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/security_log.h>

#include "security_log_internal.h"

/** A released value of the catalog: its name and its number never change. */
struct test_released_value {
	/** Name of the value. */
	const char *name;
	/** Value in the firmware. */
	unsigned int value;
	/** Value as released, fixed for good. */
	unsigned int released;
};

/**
 * The released values of the catalog. A new value is appended here; an entry is never changed, so
 * a firmware that reorders or reuses a value fails this test.
 */
static const struct test_released_value test_released_values[] = {
	{"EVENTS_SUPPRESSED", SECURITY_LOG_EVENT_EVENTS_SUPPRESSED, 1U},
	{"PIN_SETUP", SECURITY_LOG_EVENT_PIN_SETUP, 2U},
	{"PIN_WRONG", SECURITY_LOG_EVENT_PIN_WRONG, 3U},
	{"PIN_BLOCKED", SECURITY_LOG_EVENT_PIN_BLOCKED, 4U},
	{"PIN_CHANGED", SECURITY_LOG_EVENT_PIN_CHANGED, 5U},
	{"FACTORY_RESET", SECURITY_LOG_EVENT_FACTORY_RESET, 6U},
	{"VCARD_CHANGED", SECURITY_LOG_EVENT_VCARD_CHANGED, 7U},
	{"PASSWORD_CHANGED", SECURITY_LOG_EVENT_PASSWORD_CHANGED, 8U},
	{"FIRMWARE_INSTALLED", SECURITY_LOG_EVENT_FIRMWARE_INSTALLED, 9U},
	{"UPDATE_REVERTED", SECURITY_LOG_EVENT_UPDATE_REVERTED, 10U},
	{"UPDATE_REFUSED", SECURITY_LOG_EVENT_UPDATE_REFUSED, 11U},
	{"IMAGE_UPLOADED", SECURITY_LOG_EVENT_IMAGE_UPLOADED, 12U},
	{"UPLOAD_WINDOW", SECURITY_LOG_EVENT_UPLOAD_WINDOW, 13U},
	{"ACCESS_WINDOW", SECURITY_LOG_EVENT_ACCESS_WINDOW, 14U},
	{"BOOTLOADER_REQUEST", SECURITY_LOG_EVENT_BOOTLOADER_REQUEST, 15U},
	{"PARAMETER_CHANGED", SECURITY_LOG_EVENT_PARAMETER_CHANGED, 16U},
	{"BOND_CREATED", SECURITY_LOG_EVENT_BOND_CREATED, 17U},
	{"BOND_REMOVED", SECURITY_LOG_EVENT_BOND_REMOVED, 18U},
	{"USER_DATA_ERASED", SECURITY_LOG_EVENT_USER_DATA_ERASED, 19U},
	{"PIN_TOKEN_USER", SECURITY_LOG_PIN_TOKEN_USER, 1U},
	{"PIN_TOKEN_RESETTING_CODE", SECURITY_LOG_PIN_TOKEN_RESETTING_CODE, 2U},
	{"PIN_TOKEN_ADMIN", SECURITY_LOG_PIN_TOKEN_ADMIN, 3U},
	{"PIN_SECURITY_KEY", SECURITY_LOG_PIN_SECURITY_KEY, 4U},
	{"PIN_BLOCK_UNTIL_RESET", SECURITY_LOG_PIN_BLOCK_UNTIL_RESET, 1U},
	{"PIN_BLOCK_UNTIL_POWER_CYCLE", SECURITY_LOG_PIN_BLOCK_UNTIL_POWER_CYCLE, 2U},
	{"PIN_CHANGE_CHANGED", SECURITY_LOG_PIN_CHANGE_CHANGED, 1U},
	{"PIN_CHANGE_RESET_WITH_RESETTING_CODE", SECURITY_LOG_PIN_CHANGE_RESET_WITH_RESETTING_CODE,
	 2U},
	{"PIN_CHANGE_RESET_WITH_ADMIN_PIN", SECURITY_LOG_PIN_CHANGE_RESET_WITH_ADMIN_PIN, 3U},
	{"PIN_CHANGE_SET", SECURITY_LOG_PIN_CHANGE_SET, 4U},
	{"PIN_CHANGE_CLEARED", SECURITY_LOG_PIN_CHANGE_CLEARED, 5U},
	{"OUTCOME_SUCCEEDED", SECURITY_LOG_OUTCOME_SUCCEEDED, 1U},
	{"OUTCOME_REJECTED", SECURITY_LOG_OUTCOME_REJECTED, 2U},
	{"OUTCOME_TIMED_OUT", SECURITY_LOG_OUTCOME_TIMED_OUT, 3U},
	{"OUTCOME_FAILED", SECURITY_LOG_OUTCOME_FAILED, 4U},
	{"FUNCTION_TOKEN", SECURITY_LOG_FUNCTION_TOKEN, 1U},
	{"FUNCTION_SECURITY_KEY", SECURITY_LOG_FUNCTION_SECURITY_KEY, 2U},
	{"FACTORY_RESET_ERASED", SECURITY_LOG_FACTORY_RESET_ERASED, 1U},
	{"FACTORY_RESET_COMPLETED_AFTER_POWER_LOSS",
	 SECURITY_LOG_FACTORY_RESET_COMPLETED_AFTER_POWER_LOSS, 2U},
	{"FACTORY_RESET_ACTIVATED", SECURITY_LOG_FACTORY_RESET_ACTIVATED, 3U},
	{"CHANGE_WRITTEN", SECURITY_LOG_CHANGE_WRITTEN, 1U},
	{"CHANGE_ERASED", SECURITY_LOG_CHANGE_ERASED, 2U},
	{"INSTALLATION_TEST_CONFIRMED", SECURITY_LOG_INSTALLATION_TEST_CONFIRMED, 1U},
	{"INSTALLATION_NEW_VERSION", SECURITY_LOG_INSTALLATION_NEW_VERSION, 2U},
	{"DETAIL_ALL_SLOTS", SECURITY_LOG_DETAIL_ALL_SLOTS, 0xFFU},
	{"SLOTS", SECURITY_LOG_SLOTS, 64U},
	{"PARAMETER_CHANGE_SET", SECURITY_LOG_PARAMETER_CHANGE_SET, 0U},
	{"PARAMETER_CHANGE_DEFAULT", SECURITY_LOG_PARAMETER_CHANGE_DEFAULT, 1U},
};

/** Retained state of the tests. */
static struct security_log_retained test_retained;

/** Fake storage of the start tests: one event per slot. */
static struct security_log_event test_storage[SECURITY_LOG_SLOTS];

/** The slot of the fake storage holds an event. */
static bool test_storage_used[SECURITY_LOG_SLOTS];

/** Result of a load of the fake storage. */
static int test_storage_load_result;

/**
 * @brief Read the event of a slot of the fake storage.
 *
 * @param slot Slot.
 * @param[out] event Event.
 *
 * @retval 0       Success.
 * @retval -ENOENT The slot holds no event.
 */
static int test_storage_read_slot(uint32_t slot, struct security_log_event *event)
{
	if (!test_storage_used[slot]) {
		return -ENOENT;
	}

	*event = test_storage[slot];
	return 0;
}

/**
 * @brief Read every event of the fake storage.
 *
 * @param callback Called with each event.
 * @param argument Argument of the callback.
 *
 * @return test_storage_load_result.
 */
static int test_storage_load(void (*callback)(const struct security_log_event *event,
					      void *argument),
			     void *argument)
{
	for (size_t slot = 0U; slot < ARRAY_SIZE(test_storage); slot++) {
		if (test_storage_used[slot]) {
			callback(&test_storage[slot], argument);
		}
	}

	return test_storage_load_result;
}

/** Access to the fake storage. */
static const struct security_log_storage_access test_storage_access = {
	.read_slot = test_storage_read_slot,
	.load = test_storage_load,
};

/**
 * @brief Put an event in its slot of the fake storage.
 *
 * @param sequence Sequence number.
 * @param boot Start-up.
 */
static void test_store(uint32_t sequence, uint32_t boot)
{
	const uint32_t slot = security_log_slot(sequence);

	test_storage[slot] = (struct security_log_event){
		.sequence = sequence,
		.boot = boot,
		.type = SECURITY_LOG_EVENT_VCARD_CHANGED,
		.detail = SECURITY_LOG_CHANGE_WRITTEN,
		.count = 1U,
	};
	test_storage_used[slot] = true;
}

/**
 * @brief An event with every field set.
 *
 * @param sequence Sequence number.
 * @param boot Start-up.
 * @param type Type.
 * @param detail Detail.
 *
 * @return The event.
 */
static struct security_log_event test_event(uint32_t sequence, uint32_t boot, uint8_t type,
					    uint8_t detail)
{
	return (struct security_log_event){
		.sequence = sequence,
		.boot = boot,
		.uptime = 300U + sequence,
		.time = 0U,
		.type = type,
		.detail = detail,
		.count = 1U,
		.value = 2U,
		.value2 = 0U,
	};
}

/**
 * @brief Put an event in an entry of the retained state of the tests.
 *
 * @param index Index of the entry.
 * @param event Event.
 * @param state State of the entry.
 */
static void test_set_entry(size_t index, const struct security_log_event *event,
			   enum security_log_entry_state state)
{
	test_retained.entries[index].event = *event;
	test_retained.entries[index].state = (uint8_t)state;
	test_retained.entries[index].unconfirmed = 0U;
	security_log_retained_seal(&test_retained);
}

/**
 * @brief Start each test with a new retained state: start-up 5, head 40, 10 tokens.
 *
 * @param fixture Unused.
 */
static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	security_log_retained_create(&test_retained, 5U, 40U, 10U);
	(void)memset(test_storage, 0, sizeof(test_storage));
	(void)memset(test_storage_used, 0, sizeof(test_storage_used));
	test_storage_load_result = 0;
}

ZTEST_SUITE(security_log_ring, NULL, NULL, test_before, NULL, NULL);

/** @verifies FW-25 */
ZTEST(security_log_ring, test_catalog_values_are_frozen)
{
	for (size_t index = 0U; index < ARRAY_SIZE(test_released_values); index++) {
		zassert_equal(test_released_values[index].value,
			      test_released_values[index].released, "%s changed",
			      test_released_values[index].name);
	}
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_event_format_of_the_storage_is_frozen)
{
	static const uint8_t expected[SECURITY_LOG_EVENT_SIZE] = {
		0x11, 0x22, 0x33, 0x44, /* sequence */
		0x05, 0x00, 0x00, 0x00, /* start-up */
		0x2C, 0x01, 0x00, 0x00, /* uptime */
		0x00, 0x00, 0x00, 0x00, /* time */
		0x03,                   /* type */
		0x01,                   /* detail */
		0x02, 0x01,             /* count */
		0x02, 0x00, 0x00, 0x00, /* value */
		0x03, 0x00, 0x00, 0x01, /* value2 */
	};
	const struct security_log_event event = {
		.sequence = 0x44332211U,
		.boot = 5U,
		.uptime = 300U,
		.time = 0U,
		.type = SECURITY_LOG_EVENT_PIN_WRONG,
		.detail = SECURITY_LOG_PIN_TOKEN_USER,
		.count = 0x0102U,
		.value = 2U,
		.value2 = 0x01000003U,
	};
	uint8_t data[SECURITY_LOG_EVENT_SIZE];
	struct security_log_event decoded;

	security_log_event_encode(&event, data);
	zassert_mem_equal(data, expected, sizeof(expected));

	zassert_ok(security_log_event_decode(data, sizeof(data), &decoded));
	zassert_mem_equal(&decoded, &event, sizeof(event));
}

ZTEST(security_log_ring, test_decode_refuses_data_that_hold_no_event)
{
	const struct security_log_event event =
		test_event(7U, 2U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
	uint8_t data[SECURITY_LOG_EVENT_SIZE];
	struct security_log_event decoded;

	security_log_event_encode(&event, data);
	zassert_equal(security_log_event_decode(data, sizeof(data) - 1U, &decoded), -EMSGSIZE);

	(void)memset(data, 0, sizeof(data));
	zassert_equal(security_log_event_decode(data, sizeof(data), &decoded), -EINVAL);

	security_log_event_encode(&event, data);
	data[18] = 0U;
	data[19] = 0U;
	zassert_equal(security_log_event_decode(data, sizeof(data), &decoded), -EINVAL,
		      "an event without a count");
}

ZTEST(security_log_ring, test_firmware_record_round_trip_and_layout)
{
	const struct security_log_firmware firmware = {
		.running_known = true,
		.running = SECURITY_LOG_VERSION(1, 2, 3),
		.pending = true,
		.pending_version = SECURITY_LOG_VERSION(1, 3, 0),
	};
	uint8_t data[SECURITY_LOG_FIRMWARE_SIZE];
	struct security_log_firmware decoded;

	zassert_equal(SECURITY_LOG_VERSION(1, 2, 3), 0x01020003U);

	security_log_firmware_encode(&firmware, data);
	zassert_equal(data[0], SECURITY_LOG_FIRMWARE_LAYOUT);
	zassert_ok(security_log_firmware_decode(data, sizeof(data), &decoded));
	zassert_true(decoded.running_known);
	zassert_equal(decoded.running, firmware.running);
	zassert_true(decoded.pending);
	zassert_equal(decoded.pending_version, firmware.pending_version);

	zassert_equal(security_log_firmware_decode(data, sizeof(data) - 1U, &decoded), -EINVAL);
	data[0] = SECURITY_LOG_FIRMWARE_LAYOUT + 1U;
	zassert_equal(security_log_firmware_decode(data, sizeof(data), &decoded), -EINVAL);
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_ring_wrap_keeps_the_latest_events)
{
	struct security_log_event storage[SECURITY_LOG_SLOTS] = {0};
	struct security_log_page page = {0};
	const uint32_t written = (2U * SECURITY_LOG_SLOTS) + 2U;

	for (uint32_t sequence = 1U; sequence <= written; sequence++) {
		storage[security_log_slot(sequence)] =
			test_event(sequence, 1U, SECURITY_LOG_EVENT_VCARD_CHANGED, 1U);
	}

	/* The latest event is kept, with the 63 before it. */
	zassert_equal(storage[security_log_slot(written)].sequence, written);
	for (size_t slot = 0U; slot < ARRAY_SIZE(storage); slot++) {
		security_log_page_add(&page, 1U, &storage[slot]);
	}
	zassert_equal(page.count, SECURITY_LOG_PAGE_EVENTS);
	for (size_t index = 0U; index < page.count; index++) {
		zassert_equal(page.events[index].sequence,
			      written - SECURITY_LOG_SLOTS + 1U + (uint32_t)index);
	}
}

ZTEST(security_log_ring, test_retained_state_is_valid_until_it_changes)
{
	struct security_log_retained copy;

	zassert_true(security_log_retained_is_valid(&test_retained));
	zassert_equal(test_retained.boot, 5U);
	zassert_equal(test_retained.head, 40U);
	zassert_equal(test_retained.tokens, 10U);

	copy = test_retained;
	copy.tokens++;
	zassert_false(security_log_retained_is_valid(&copy), "changed without a seal");

	copy = test_retained;
	copy.magic++;
	security_log_retained_seal(&copy);
	zassert_false(security_log_retained_is_valid(&copy), "another magic");

	copy = test_retained;
	copy.layout++;
	security_log_retained_seal(&copy);
	zassert_false(security_log_retained_is_valid(&copy), "another layout");

	copy = test_retained;
	copy.size--;
	security_log_retained_seal(&copy);
	zassert_false(security_log_retained_is_valid(&copy), "another size");

	copy = test_retained;
	copy.entries[3].state = 9U;
	security_log_retained_seal(&copy);
	zassert_false(security_log_retained_is_valid(&copy), "an unknown entry state");

	copy = test_retained;
	copy.entries[3].state = SECURITY_LOG_ENTRY_WAITING;
	security_log_retained_seal(&copy);
	zassert_false(security_log_retained_is_valid(&copy), "an entry without an event");
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_retained_state_matches_only_the_head_of_the_storage)
{
	struct security_log_event head = test_event(40U, 4U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
	struct security_log_retained empty;

	zassert_true(security_log_retained_matches(&test_retained, &head));
	zassert_false(security_log_retained_matches(&test_retained, NULL));

	head.sequence = 40U + SECURITY_LOG_SLOTS;
	zassert_false(security_log_retained_matches(&test_retained, &head),
		      "the slot holds a later event");

	security_log_retained_create(&empty, 1U, 0U, 10U);
	zassert_false(security_log_retained_matches(&empty, NULL), "no head");
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_start_counts_the_start_up_and_drops_unconfirmed_events)
{
	const struct security_log_event confirmed =
		test_event(41U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
	const struct security_log_event unconfirmed =
		test_event(42U, 5U, SECURITY_LOG_EVENT_FIRMWARE_INSTALLED, 2U);

	test_set_entry(0U, &confirmed, SECURITY_LOG_ENTRY_WAITING);
	test_set_entry(1U, &unconfirmed, SECURITY_LOG_ENTRY_WAITING);
	test_retained.entries[1].unconfirmed = 1U;
	security_log_retained_seal(&test_retained);

	security_log_retained_start(&test_retained);

	zassert_true(security_log_retained_is_valid(&test_retained));
	zassert_equal(test_retained.boot, 6U);
	zassert_equal(test_retained.entries[0].state, SECURITY_LOG_ENTRY_WAITING);
	zassert_equal(test_retained.entries[1].state, SECURITY_LOG_ENTRY_EMPTY);
	zassert_equal(security_log_latest_sequence(&test_retained), 41U);

	test_retained.boot = UINT32_MAX;
	security_log_retained_start(&test_retained);
	zassert_equal(test_retained.boot, UINT32_MAX, "the start-up number stays at its highest");
}

ZTEST(security_log_ring, test_latest_sequence_counts_the_waiting_events)
{
	const struct security_log_event waiting =
		test_event(45U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
	const struct security_log_event older =
		test_event(30U, 4U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);

	zassert_equal(security_log_latest_sequence(&test_retained), 40U);

	test_set_entry(2U, &older, SECURITY_LOG_ENTRY_WRITTEN);
	zassert_equal(security_log_latest_sequence(&test_retained), 40U);

	test_set_entry(4U, &waiting, SECURITY_LOG_ENTRY_WAITING);
	zassert_equal(security_log_latest_sequence(&test_retained), 45U);
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_repetition_merges_into_the_latest_event_of_this_start_up)
{
	const struct security_log_event earlier =
		test_event(38U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_TOKEN_USER);
	const struct security_log_event later =
		test_event(40U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_TOKEN_USER);
	const struct security_log_event previous_start_up =
		test_event(36U, 4U, SECURITY_LOG_EVENT_VCARD_CHANGED, 1U);

	zassert_equal(security_log_find_merge(&test_retained, SECURITY_LOG_EVENT_PIN_WRONG,
					      SECURITY_LOG_PIN_TOKEN_USER),
		      -1);

	test_set_entry(1U, &later, SECURITY_LOG_ENTRY_WRITTEN);
	test_set_entry(3U, &earlier, SECURITY_LOG_ENTRY_WRITTEN);
	test_set_entry(5U, &previous_start_up, SECURITY_LOG_ENTRY_WRITTEN);

	zassert_equal(security_log_find_merge(&test_retained, SECURITY_LOG_EVENT_PIN_WRONG,
					      SECURITY_LOG_PIN_TOKEN_USER),
		      1);
	zassert_equal(security_log_find_merge(&test_retained, SECURITY_LOG_EVENT_PIN_WRONG,
					      SECURITY_LOG_PIN_TOKEN_ADMIN),
		      -1, "another detail");
	zassert_equal(security_log_find_merge(&test_retained, SECURITY_LOG_EVENT_VCARD_CHANGED, 1U),
		      -1, "an event of the previous start-up");

	test_retained.entries[1].event.count = SECURITY_LOG_COUNT_MAX;
	zassert_equal(security_log_find_merge(&test_retained, SECURITY_LOG_EVENT_PIN_WRONG,
					      SECURITY_LOG_PIN_TOKEN_USER),
		      -1, "a count at its highest");
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_free_entry_is_empty_or_the_oldest_written_one)
{
	const enum security_log_entry_state pending[] = {SECURITY_LOG_ENTRY_WAITING,
							 SECURITY_LOG_ENTRY_MERGED};

	zassert_equal(security_log_find_free(&test_retained), 0);

	for (size_t index = 0U; index < SECURITY_LOG_RECENT_EVENTS; index++) {
		const struct security_log_event event = test_event(
			50U - (uint32_t)index, 5U, SECURITY_LOG_EVENT_PIN_WRONG, (uint8_t)index);

		test_set_entry(index, &event, SECURITY_LOG_ENTRY_WRITTEN);
	}
	zassert_equal(security_log_find_free(&test_retained), SECURITY_LOG_RECENT_EVENTS - 1U,
		      "the oldest written event");

	for (size_t index = 0U; index < SECURITY_LOG_RECENT_EVENTS; index++) {
		test_retained.entries[index].state = (uint8_t)pending[index % ARRAY_SIZE(pending)];
	}
	zassert_equal(security_log_find_free(&test_retained), -1,
		      "an event that waits is never taken");
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_waiting_events_are_written_oldest_first)
{
	const struct security_log_event newer =
		test_event(44U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
	const struct security_log_event older =
		test_event(42U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, 2U);
	const struct security_log_event written =
		test_event(41U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, 3U);

	zassert_equal(security_log_find_waiting(&test_retained), -1);

	test_set_entry(0U, &written, SECURITY_LOG_ENTRY_WRITTEN);
	test_set_entry(2U, &newer, SECURITY_LOG_ENTRY_WAITING);
	test_set_entry(6U, &older, SECURITY_LOG_ENTRY_WAITING);

	zassert_equal(security_log_find_waiting(&test_retained), 6);
}

ZTEST(security_log_ring, test_pending_entries_are_waiting_and_merged_ones)
{
	struct security_log_entry entry = {0};

	zassert_false(security_log_entry_is_pending(&entry));
	entry.state = SECURITY_LOG_ENTRY_WAITING;
	zassert_true(security_log_entry_is_pending(&entry));
	entry.state = SECURITY_LOG_ENTRY_WRITTEN;
	zassert_false(security_log_entry_is_pending(&entry));
	entry.state = SECURITY_LOG_ENTRY_MERGED;
	zassert_true(security_log_entry_is_pending(&entry));
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_confirmation_keeps_the_events_and_a_revert_drops_them)
{
	const struct security_log_event first =
		test_event(41U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
	const struct security_log_event second =
		test_event(42U, 5U, SECURITY_LOG_EVENT_PIN_WRONG, 2U);

	test_set_entry(0U, &first, SECURITY_LOG_ENTRY_WAITING);
	test_set_entry(1U, &second, SECURITY_LOG_ENTRY_WAITING);
	test_retained.entries[0].unconfirmed = 1U;
	test_retained.entries[1].unconfirmed = 1U;

	security_log_confirm(&test_retained);
	zassert_equal(security_log_drop_unconfirmed(&test_retained), 0U);
	zassert_equal(test_retained.entries[0].state, SECURITY_LOG_ENTRY_WAITING);

	test_retained.entries[1].unconfirmed = 1U;
	zassert_equal(security_log_drop_unconfirmed(&test_retained), 1U);
	zassert_equal(test_retained.entries[1].state, SECURITY_LOG_ENTRY_EMPTY);
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_bucket_refill_stops_at_its_capacity)
{
	test_retained.tokens = 0U;

	security_log_refill(&test_retained, 3U, 32U);
	zassert_equal(test_retained.tokens, 3U);

	security_log_refill(&test_retained, 100U, 32U);
	zassert_equal(test_retained.tokens, 32U);

	security_log_refill(&test_retained, UINT32_MAX, 32U);
	zassert_equal(test_retained.tokens, 32U, "no overflow");
}

ZTEST(security_log_ring, test_page_keeps_the_lowest_sequences_in_order)
{
	struct security_log_page page = {0};
	struct security_log_event event;

	for (uint32_t sequence = 30U; sequence >= 3U; sequence--) {
		event = test_event(sequence, 1U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
		security_log_page_add(&page, 5U, &event);
	}

	zassert_equal(page.count, SECURITY_LOG_PAGE_EVENTS);
	for (size_t index = 0U; index < page.count; index++) {
		zassert_equal(page.events[index].sequence, 5U + (uint32_t)index);
	}

	/* A newer copy of an event replaces it; an event beyond the page changes nothing. */
	event = test_event(7U, 1U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
	event.count = 4U;
	security_log_page_add(&page, 5U, &event);
	zassert_equal(page.count, SECURITY_LOG_PAGE_EVENTS);
	zassert_equal(page.events[2].count, 4U);

	event = test_event(40U, 1U, SECURITY_LOG_EVENT_PIN_WRONG, 1U);
	security_log_page_add(&page, 5U, &event);
	zassert_equal(page.events[page.count - 1U].sequence, 16U);
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_start_keeps_a_valid_state_that_matches_the_storage)
{
	uint32_t events = 99U;

	test_store(39U, 5U);
	test_store(40U, 5U);

	zassert_true(security_log_start(&test_retained, &test_storage_access, 32U, &events));
	zassert_true(security_log_retained_is_valid(&test_retained));
	zassert_equal(test_retained.boot, 6U, "the start-up is counted");
	zassert_equal(test_retained.head, 40U);
	zassert_equal(test_retained.tokens, 10U, "the bucket is kept across resets");
	zassert_equal(events, 0U);
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_start_reads_the_storage_when_its_head_is_gone)
{
	uint32_t events = 0U;

	test_store(39U, 5U);
	test_store(40U + SECURITY_LOG_SLOTS, 9U);

	zassert_false(security_log_start(&test_retained, &test_storage_access, 32U, &events));
	zassert_true(security_log_retained_is_valid(&test_retained));
	zassert_equal(test_retained.boot, 10U, "the start-up after the latest event");
	zassert_equal(test_retained.head, 40U + SECURITY_LOG_SLOTS);
	zassert_equal(test_retained.tokens, 32U, "a full bucket");
	zassert_equal(events, 2U);

	test_storage_used[security_log_slot(40U + SECURITY_LOG_SLOTS)] = false;
	security_log_retained_create(&test_retained, 5U, 40U, 10U);
	zassert_false(security_log_start(&test_retained, &test_storage_access, 32U, &events),
		      "the slot of the head is empty");
	zassert_equal(test_retained.head, 39U);
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_start_reads_the_storage_when_the_state_is_not_valid)
{
	uint32_t events = 0U;

	test_store(12U, 3U);
	(void)memset(&test_retained, 0xA5, sizeof(test_retained));

	zassert_false(security_log_start(&test_retained, &test_storage_access, 32U, &events));
	zassert_true(security_log_retained_is_valid(&test_retained));
	zassert_equal(test_retained.boot, 4U);
	zassert_equal(test_retained.head, 12U);
	zassert_equal(events, 1U);
}

/** @verifies FW-25 */
ZTEST(security_log_ring, test_start_keeps_a_state_without_events_while_the_storage_is_empty)
{
	uint32_t events = 0U;

	security_log_retained_create(&test_retained, 7U, 0U, 10U);
	zassert_true(security_log_start(&test_retained, &test_storage_access, 32U, &events));
	zassert_equal(test_retained.boot, 8U, "the start-ups without events are counted");

	test_store(1U, 2U);
	zassert_false(security_log_start(&test_retained, &test_storage_access, 32U, &events));
	zassert_equal(test_retained.boot, 3U);
	zassert_equal(test_retained.head, 1U);
	zassert_equal(events, 1U);

	security_log_retained_create(&test_retained, 7U, 0U, 10U);
	test_storage_load_result = -EIO;
	zassert_false(security_log_start(&test_retained, &test_storage_access, 32U, &events),
		      "a storage that cannot be read is not empty");
}

ZTEST(security_log_ring, test_start_without_the_storage_keeps_a_valid_state)
{
	uint32_t events = 0U;

	zassert_true(security_log_start(&test_retained, NULL, 32U, &events));
	zassert_equal(test_retained.boot, 6U);
	zassert_equal(test_retained.head, 40U);

	(void)memset(&test_retained, 0, sizeof(test_retained));
	zassert_false(security_log_start(&test_retained, NULL, 32U, &events));
	zassert_equal(test_retained.boot, 1U);
	zassert_equal(test_retained.head, 0U);
	zassert_equal(events, 0U);
}

ZTEST(security_log_ring, test_start_number_stays_at_its_highest)
{
	uint32_t events = 0U;

	test_store(3U, UINT32_MAX);
	(void)memset(&test_retained, 0, sizeof(test_retained));

	zassert_false(security_log_start(&test_retained, &test_storage_access, 32U, &events));
	zassert_equal(test_retained.boot, UINT32_MAX);
}
