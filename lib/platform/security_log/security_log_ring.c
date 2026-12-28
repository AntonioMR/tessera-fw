/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_log
 * @brief Security event log: the format of the storage, the retained state and the logic of the
 * ring, without the kernel.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/util.h>

#include <tessera/security_log.h>

#include "security_log_internal.h"

/** Offset of the sequence number in an event of the storage. */
#define SECURITY_LOG_EVENT_SEQUENCE_OFFSET 0U

/** Offset of the start-up number. */
#define SECURITY_LOG_EVENT_BOOT_OFFSET 4U

/** Offset of the uptime. */
#define SECURITY_LOG_EVENT_UPTIME_OFFSET 8U

/** Offset of the time. */
#define SECURITY_LOG_EVENT_TIME_OFFSET 12U

/** Offset of the type. */
#define SECURITY_LOG_EVENT_TYPE_OFFSET 16U

/** Offset of the detail. */
#define SECURITY_LOG_EVENT_DETAIL_OFFSET 17U

/** Offset of the count. */
#define SECURITY_LOG_EVENT_COUNT_OFFSET 18U

/** Offset of the first value. */
#define SECURITY_LOG_EVENT_VALUE_OFFSET 20U

/** Offset of the second value. */
#define SECURITY_LOG_EVENT_VALUE2_OFFSET 24U

/** Offset of the layout in the firmware record of the storage. */
#define SECURITY_LOG_FIRMWARE_LAYOUT_OFFSET 0U

/** Offset of the flags in the firmware record. */
#define SECURITY_LOG_FIRMWARE_FLAGS_OFFSET 1U

/** Offset of the running version in the firmware record. */
#define SECURITY_LOG_FIRMWARE_RUNNING_OFFSET 4U

/** Offset of the pending version in the firmware record. */
#define SECURITY_LOG_FIRMWARE_PENDING_OFFSET 8U

/** Flag of the firmware record: the running version is known. */
#define SECURITY_LOG_FIRMWARE_FLAG_RUNNING_KNOWN BIT(0)

/** Flag of the firmware record: an uploaded image waits for its outcome. */
#define SECURITY_LOG_FIRMWARE_FLAG_PENDING BIT(1)

BUILD_ASSERT(SECURITY_LOG_EVENT_VALUE2_OFFSET + sizeof(uint32_t) == SECURITY_LOG_EVENT_SIZE,
	     "the fields of an event do not fill SECURITY_LOG_EVENT_SIZE");

BUILD_ASSERT(SECURITY_LOG_FIRMWARE_PENDING_OFFSET + sizeof(uint32_t) == SECURITY_LOG_FIRMWARE_SIZE,
	     "the fields of the firmware record do not fill SECURITY_LOG_FIRMWARE_SIZE");

/**
 * @brief Write an event in the format of the storage.
 *
 * @param event Event.
 * @param[out] data SECURITY_LOG_EVENT_SIZE bytes.
 */
void security_log_event_encode(const struct security_log_event *event, uint8_t *data)
{
	sys_put_le32(event->sequence, &data[SECURITY_LOG_EVENT_SEQUENCE_OFFSET]);
	sys_put_le32(event->boot, &data[SECURITY_LOG_EVENT_BOOT_OFFSET]);
	sys_put_le32(event->uptime, &data[SECURITY_LOG_EVENT_UPTIME_OFFSET]);
	sys_put_le32(event->time, &data[SECURITY_LOG_EVENT_TIME_OFFSET]);
	data[SECURITY_LOG_EVENT_TYPE_OFFSET] = event->type;
	data[SECURITY_LOG_EVENT_DETAIL_OFFSET] = event->detail;
	sys_put_le16(event->count, &data[SECURITY_LOG_EVENT_COUNT_OFFSET]);
	sys_put_le32(event->value, &data[SECURITY_LOG_EVENT_VALUE_OFFSET]);
	sys_put_le32(event->value2, &data[SECURITY_LOG_EVENT_VALUE2_OFFSET]);
}

/**
 * @brief Read an event in the format of the storage.
 *
 * @param data Data.
 * @param length Length of the data.
 * @param[out] event Event.
 *
 * @retval 0        Success.
 * @retval -EMSGSIZE The data are not SECURITY_LOG_EVENT_SIZE bytes long.
 * @retval -EINVAL  The data hold no event: sequence number, start-up or count 0.
 */
int security_log_event_decode(const uint8_t *data, size_t length, struct security_log_event *event)
{
	if (length != SECURITY_LOG_EVENT_SIZE) {
		return -EMSGSIZE;
	}

	event->sequence = sys_get_le32(&data[SECURITY_LOG_EVENT_SEQUENCE_OFFSET]);
	event->boot = sys_get_le32(&data[SECURITY_LOG_EVENT_BOOT_OFFSET]);
	event->uptime = sys_get_le32(&data[SECURITY_LOG_EVENT_UPTIME_OFFSET]);
	event->time = sys_get_le32(&data[SECURITY_LOG_EVENT_TIME_OFFSET]);
	event->type = data[SECURITY_LOG_EVENT_TYPE_OFFSET];
	event->detail = data[SECURITY_LOG_EVENT_DETAIL_OFFSET];
	event->count = sys_get_le16(&data[SECURITY_LOG_EVENT_COUNT_OFFSET]);
	event->value = sys_get_le32(&data[SECURITY_LOG_EVENT_VALUE_OFFSET]);
	event->value2 = sys_get_le32(&data[SECURITY_LOG_EVENT_VALUE2_OFFSET]);

	if ((event->sequence == 0U) || (event->boot == 0U) || (event->count == 0U)) {
		return -EINVAL;
	}

	return 0;
}

/**
 * @brief Write the firmware record in the format of the storage.
 *
 * @param firmware Record.
 * @param[out] data SECURITY_LOG_FIRMWARE_SIZE bytes.
 */
void security_log_firmware_encode(const struct security_log_firmware *firmware, uint8_t *data)
{
	uint8_t flags = 0U;

	if (firmware->running_known) {
		flags |= SECURITY_LOG_FIRMWARE_FLAG_RUNNING_KNOWN;
	}
	if (firmware->pending) {
		flags |= SECURITY_LOG_FIRMWARE_FLAG_PENDING;
	}

	(void)memset(data, 0, SECURITY_LOG_FIRMWARE_SIZE);
	data[SECURITY_LOG_FIRMWARE_LAYOUT_OFFSET] = SECURITY_LOG_FIRMWARE_LAYOUT;
	data[SECURITY_LOG_FIRMWARE_FLAGS_OFFSET] = flags;
	sys_put_le32(firmware->running, &data[SECURITY_LOG_FIRMWARE_RUNNING_OFFSET]);
	sys_put_le32(firmware->pending_version, &data[SECURITY_LOG_FIRMWARE_PENDING_OFFSET]);
}

/**
 * @brief Read the firmware record in the format of the storage.
 *
 * @param data Data.
 * @param length Length of the data.
 * @param[out] firmware Record.
 *
 * @retval 0        Success.
 * @retval -EINVAL  The data are not a record of this layout.
 */
int security_log_firmware_decode(const uint8_t *data, size_t length,
				 struct security_log_firmware *firmware)
{
	uint8_t flags;

	if ((length != SECURITY_LOG_FIRMWARE_SIZE) ||
	    (data[SECURITY_LOG_FIRMWARE_LAYOUT_OFFSET] != SECURITY_LOG_FIRMWARE_LAYOUT)) {
		return -EINVAL;
	}

	flags = data[SECURITY_LOG_FIRMWARE_FLAGS_OFFSET];
	firmware->running_known = (flags & SECURITY_LOG_FIRMWARE_FLAG_RUNNING_KNOWN) != 0U;
	firmware->running = sys_get_le32(&data[SECURITY_LOG_FIRMWARE_RUNNING_OFFSET]);
	firmware->pending = (flags & SECURITY_LOG_FIRMWARE_FLAG_PENDING) != 0U;
	firmware->pending_version = sys_get_le32(&data[SECURITY_LOG_FIRMWARE_PENDING_OFFSET]);

	return 0;
}

/**
 * @brief Slot of an event.
 *
 * @param sequence Sequence number of the event.
 *
 * @return Its slot in the ring.
 */
uint32_t security_log_slot(uint32_t sequence)
{
	return sequence % SECURITY_LOG_SLOTS;
}

/**
 * @brief Check value of a retained state: the CRC-32 of the bytes before its check member.
 *
 * @param retained State.
 *
 * @return CRC-32 (IEEE).
 */
static uint32_t security_log_retained_check_value(const struct security_log_retained *retained)
{
	return crc32_ieee((const uint8_t *)retained, offsetof(struct security_log_retained, check));
}

/**
 * @brief Fill a new retained state, sealed.
 *
 * @param[out] retained State.
 * @param boot Number of the start-up.
 * @param head Sequence number of the latest event of the storage.
 * @param tokens Tokens of the bucket.
 */
void security_log_retained_create(struct security_log_retained *retained, uint32_t boot,
				  uint32_t head, uint16_t tokens)
{
	(void)memset(retained, 0, sizeof(*retained));
	retained->magic = SECURITY_LOG_RETAINED_MAGIC;
	retained->layout = SECURITY_LOG_RETAINED_LAYOUT;
	retained->size = sizeof(*retained);
	retained->boot = boot;
	retained->head = head;
	retained->tokens = tokens;
	security_log_retained_seal(retained);
}

/**
 * @brief Update the check of a retained state after a change.
 *
 * @param retained State.
 */
void security_log_retained_seal(struct security_log_retained *retained)
{
	retained->check = security_log_retained_check_value(retained);
}

/**
 * @brief Tell whether an entry is consistent: a known state, and an event with a sequence number
 * for every state but empty.
 *
 * @param entry Entry.
 *
 * @retval true  The entry is consistent.
 * @retval false It is not.
 */
static bool security_log_entry_is_consistent(const struct security_log_entry *entry)
{
	switch (entry->state) {
	case SECURITY_LOG_ENTRY_EMPTY:
		return true;
	case SECURITY_LOG_ENTRY_WAITING:
	case SECURITY_LOG_ENTRY_WRITTEN:
	case SECURITY_LOG_ENTRY_MERGED:
		return (entry->event.sequence != 0U) && (entry->event.count != 0U);
	default:
		return false;
	}
}

/**
 * @brief Tell whether a retained state is valid: magic, layout, size, check and entries.
 *
 * @param retained State.
 *
 * @retval true  The state is valid.
 * @retval false It is not.
 */
bool security_log_retained_is_valid(const struct security_log_retained *retained)
{
	if ((retained->magic != SECURITY_LOG_RETAINED_MAGIC) ||
	    (retained->layout != SECURITY_LOG_RETAINED_LAYOUT) ||
	    (retained->size != sizeof(*retained)) ||
	    (retained->check != security_log_retained_check_value(retained))) {
		return false;
	}

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		if (!security_log_entry_is_consistent(&retained->entries[index])) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Tell whether a valid retained state matches the storage.
 *
 * @param retained Valid state.
 * @param head_event Event of the storage in the slot of the head of the state, or NULL when the
 *                   slot holds none.
 *
 * @retval true  The state has a head and the storage holds it.
 * @retval false The state has no head, or the storage holds another event in its slot: the log
 *               is read again from the storage.
 */
bool security_log_retained_matches(const struct security_log_retained *retained,
				   const struct security_log_event *head_event)
{
	return (retained->head != 0U) && (head_event != NULL) &&
	       (head_event->sequence == retained->head);
}

/**
 * @brief Prepare a valid retained state for a new start-up.
 *
 * Counts the start-up and drops the events recorded before an image was confirmed. The events
 * of the previous start-up stay: those that wait are written, and the written ones are kept until
 * a new event takes their entry, without merging repetitions of this start-up.
 *
 * @param retained Valid state, sealed afterwards.
 */
void security_log_retained_start(struct security_log_retained *retained)
{
	if (retained->boot < UINT32_MAX) {
		retained->boot++;
	}
	(void)security_log_drop_unconfirmed(retained);
	security_log_retained_seal(retained);
}

/** Result of a load of every event of the storage at the start. */
struct security_log_scan {
	/** Number of events. */
	uint32_t events;
	/** Sequence number of the latest event. */
	uint32_t latest_sequence;
	/** Start-up of the latest event. */
	uint32_t latest_boot;
};

/**
 * @brief Note the latest event of the storage. Callback of the load of every event at the start.
 *
 * @param event Event.
 * @param argument The struct security_log_scan.
 */
static void security_log_on_scanned_event(const struct security_log_event *event, void *argument)
{
	struct security_log_scan *scan = argument;

	scan->events++;
	if (event->sequence > scan->latest_sequence) {
		scan->latest_sequence = event->sequence;
		scan->latest_boot = event->boot;
	}
}

/**
 * @brief Start the log: keep the retained state if it is valid and matches the storage, or read
 * the log again from the storage.
 *
 * A valid state without a head is kept while the storage holds no event: the start-ups of a log
 * without events are counted too. Without the storage, a valid state is kept as it is.
 *
 * @param retained State, sealed afterwards.
 * @param storage Access to the storage, or NULL when the storage cannot be read.
 * @param capacity Capacity of the bucket, the tokens of a new state.
 * @param[out] events Events read from the storage for a new state, 0 when the state is kept.
 *
 * @retval true  The state is kept, for a new start-up.
 * @retval false A new state is made from the latest event of the storage.
 */
bool security_log_start(struct security_log_retained *retained,
			const struct security_log_storage_access *storage, uint16_t capacity,
			uint32_t *events)
{
	struct security_log_scan scan = {0};
	struct security_log_event head_event;
	bool valid = security_log_retained_is_valid(retained);
	bool scanned = false;

	if (valid && (storage != NULL)) {
		if (retained->head != 0U) {
			valid = (storage->read_slot(security_log_slot(retained->head),
						    &head_event) == 0) &&
				security_log_retained_matches(retained, &head_event);
		} else {
			scanned = true;
			valid = (storage->load(security_log_on_scanned_event, &scan) == 0) &&
				(scan.events == 0U);
		}
	}

	if (valid) {
		security_log_retained_start(retained);
		*events = 0U;
		return true;
	}

	if (!scanned && (storage != NULL)) {
		(void)storage->load(security_log_on_scanned_event, &scan);
	}

	security_log_retained_create(
		retained, (scan.latest_boot < UINT32_MAX) ? (scan.latest_boot + 1U) : UINT32_MAX,
		scan.latest_sequence, capacity);
	*events = scan.events;

	return false;
}

/**
 * @brief Sequence number of the latest event of the log: written or waiting.
 *
 * @param retained State.
 *
 * @return Sequence number, 0 for none.
 */
uint32_t security_log_latest_sequence(const struct security_log_retained *retained)
{
	uint32_t latest = retained->head;

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		const struct security_log_entry *entry = &retained->entries[index];

		if ((entry->state != SECURITY_LOG_ENTRY_EMPTY) &&
		    (entry->event.sequence > latest)) {
			latest = entry->event.sequence;
		}
	}

	return latest;
}

/**
 * @brief Find the event of this start-up that a repetition merges into.
 *
 * @param retained State.
 * @param type Type of the repetition.
 * @param detail Detail of the repetition.
 *
 * @return Index of its entry, or -1 if there is none or its count is at its highest.
 */
int security_log_find_merge(const struct security_log_retained *retained, uint8_t type,
			    uint8_t detail)
{
	int found = -1;

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		const struct security_log_entry *entry = &retained->entries[index];

		if ((entry->state == SECURITY_LOG_ENTRY_EMPTY) ||
		    (entry->event.boot != retained->boot) || (entry->event.type != type) ||
		    (entry->event.detail != detail)) {
			continue;
		}

		if ((found < 0) ||
		    (entry->event.sequence > retained->entries[found].event.sequence)) {
			found = (int)index;
		}
	}

	if ((found >= 0) && (retained->entries[found].event.count >= SECURITY_LOG_COUNT_MAX)) {
		return -1;
	}

	return found;
}

/**
 * @brief Find an entry for a new event: an empty one, or else the oldest written one.
 *
 * @param retained State.
 *
 * @return Index of the entry, or -1 if every entry waits to be written.
 */
int security_log_find_free(const struct security_log_retained *retained)
{
	int oldest = -1;

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		const struct security_log_entry *entry = &retained->entries[index];

		if (entry->state == SECURITY_LOG_ENTRY_EMPTY) {
			return (int)index;
		}

		if ((entry->state == SECURITY_LOG_ENTRY_WRITTEN) &&
		    ((oldest < 0) ||
		     (entry->event.sequence < retained->entries[oldest].event.sequence))) {
			oldest = (int)index;
		}
	}

	return oldest;
}

/**
 * @brief Find the event that waits to be written with the lowest sequence number.
 *
 * @param retained State.
 *
 * @return Index of its entry, or -1 if no event waits.
 */
int security_log_find_waiting(const struct security_log_retained *retained)
{
	int found = -1;

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		const struct security_log_entry *entry = &retained->entries[index];

		if ((entry->state == SECURITY_LOG_ENTRY_WAITING) &&
		    ((found < 0) ||
		     (entry->event.sequence < retained->entries[found].event.sequence))) {
			found = (int)index;
		}
	}

	return found;
}

/**
 * @brief Tell whether an entry waits to be written: a new event, or a merged count.
 *
 * @param entry Entry.
 *
 * @retval true  It waits.
 * @retval false It does not.
 */
bool security_log_entry_is_pending(const struct security_log_entry *entry)
{
	return (entry->state == SECURITY_LOG_ENTRY_WAITING) ||
	       (entry->state == SECURITY_LOG_ENTRY_MERGED);
}

/**
 * @brief Drop the events recorded before the image was confirmed.
 *
 * @param retained State. The caller seals it.
 *
 * @return Number of events dropped.
 */
size_t security_log_drop_unconfirmed(struct security_log_retained *retained)
{
	size_t dropped = 0U;

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		struct security_log_entry *entry = &retained->entries[index];

		if ((entry->state != SECURITY_LOG_ENTRY_EMPTY) && (entry->unconfirmed != 0U)) {
			(void)memset(entry, 0, sizeof(*entry));
			dropped++;
		}
	}

	return dropped;
}

/**
 * @brief Mark the events recorded before the image was confirmed as confirmed.
 *
 * @param retained State. The caller seals it.
 */
void security_log_confirm(struct security_log_retained *retained)
{
	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		retained->entries[index].unconfirmed = 0U;
	}
}

/**
 * @brief Add tokens to the bucket, up to its capacity.
 *
 * @param retained State. The caller seals it.
 * @param tokens Tokens to add.
 * @param capacity Capacity of the bucket.
 */
void security_log_refill(struct security_log_retained *retained, uint32_t tokens, uint16_t capacity)
{
	const uint32_t missing =
		(retained->tokens < capacity) ? ((uint32_t)capacity - retained->tokens) : 0U;

	retained->tokens = (uint16_t)(retained->tokens + MIN(tokens, missing));
}

/**
 * @brief Add an event to a page, if it belongs there.
 *
 * The page keeps the events with the lowest sequence numbers not below from, in order. An event
 * of the sequence number of an event of the page replaces it.
 *
 * @param page Page.
 * @param from First sequence number of the page.
 * @param event Event.
 */
void security_log_page_add(struct security_log_page *page, uint32_t from,
			   const struct security_log_event *event)
{
	size_t position = 0U;

	if (event->sequence < from) {
		return;
	}

	while ((position < page->count) && (page->events[position].sequence < event->sequence)) {
		position++;
	}

	if ((position < page->count) && (page->events[position].sequence == event->sequence)) {
		page->events[position] = *event;
		return;
	}

	if (position >= ARRAY_SIZE(page->events)) {
		return;
	}

	if (page->count == ARRAY_SIZE(page->events)) {
		page->count--;
	}

	(void)memmove(&page->events[position + 1U], &page->events[position],
		      (page->count - position) * sizeof(page->events[0]));
	page->events[position] = *event;
	page->count++;
}
