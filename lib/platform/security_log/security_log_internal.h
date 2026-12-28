/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_log
 * @brief Security event log, module-internal: the retained state, the logic of the ring and the
 * storage.
 */

#ifndef TESSERA_SECURITY_LOG_INTERNAL_H_
#define TESSERA_SECURITY_LOG_INTERNAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/atomic.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/security_log.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Report of an event by security_log_record(). Message of security_log_report_channel. */
struct security_log_report_message {
	/** First value. */
	uint32_t value;
	/** Second value. */
	uint32_t value2;
	/** Uptime of the event, in seconds. */
	uint32_t uptime;
	/** Type: an enum security_log_event_type. */
	uint8_t type;
	/** Detail. */
	uint8_t detail;
};

/**
 * Reports of security_log_record(): published by the library of the log, observed by its module
 * only, so not declared in the public header. Without the module the reports reach no one.
 * Nothing reads the initial value.
 */
ZBUS_CHAN_DECLARE(security_log_report_channel);

/** Reports that security_log_record() could not publish: counted until the module records them. */
extern atomic_t security_log_lost_reports;

/** Size of an event in the storage: its fields, little-endian, without padding. */
#define SECURITY_LOG_EVENT_SIZE 28U

/** Size of the firmware record in the storage. */
#define SECURITY_LOG_FIRMWARE_SIZE 12U

/** Layout of the firmware record in the storage: its first byte. */
#define SECURITY_LOG_FIRMWARE_LAYOUT 1U

/** Tree of the log in the settings storage. */
#define SECURITY_LOG_TREE "tessera/log"

/** Name of the firmware record under the tree of the log. */
#define SECURITY_LOG_FIRMWARE_NAME "firmware"

/** Largest key of the log: the tree, '/' and the name. */
#define SECURITY_LOG_KEY_SIZE 24U

/**
 * Events of the start-up kept in the retained state: those that wait to be written, those whose
 * merged count waits, and the latest written ones, which later repetitions merge into.
 */
#define SECURITY_LOG_RECENT_EVENTS 8U

/** Value of security_log_retained.magic in a state written by the log. */
#define SECURITY_LOG_RETAINED_MAGIC 0x474F4C53U

/** Layout of the retained state: changed with every change of struct security_log_retained. */
#define SECURITY_LOG_RETAINED_LAYOUT 1U

/** Highest count of an event: a repetition beyond it is a new event. */
#define SECURITY_LOG_COUNT_MAX UINT16_MAX

/** State of an entry of the retained state. */
enum security_log_entry_state {
	/** No event. */
	SECURITY_LOG_ENTRY_EMPTY = 0,
	/** The event waits to be written. */
	SECURITY_LOG_ENTRY_WAITING = 1,
	/** The event is in the storage as it is. */
	SECURITY_LOG_ENTRY_WRITTEN = 2,
	/** The event is in the storage with a smaller count: its merged count waits. */
	SECURITY_LOG_ENTRY_MERGED = 3,
};

/** An event of the retained state. */
struct security_log_entry {
	/** The event. */
	struct security_log_event event;
	/** An enum security_log_entry_state. */
	uint8_t state;
	/** The event was recorded before the image was confirmed: it is dropped on a revert. */
	uint8_t unconfirmed;
	/** Unused, 0. */
	uint8_t reserved[2];
};

/**
 * State of the log, kept in retained RAM across resets and System OFF. check is the CRC-32 of
 * every byte before it: a state whose magic, layout, size or check does not match is not valid,
 * and the log is read again from the storage.
 */
struct security_log_retained {
	/** SECURITY_LOG_RETAINED_MAGIC. */
	uint32_t magic;
	/** SECURITY_LOG_RETAINED_LAYOUT. */
	uint16_t layout;
	/** sizeof(struct security_log_retained). */
	uint16_t size;
	/** Number of this start-up. */
	uint32_t boot;
	/** Sequence number of the latest event written to the storage, 0 for none. */
	uint32_t head;
	/** Tokens of the bucket. */
	uint16_t tokens;
	/** Unused, 0. */
	uint16_t reserved;
	/** Events that no entry could keep, not recorded yet. */
	uint32_t suppressed;
	/** Events lost before they reached the log, not recorded yet. */
	uint32_t lost;
	/** Reserved for the time base of a wall clock, 0. */
	uint32_t time_base[2];
	/** Events of the start-up. */
	struct security_log_entry entries[SECURITY_LOG_RECENT_EVENTS];
	/** CRC-32 (IEEE) of the bytes before this member. */
	uint32_t check;
};

/**
 * @brief Write an event in the format of the storage.
 *
 * @param event Event.
 * @param[out] data SECURITY_LOG_EVENT_SIZE bytes.
 */
void security_log_event_encode(const struct security_log_event *event, uint8_t *data);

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
int security_log_event_decode(const uint8_t *data, size_t length, struct security_log_event *event);

/**
 * @brief Write the firmware record in the format of the storage.
 *
 * @param firmware Record.
 * @param[out] data SECURITY_LOG_FIRMWARE_SIZE bytes.
 */
void security_log_firmware_encode(const struct security_log_firmware *firmware, uint8_t *data);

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
				 struct security_log_firmware *firmware);

/**
 * @brief Slot of an event.
 *
 * @param sequence Sequence number of the event.
 *
 * @return Its slot in the ring.
 */
uint32_t security_log_slot(uint32_t sequence);

/**
 * @brief Fill a new retained state, sealed.
 *
 * @param[out] retained State.
 * @param boot Number of the start-up.
 * @param head Sequence number of the latest event of the storage.
 * @param tokens Tokens of the bucket.
 */
void security_log_retained_create(struct security_log_retained *retained, uint32_t boot,
				  uint32_t head, uint16_t tokens);

/**
 * @brief Update the check of a retained state after a change.
 *
 * @param retained State.
 */
void security_log_retained_seal(struct security_log_retained *retained);

/**
 * @brief Tell whether a retained state is valid: magic, layout, size, check and entries.
 *
 * @param retained State.
 *
 * @retval true  The state is valid.
 * @retval false It is not.
 */
bool security_log_retained_is_valid(const struct security_log_retained *retained);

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
				   const struct security_log_event *head_event);

/** Access of the start of the log to the storage. */
struct security_log_storage_access {
	/** Reads the event of a slot: security_log_storage_read_slot(). */
	int (*read_slot)(uint32_t slot, struct security_log_event *event);
	/** Reads every event of the storage: security_log_storage_load(). */
	int (*load)(void (*callback)(const struct security_log_event *event, void *argument),
		    void *argument);
};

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
			uint32_t *events);

/**
 * @brief Prepare a valid retained state for a new start-up.
 *
 * Counts the start-up and drops the events recorded before an image was confirmed. The events
 * of the previous start-up stay: those that wait are written, and the written ones are kept until
 * a new event takes their entry, without merging repetitions of this start-up.
 *
 * @param retained Valid state, sealed afterwards.
 */
void security_log_retained_start(struct security_log_retained *retained);

/**
 * @brief Sequence number of the latest event of the log: written or waiting.
 *
 * @param retained State.
 *
 * @return Sequence number, 0 for none.
 */
uint32_t security_log_latest_sequence(const struct security_log_retained *retained);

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
			    uint8_t detail);

/**
 * @brief Find an entry for a new event: an empty one, or else the oldest written one.
 *
 * @param retained State.
 *
 * @return Index of the entry, or -1 if every entry waits to be written.
 */
int security_log_find_free(const struct security_log_retained *retained);

/**
 * @brief Find the event that waits to be written with the lowest sequence number.
 *
 * @param retained State.
 *
 * @return Index of its entry, or -1 if no event waits.
 */
int security_log_find_waiting(const struct security_log_retained *retained);

/**
 * @brief Tell whether an entry waits to be written: a new event, or a merged count.
 *
 * @param entry Entry.
 *
 * @retval true  It waits.
 * @retval false It does not.
 */
bool security_log_entry_is_pending(const struct security_log_entry *entry);

/**
 * @brief Drop the events recorded before the image was confirmed.
 *
 * @param retained State. The caller seals it.
 *
 * @return Number of events dropped.
 */
size_t security_log_drop_unconfirmed(struct security_log_retained *retained);

/**
 * @brief Mark the events recorded before the image was confirmed as confirmed.
 *
 * @param retained State. The caller seals it.
 */
void security_log_confirm(struct security_log_retained *retained);

/**
 * @brief Add tokens to the bucket, up to its capacity.
 *
 * @param retained State. The caller seals it.
 * @param tokens Tokens to add.
 * @param capacity Capacity of the bucket.
 */
void security_log_refill(struct security_log_retained *retained, uint32_t tokens,
			 uint16_t capacity);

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
			   const struct security_log_event *event);

/**
 * @brief Read every event of the storage.
 *
 * @param callback Called with each event, in no order.
 * @param argument Argument of the callback.
 *
 * @retval 0  Success.
 * @retval <0 Error of the settings storage.
 */
int security_log_storage_load(void (*callback)(const struct security_log_event *event,
					       void *argument),
			      void *argument);

/**
 * @brief Read the event of a slot.
 *
 * @param slot Slot.
 * @param[out] event Event.
 *
 * @retval 0       Success.
 * @retval -ENOENT The slot holds no event.
 * @retval <0      Error of the settings storage.
 */
int security_log_storage_read_slot(uint32_t slot, struct security_log_event *event);

/**
 * @brief Write an event to its slot.
 *
 * @param event Event.
 *
 * @retval 0  Success.
 * @retval <0 Error of the settings storage.
 */
int security_log_storage_write(const struct security_log_event *event);

/**
 * @brief Read the firmware record.
 *
 * @param[out] firmware Record: nothing known when the storage holds none.
 *
 * @retval 0  Success, also without a record.
 * @retval <0 Error of the settings storage.
 */
int security_log_storage_read_firmware(struct security_log_firmware *firmware);

/**
 * @brief Write the firmware record.
 *
 * @param firmware Record.
 *
 * @retval 0  Success.
 * @retval <0 Error of the settings storage.
 */
int security_log_storage_write_firmware(const struct security_log_firmware *firmware);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_SECURITY_LOG_INTERNAL_H_ */
