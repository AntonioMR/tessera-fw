/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_log
 * @brief Security event log: module, reports, writes and requests.
 *
 * See <tessera/security_log.h>.
 *
 * Everything that changes the log runs on the module queue: the reports of security_log_record()
 * (security_log_channels.c), which reach it on a private channel, the writes, the requests of the
 * API and the reaction to the states of the application and of the settings service. The state of
 * the log is in retained RAM (security_log_internal.h), valid across resets and System OFF.
 *
 * The log takes the confirmation of the image from the states that the application publishes,
 * never from the initial value of its channel: until the application has published Init, an
 * image is not known to be confirmed and nothing is written.
 *
 * In the erase of the user data (<tessera/user_data_erase.h>) nothing is written from the first
 * step until the settings service has erased the storage: an event of before would reach the
 * erased storage, or wait for the erase longer than the listener may run. The events that wait
 * are erased too. The log then records the erase, and writes it at once.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/linker/devicetree_regions.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>
#include <tessera/user_data_erase.h>

#include "security_log_internal.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(security_log, CONFIG_TESSERA_SECURITY_LOG_LOG_LEVEL);

/**
 * Start order of the log module: a platform service, right after the settings service, which
 * mounts the storage that the log reads at its start.
 */
#define SECURITY_LOG_MODULE_ORDER 55

/** Notification priority of the module listener on each channel. */
#define SECURITY_LOG_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define SECURITY_LOG_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Job time limit of the work items and requests that write or read the storage. */
#define SECURITY_LOG_MODULE_STORAGE_TIME_LIMIT                                                     \
	K_MSEC(CONFIG_TESSERA_SECURITY_LOG_STORAGE_TIME_LIMIT_MS)

/** Operation of a request. */
enum security_log_module_operation {
	/** Read a page: security_log_read(). */
	SECURITY_LOG_MODULE_OPERATION_READ,
	/** Get the firmware record: security_log_firmware_get(). */
	SECURITY_LOG_MODULE_OPERATION_FIRMWARE_GET,
	/** Set the firmware record: security_log_firmware_set(). */
	SECURITY_LOG_MODULE_OPERATION_FIRMWARE_SET,
};

/** The request slot and the data of its request. */
struct security_log_module_request {
	/** Request slot of the module runtime. */
	struct module_runtime_request request;
	/** Operation. */
	enum security_log_module_operation operation;
	/** First sequence number of a read. */
	uint32_t from;
	/** Page of a read. */
	struct security_log_page page;
	/** Firmware record of a get or a set. */
	struct security_log_firmware firmware;
};

/** Context of the load of a page. */
struct security_log_module_page_context {
	/** The page. */
	struct security_log_page *page;
	/** First sequence number of the page. */
	uint32_t from;
};

static int security_log_module_init(void);

/** The security event log module: not essential. */
MODULE_RUNTIME_DEFINE(security_log, SECURITY_LOG_MODULE_ORDER,
		      CONFIG_TESSERA_SECURITY_LOG_QUEUE_PRIORITY,
		      CONFIG_TESSERA_SECURITY_LOG_QUEUE_STACK_SIZE, false, security_log_module_init,
		      CONFIG_TESSERA_SECURITY_LOG_JOB_TIME_LIMIT_MS);

BUILD_ASSERT(CONFIG_TESSERA_SECURITY_LOG_BUCKET_CAPACITY <= UINT16_MAX,
	     "the bucket capacity does not fit in the retained state");

/** Retained RAM region of the board, which keeps the state across resets and System OFF. */
#define SECURITY_LOG_MODULE_RETAINED_RAM DT_NODELABEL(retained_ram)

#if DT_NODE_HAS_STATUS_OKAY(SECURITY_LOG_MODULE_RETAINED_RAM)
/** State of the log, in the retained RAM region: no start-up code writes it. */
static struct security_log_retained security_log_module_retained
	__attribute__((section(LINKER_DT_NODE_REGION_NAME(SECURITY_LOG_MODULE_RETAINED_RAM))));
#else
/** State of the log. Without a retained RAM region (native_sim) it lasts one run. */
static struct security_log_retained security_log_module_retained;
#endif

/** The request slot of the module, with the data of its request. */
static struct security_log_module_request security_log_module_request;

/** Waits for the next token of the bucket or for the end of a merge interval. */
static struct module_runtime_delayable_work security_log_module_write_delay_work;

/** Writes what waits, with the job time limit of the storage. */
static struct module_runtime_work security_log_module_write_work;

/** Records the erase of the user data, with the job time limit of the storage. */
static struct module_runtime_work security_log_module_erase_work;

/**
 * Step of the erase of the user data, USER_DATA_ERASE_STEP_NONE outside the Erase state. Used on
 * the module queue only.
 */
static enum user_data_erase_step security_log_module_erase_step = USER_DATA_ERASE_STEP_NONE;

/** Failed parts of the erase of the user data, as last published by the application. */
static uint8_t security_log_module_erase_failed_parts;

/** The settings service did not erase the storage in the erase of the user data. */
static bool security_log_module_erase_storage_failed;

/** The erase of the user data holds the writes, until the storage is erased. */
static bool security_log_module_writes_held;

/** State published on security_log_state_channel. Changed on the module queue only. */
static struct security_log_state_message security_log_module_state = {
	.healthy = true,
	.writes_pending = false,
	.quiesced = false,
	.erase_result = USER_DATA_ERASE_RESULT_NONE,
};

/** The application published a state of a confirmed image. */
static bool security_log_module_confirmed;

/** The settings storage can be read and written. */
static bool security_log_module_storage_available;

/** Origin of the values of the settings storage, as last published by the settings service. */
static enum settings_service_storage security_log_module_storage;

/** Erases of the settings storage on request, as last published by the settings service. */
static uint32_t security_log_module_erase_count;

/** The application quiesces the services: reboot, bootloader request, System OFF or revert. */
static bool security_log_module_quiescing;

/** Uptime of the last token added to the bucket, in milliseconds. */
static uint32_t security_log_module_refill_base;

/** Uptime of the last write of each entry, in milliseconds. */
static uint32_t security_log_module_written_at[SECURITY_LOG_RECENT_EVENTS];

/** Firmware record in use. */
static struct security_log_firmware security_log_module_firmware;

/** Firmware record of the storage. */
static struct security_log_firmware security_log_module_firmware_stored;

/** The firmware record in use waits to be written. */
static bool security_log_module_firmware_dirty;

/**
 * @brief Tell whether the log may write the storage: the image is confirmed, the storage can be
 * written, and no erase of the user data is about to erase it.
 *
 * @retval true  The log may write.
 * @retval false It may not.
 */
static bool security_log_module_writes_allowed(void)
{
	return security_log_module_confirmed && security_log_module_storage_available &&
	       !security_log_module_writes_held;
}

/**
 * @brief Tell whether something waits to be written: an event, a merged count, the record of the
 * suppressed events or the firmware record.
 *
 * @retval true  Something waits.
 * @retval false Nothing waits.
 */
static bool security_log_module_pending(void)
{
	const struct security_log_retained *retained = &security_log_module_retained;

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		if (security_log_entry_is_pending(&retained->entries[index])) {
			return true;
		}
	}

	return (retained->suppressed != 0U) || (retained->lost != 0U) ||
	       security_log_module_firmware_dirty;
}

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 * @param always Publish even if the state did not change.
 */
static void security_log_module_set_state(const struct security_log_state_message *state,
					  bool always)
{
	int result;

	if (!always && (state->healthy == security_log_module_state.healthy) &&
	    (state->writes_pending == security_log_module_state.writes_pending) &&
	    (state->quiesced == security_log_module_state.quiesced) &&
	    (state->erase_result == security_log_module_state.erase_result)) {
		return;
	}

	security_log_module_state = *state;

	result = zbus_chan_pub(&security_log_state_channel, &security_log_module_state,
			       SECURITY_LOG_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the state (%d)", result);
	}
}

/**
 * @brief Publish the state with writes_pending and quiesced up to date.
 *
 * The log is quiesced in a transient state once nothing that may be written waits.
 *
 * @param healthy The storage keeps the events.
 */
static void security_log_module_update_state(bool healthy)
{
	struct security_log_state_message state = {
		.healthy = healthy,
		.writes_pending = security_log_module_pending(),
		.erase_result = security_log_module_state.erase_result,
	};

	state.quiesced = security_log_module_quiescing &&
			 (!security_log_module_writes_allowed() || !state.writes_pending);
	security_log_module_set_state(&state, false);
}

/**
 * @brief Add the tokens of the time elapsed since the last one to the bucket.
 *
 * @param now Uptime, in milliseconds.
 */
static void security_log_module_refill(uint32_t now)
{
	const uint32_t intervals = (now - security_log_module_refill_base) /
				   (uint32_t)CONFIG_TESSERA_SECURITY_LOG_BUCKET_REFILL_MS;

	if (intervals == 0U) {
		return;
	}

	security_log_refill(&security_log_module_retained, intervals,
			    CONFIG_TESSERA_SECURITY_LOG_BUCKET_CAPACITY);
	security_log_module_refill_base +=
		intervals * (uint32_t)CONFIG_TESSERA_SECURITY_LOG_BUCKET_REFILL_MS;
}

/**
 * @brief Take a token of the bucket for a write.
 *
 * @param all The write may not wait (quiesce): it takes a token if there is one, and runs anyway.
 *
 * @retval true  The write may run.
 * @retval false No token: the write waits.
 */
static bool security_log_module_take_token(bool all)
{
	struct security_log_retained *retained = &security_log_module_retained;

	if (retained->tokens > 0U) {
		retained->tokens--;
		return true;
	}

	return all;
}

/**
 * @brief Write the event of an entry to the storage.
 *
 * @param index Index of the entry.
 * @param now Uptime, in milliseconds.
 *
 * @retval 0  The event is written.
 * @retval <0 Error of the settings storage: the event still waits.
 */
static int security_log_module_write_entry(size_t index, uint32_t now)
{
	struct security_log_retained *retained = &security_log_module_retained;
	struct security_log_entry *entry = &retained->entries[index];
	int result = security_log_storage_write(&entry->event);

	if (result != 0) {
		LOG_ERR("Cannot write event %u (%d)", entry->event.sequence, result);
		return result;
	}

	entry->state = SECURITY_LOG_ENTRY_WRITTEN;
	if (entry->event.sequence > retained->head) {
		retained->head = entry->event.sequence;
	}
	security_log_module_written_at[index] = now;

	return 0;
}

/**
 * @brief Take a new event into a free entry, as a waiting event, and log its number, type and
 * detail: never its values.
 *
 * @param type Type.
 * @param detail Detail.
 * @param value First value.
 * @param value2 Second value.
 * @param uptime Uptime of the event, in seconds.
 *
 * @return Index of its entry, or -1 if no entry is free: the event is counted as suppressed.
 */
static int security_log_module_add(uint8_t type, uint8_t detail, uint32_t value, uint32_t value2,
				   uint32_t uptime)
{
	struct security_log_retained *retained = &security_log_module_retained;
	const int index = security_log_find_free(retained);
	struct security_log_entry *entry;

	if (index < 0) {
		if (retained->suppressed < UINT32_MAX) {
			retained->suppressed++;
		}
		return -1;
	}

	entry = &retained->entries[index];
	entry->event = (struct security_log_event){
		.sequence = security_log_latest_sequence(retained) + 1U,
		.boot = retained->boot,
		.uptime = uptime,
		.time = 0U,
		.type = type,
		.detail = detail,
		.count = 1U,
		.value = value,
		.value2 = value2,
	};
	entry->state = SECURITY_LOG_ENTRY_WAITING;
	entry->unconfirmed = security_log_module_confirmed ? 0U : 1U;
	LOG_INF("Event %u: type %u, detail %u%s", entry->event.sequence, type, detail,
		(entry->unconfirmed != 0U) ? ", held until the image is confirmed" : "");

	return index;
}

/**
 * @brief Record the suppressed and the lost events, once nothing else waits and an entry is free.
 *
 * @retval true  The record waits to be written.
 * @retval false There is nothing to record, or no entry.
 */
static bool security_log_module_add_suppressed(void)
{
	struct security_log_retained *retained = &security_log_module_retained;

	if (((retained->suppressed == 0U) && (retained->lost == 0U)) ||
	    (security_log_find_free(retained) < 0)) {
		return false;
	}

	(void)security_log_module_add(SECURITY_LOG_EVENT_EVENTS_SUPPRESSED, 0U,
				      retained->suppressed, retained->lost,
				      k_uptime_get_32() / MSEC_PER_SEC);
	retained->suppressed = 0U;
	retained->lost = 0U;

	return true;
}

/**
 * @brief Schedule the next write: at the next token of the bucket, or at the end of the merge
 * interval of a merged count. After a failed write, not before the next token.
 *
 * @param now Uptime, in milliseconds.
 * @param healthy The last writes succeeded.
 */
static void security_log_module_schedule(uint32_t now, bool healthy)
{
	const struct security_log_retained *retained = &security_log_module_retained;
	const uint32_t next_token =
		security_log_module_refill_base + CONFIG_TESSERA_SECURITY_LOG_BUCKET_REFILL_MS;
	bool scheduled = false;
	uint32_t deadline = 0U;

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		const struct security_log_entry *entry = &retained->entries[index];
		uint32_t entry_deadline;

		if (entry->state == SECURITY_LOG_ENTRY_WAITING) {
			entry_deadline = next_token;
		} else if (entry->state == SECURITY_LOG_ENTRY_MERGED) {
			entry_deadline = security_log_module_written_at[index] +
					 CONFIG_TESSERA_SECURITY_LOG_MERGE_WRITE_INTERVAL_MS;
			if ((retained->tokens == 0U) &&
			    ((int32_t)(next_token - entry_deadline) > 0)) {
				entry_deadline = next_token;
			}
		} else {
			continue;
		}

		if (!scheduled || ((int32_t)(entry_deadline - deadline) < 0)) {
			deadline = entry_deadline;
			scheduled = true;
		}
	}

	if (!scheduled && ((retained->suppressed != 0U) || (retained->lost != 0U) ||
			   security_log_module_firmware_dirty)) {
		deadline = next_token;
		scheduled = true;
	}

	if (scheduled && !healthy && ((int32_t)(next_token - deadline) > 0)) {
		deadline = next_token;
	}

	if (!scheduled) {
		(void)module_runtime_delayable_work_cancel(&security_log_module_write_delay_work);
		return;
	}

	(void)module_runtime_delayable_work_reschedule(
		&security_log_module_write_delay_work,
		((int32_t)(deadline - now) > 0) ? K_MSEC(deadline - now) : K_NO_WAIT);
}

/**
 * @brief Write what waits, as far as the bucket allows: the events, oldest first, the merged
 * counts whose interval has ended, the record of the suppressed events, and the firmware record.
 *
 * @param all Write everything, without waiting for tokens or merge intervals (quiesce).
 */
static void security_log_module_write(bool all)
{
	struct security_log_retained *retained = &security_log_module_retained;
	const uint32_t now = k_uptime_get_32();
	const atomic_val_t lost = atomic_clear(&security_log_lost_reports);
	bool healthy = true;
	int index;

	retained->lost = ((uint32_t)lost > (UINT32_MAX - retained->lost))
				 ? UINT32_MAX
				 : (retained->lost + (uint32_t)lost);

	if (!security_log_module_writes_allowed()) {
		security_log_retained_seal(retained);
		security_log_module_update_state(security_log_module_state.healthy);
		return;
	}

	security_log_module_refill(now);

	for (;;) {
		index = security_log_find_waiting(retained);
		if ((index < 0) && security_log_module_add_suppressed()) {
			index = security_log_find_waiting(retained);
		}
		if ((index < 0) || !security_log_module_take_token(all)) {
			break;
		}
		if (security_log_module_write_entry((size_t)index, now) != 0) {
			healthy = false;
			break;
		}
	}

	for (size_t entry = 0U; healthy && (entry < ARRAY_SIZE(retained->entries)); entry++) {
		if ((retained->entries[entry].state != SECURITY_LOG_ENTRY_MERGED) ||
		    (!all && ((now - security_log_module_written_at[entry]) <
			      CONFIG_TESSERA_SECURITY_LOG_MERGE_WRITE_INTERVAL_MS)) ||
		    !security_log_module_take_token(all)) {
			continue;
		}
		healthy = (security_log_module_write_entry(entry, now) == 0);
	}

	if (healthy && security_log_module_firmware_dirty) {
		const int result =
			security_log_storage_write_firmware(&security_log_module_firmware);

		if (result == 0) {
			security_log_module_firmware_stored = security_log_module_firmware;
			security_log_module_firmware_dirty = false;
		} else {
			LOG_ERR("Cannot write the firmware record (%d)", result);
			healthy = false;
		}
	}

	security_log_retained_seal(retained);
	security_log_module_schedule(now, healthy);
	security_log_module_update_state(healthy);
}

/**
 * @brief Write what waits. Handler of the write work item.
 *
 * @param work Unused.
 */
static void security_log_module_write_now(struct module_runtime_work *work)
{
	ARG_UNUSED(work);

	security_log_module_write(security_log_module_quiescing);
}

/**
 * @brief End of a wait for a token or a merge interval. Handler of the delayable work item.
 *
 * Submits the write work item, which has the job time limit of a write of the storage.
 *
 * @param work Unused.
 */
static void security_log_module_write_delay_ended(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);

	(void)module_runtime_work_submit(&security_log_module_write_work);
}

/**
 * @brief Take a reported event: merge it into the same event of this start-up, or add it.
 *
 * An uploaded image also becomes the pending version of the firmware record.
 *
 * @param report Report.
 */
static void security_log_module_on_report(const struct security_log_report_message *report)
{
	struct security_log_retained *retained = &security_log_module_retained;
	int index = -1;

	if (report->type == (uint8_t)SECURITY_LOG_EVENT_IMAGE_UPLOADED) {
		security_log_module_firmware.pending = true;
		security_log_module_firmware.pending_version = report->value;
		security_log_module_firmware_dirty = true;
	}

	if (report->type != (uint8_t)SECURITY_LOG_EVENT_EVENTS_SUPPRESSED) {
		index = security_log_find_merge(retained, report->type, report->detail);
	}

	if (index >= 0) {
		struct security_log_entry *entry = &retained->entries[index];

		entry->event.count++;
		entry->event.value = report->value;
		entry->event.value2 = report->value2;
		if (entry->state == SECURITY_LOG_ENTRY_WRITTEN) {
			entry->state = SECURITY_LOG_ENTRY_MERGED;
		}
	} else {
		(void)security_log_module_add(report->type, report->detail, report->value,
					      report->value2, report->uptime);
	}

	security_log_retained_seal(retained);
	(void)module_runtime_work_submit(&security_log_module_write_work);
}

/**
 * @brief Record the erase of the user data, and report whether the record is in the storage.
 * Handler of the erase work item.
 *
 * The storage has just been erased, or its erase failed. The record does not wait for a token of
 * the bucket: the secure element keeps the marker of the erase until it is written. It is never
 * merged, and its detail has the failed parts.
 *
 * @param work Unused.
 */
static void security_log_module_record_erase(struct module_runtime_work *work)
{
	const struct security_log_retained *retained = &security_log_module_retained;
	struct security_log_state_message state;
	uint8_t failed_parts = security_log_module_erase_failed_parts;
	bool recorded = false;
	int index;

	ARG_UNUSED(work);

	/* The application went on without the result, or the erase is recorded. */
	if ((security_log_module_erase_step != USER_DATA_ERASE_STEP_STORAGE) ||
	    (security_log_module_state.erase_result != USER_DATA_ERASE_RESULT_NONE)) {
		return;
	}

	security_log_module_writes_held = false;
	if (security_log_module_erase_storage_failed) {
		failed_parts |= (uint8_t)BIT(USER_DATA_ERASE_PART_STORAGE);
		/* The events of before stay: written now, they leave an entry for the record. */
		security_log_module_write(true);
	}

	index = security_log_module_add(SECURITY_LOG_EVENT_USER_DATA_ERASED, failed_parts, 0U, 0U,
					k_uptime_get_32() / MSEC_PER_SEC);
	security_log_module_write(true);
	if (index >= 0) {
		recorded = (retained->entries[index].state == SECURITY_LOG_ENTRY_WRITTEN);
	}

	state = security_log_module_state;
	state.erase_result = recorded ? USER_DATA_ERASE_RESULT_DONE : USER_DATA_ERASE_RESULT_FAILED;
	security_log_module_set_state(&state, false);
}

/**
 * @brief Note the step of the erase of the user data: hold the writes until the storage is erased,
 * and forget the result after the storage step.
 *
 * @param message Application state.
 */
static void security_log_module_on_erase_step(const struct application_state_message *message)
{
	const enum user_data_erase_step step =
		(message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERASE)
			? (enum user_data_erase_step)message->user_data_erase_step
			: USER_DATA_ERASE_STEP_NONE;
	struct security_log_state_message state = security_log_module_state;

	if (step == security_log_module_erase_step) {
		return;
	}

	security_log_module_erase_step = step;
	security_log_module_erase_failed_parts = message->user_data_erase_failed_parts;
	security_log_module_writes_held = (step == USER_DATA_ERASE_STEP_BEGIN) ||
					  (step == USER_DATA_ERASE_STEP_SERVICES) ||
					  (step == USER_DATA_ERASE_STEP_STORAGE);
	state.erase_result = USER_DATA_ERASE_RESULT_NONE;
	security_log_module_set_state(&state, false);
}

/**
 * @brief Note that the image is confirmed: its events may be written.
 */
static void security_log_module_confirm(void)
{
	if (security_log_module_confirmed) {
		return;
	}

	security_log_module_confirmed = true;
	security_log_confirm(&security_log_module_retained);
	security_log_retained_seal(&security_log_module_retained);
}

/**
 * @brief React to the application state: the confirmation of the image, the revert and the
 * quiesce before a reboot, a bootloader request or System OFF.
 *
 * @param message Application state.
 */
static void
security_log_module_on_application_state(const struct application_state_message *message)
{
	bool quiescing = false;

	switch (message->lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_INIT:
		if (!message->image_in_test_mode) {
			security_log_module_confirm();
		}
		break;
	case APPLICATION_LIFECYCLE_STATE_RUN:
	case APPLICATION_LIFECYCLE_STATE_ERASE:
		/* Only a confirmed image runs or erases the user data. */
		security_log_module_confirm();
		break;
	case APPLICATION_LIFECYCLE_STATE_REVERT:
		if (security_log_drop_unconfirmed(&security_log_module_retained) != 0U) {
			LOG_INF("Events of the reverted image dropped");
		}
		security_log_retained_seal(&security_log_module_retained);
		security_log_module_firmware = security_log_module_firmware_stored;
		security_log_module_firmware_dirty = false;
		quiescing = true;
		break;
	case APPLICATION_LIFECYCLE_STATE_REBOOT:
	case APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER:
	case APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF:
		quiescing = true;
		break;
	default:
		break;
	}

	security_log_module_quiescing = quiescing;
	security_log_module_on_erase_step(message);
	security_log_module_write(quiescing);
}

/**
 * @brief Note that the storage lost the events of the log: an erase, or the recovery of an
 * unreadable storage.
 *
 * The sequence numbers go on. After an erase of the user data the events of the start-up go
 * with it; after a recovery they are written again. The firmware record, which holds no user
 * data, is written again.
 *
 * @param keep_events Write the events of the start-up again.
 */
static void security_log_module_storage_lost(bool keep_events)
{
	struct security_log_retained *retained = &security_log_module_retained;

	retained->head = security_log_latest_sequence(retained);
	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		struct security_log_entry *entry = &retained->entries[index];

		if (!keep_events) {
			(void)memset(entry, 0, sizeof(*entry));
		} else if (entry->state != SECURITY_LOG_ENTRY_EMPTY) {
			entry->state = SECURITY_LOG_ENTRY_WAITING;
		} else {
			/* Nothing to write again. */
		}
	}
	security_log_retained_seal(retained);
	security_log_module_firmware_stored = (struct security_log_firmware){0};
	security_log_module_firmware_dirty =
		security_log_module_firmware.running_known || security_log_module_firmware.pending;
}

/**
 * @brief React to a new storage of the settings service: it becomes unreadable, is recovered or
 * erased.
 *
 * Each erase on request starts the log again, also when an earlier one of this start-up left the
 * same origin of the values.
 *
 * @param message State of the settings service.
 */
static void security_log_module_on_storage(const struct settings_state_message *message)
{
	const bool erased = (message->erase_count != security_log_module_erase_count);

	if (!erased && (message->storage == security_log_module_storage)) {
		return;
	}

	security_log_module_storage = message->storage;
	security_log_module_erase_count = message->erase_count;
	security_log_module_storage_available =
		(message->storage != SETTINGS_SERVICE_STORAGE_UNREADABLE);

	if (erased) {
		LOG_INF("Settings storage erased: the log starts again");
		security_log_module_storage_lost(false);
	} else if (message->storage == SETTINGS_SERVICE_STORAGE_RECOVERED) {
		LOG_WRN("Settings storage recovered: the events of the start-up written again");
		security_log_module_storage_lost(true);
	} else {
		/* Loaded, new or unreadable: the events in the storage are those read at the start.
		 */
	}

	security_log_module_write(security_log_module_quiescing);
}

/**
 * @brief React to the state of the settings service: a new storage, then its result in the erase
 * of the user data, which the log records.
 *
 * @param message State of the settings service.
 */
static void security_log_module_on_settings_state(const struct settings_state_message *message)
{
	security_log_module_on_storage(message);

	if ((message->erase_result != USER_DATA_ERASE_RESULT_NONE) &&
	    (security_log_module_erase_step == USER_DATA_ERASE_STEP_STORAGE)) {
		security_log_module_erase_storage_failed =
			(message->erase_result == USER_DATA_ERASE_RESULT_FAILED);
		(void)module_runtime_work_submit(&security_log_module_erase_work);
	}
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void security_log_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &security_log_report_channel) {
		security_log_module_on_report(message);
	} else if (channel == &application_state_channel) {
		security_log_module_on_application_state(message);
	} else if (channel == &settings_state_channel) {
		security_log_module_on_settings_state(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the reports and of the states of the application and of the settings service. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(security_log, security_log_listener, security_log_module_on_message);

ZBUS_CHAN_ADD_OBS(security_log_report_channel, security_log_listener,
		  SECURITY_LOG_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(application_state_channel, security_log_listener,
		  SECURITY_LOG_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(settings_state_channel, security_log_listener,
		  SECURITY_LOG_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Add an event of the storage to the page of a read. Callback of the load of the events.
 *
 * @param event Event.
 * @param argument The struct security_log_module_page_context.
 */
static void security_log_module_on_page_event(const struct security_log_event *event,
					      void *argument)
{
	const struct security_log_module_page_context *context = argument;

	security_log_page_add(context->page, context->from, event);
}

/**
 * @brief Read a page: the events of the storage, then those of the retained state, which are the
 * same or newer.
 *
 * @param from First sequence number.
 * @param[out] page The page.
 */
static void security_log_module_read(uint32_t from, struct security_log_page *page)
{
	const struct security_log_retained *retained = &security_log_module_retained;
	struct security_log_module_page_context context = {
		.page = page,
		.from = MAX(from, 1U),
	};

	(void)memset(page, 0, sizeof(*page));

	if (security_log_module_storage_available) {
		(void)security_log_storage_load(security_log_module_on_page_event, &context);
	}

	for (size_t index = 0U; index < ARRAY_SIZE(retained->entries); index++) {
		if (retained->entries[index].state != SECURITY_LOG_ENTRY_EMPTY) {
			security_log_page_add(page, context.from, &retained->entries[index].event);
		}
	}

	page->latest = security_log_latest_sequence(retained);
	page->next = (page->count != 0U) ? (page->events[page->count - 1U].sequence + 1U)
					 : (page->latest + 1U);
	page->healthy = security_log_module_state.healthy;
}

/**
 * @brief Set the firmware record, and write it if the log may write.
 *
 * @param firmware Record.
 *
 * @retval 0    The record is in use, and written or waiting for the confirmation.
 * @retval -EIO The write failed: the record waits.
 */
static int security_log_module_set_firmware(const struct security_log_firmware *firmware)
{
	security_log_module_firmware = *firmware;
	security_log_module_firmware_dirty = true;

	security_log_module_write(security_log_module_quiescing);

	return (security_log_module_writes_allowed() && security_log_module_firmware_dirty) ? -EIO
											    : 0;
}

/**
 * @brief Run the request of the slot. Handler of the request slot.
 *
 * @param request Request slot.
 *
 * @return Result of the operation.
 */
static int security_log_module_handle_request(struct module_runtime_request *request)
{
	struct security_log_module_request *log_request =
		CONTAINER_OF(request, struct security_log_module_request, request);

	switch (log_request->operation) {
	case SECURITY_LOG_MODULE_OPERATION_READ:
		security_log_module_read(log_request->from, &log_request->page);
		return 0;
	case SECURITY_LOG_MODULE_OPERATION_FIRMWARE_GET:
		log_request->firmware = security_log_module_firmware;
		return 0;
	case SECURITY_LOG_MODULE_OPERATION_FIRMWARE_SET:
		return security_log_module_set_firmware(&log_request->firmware);
	default:
		return -EINVAL;
	}
}

/**
 * @brief Take the request slot and fill the operation.
 *
 * @param operation Operation.
 * @param end End of the time the caller waits.
 *
 * @retval 0       The caller holds the slot.
 * @retval -ENODEV The log is not initialised.
 * @retval -EAGAIN The slot did not become free in time.
 */
static int security_log_module_take(enum security_log_module_operation operation, k_timepoint_t end)
{
	const int result = module_runtime_request_take(&security_log_module_request.request, end);

	if (result == 0) {
		security_log_module_request.operation = operation;
	}

	return result;
}

/**
 * @brief Run the request of the held slot and wait for its end.
 *
 * @param end End of the time the caller waits.
 *
 * @retval true  The request ended: the caller reads its result and releases the slot.
 * @retval false The caller gave up: the request runs later.
 */
static bool security_log_module_run(k_timepoint_t end)
{
	return module_runtime_request_run(&security_log_module_request.request, end,
					  SECURITY_LOG_MODULE_STORAGE_TIME_LIMIT) == 0;
}

/**
 * @brief Read a page of events.
 *
 * Gives the events from the sequence number from on, oldest first, at most
 * SECURITY_LOG_PAGE_EVENTS: those of the storage, and those that wait to be written. An event
 * older than the oldest event kept is gone: the page starts at the oldest one. Read the next page
 * from page->next while it is not above page->latest.
 *
 * @param from First sequence number to give.
 * @param[out] page The page.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -ENODEV The log is not initialised.
 * @retval -EAGAIN The request did not end in time.
 */
int security_log_read(uint32_t from, struct security_log_page *page, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result = security_log_module_take(SECURITY_LOG_MODULE_OPERATION_READ, end);

	if (result != 0) {
		return result;
	}

	security_log_module_request.from = from;
	if (!security_log_module_run(end)) {
		return -EAGAIN;
	}

	result = security_log_module_request.request.result;
	*page = security_log_module_request.page;
	module_runtime_request_release(&security_log_module_request.request);

	return result;
}

/**
 * @brief Get the firmware record.
 *
 * @param[out] firmware The record: nothing known after the first start-up or an erase.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -ENODEV The log is not initialised.
 * @retval -EAGAIN The request did not end in time.
 */
int security_log_firmware_get(struct security_log_firmware *firmware, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result = security_log_module_take(SECURITY_LOG_MODULE_OPERATION_FIRMWARE_GET, end);

	if (result != 0) {
		return result;
	}

	if (!security_log_module_run(end)) {
		return -EAGAIN;
	}

	result = security_log_module_request.request.result;
	*firmware = security_log_module_request.firmware;
	module_runtime_request_release(&security_log_module_request.request);

	return result;
}

/**
 * @brief Set the firmware record.
 *
 * The record is written at once, or once the image is confirmed: the record set by an image in
 * test mode is dropped if the image is reverted.
 *
 * @param firmware The record.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success: the record is in use, and written or waiting for the confirmation.
 * @retval -EIO    The write failed: the record waits to be written.
 * @retval -ENODEV The log is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int security_log_firmware_set(const struct security_log_firmware *firmware, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result = security_log_module_take(SECURITY_LOG_MODULE_OPERATION_FIRMWARE_SET, end);

	if (result != 0) {
		return result;
	}

	security_log_module_request.firmware = *firmware;
	if (!security_log_module_run(end)) {
		return -EAGAIN;
	}

	result = security_log_module_request.request.result;
	module_runtime_request_release(&security_log_module_request.request);

	return result;
}

/** Access of the start of the log to the storage. */
static const struct security_log_storage_access security_log_module_storage_access = {
	.read_slot = security_log_storage_read_slot,
	.load = security_log_storage_load,
};

/**
 * @brief Start the log from the retained state, or from the storage.
 */
static void security_log_module_start(void)
{
	struct security_log_retained *retained = &security_log_module_retained;
	uint32_t events;

	if (security_log_start(retained,
			       security_log_module_storage_available
				       ? &security_log_module_storage_access
				       : NULL,
			       CONFIG_TESSERA_SECURITY_LOG_BUCKET_CAPACITY, &events)) {
		LOG_INF("Log state kept: start-up %u, latest event %u", retained->boot,
			security_log_latest_sequence(retained));
	} else {
		LOG_INF("Log read from the storage: start-up %u, %u events, latest event %u",
			retained->boot, events, retained->head);
	}
}

/**
 * @brief Init of the log module: start the log from the retained state or from the storage.
 *
 * The settings service has started before: the storage is mounted, unless it cannot be read. The
 * application state is not read here: its initial value does not tell whether the image is
 * confirmed, only the states that the application publishes do.
 *
 * @retval 0 Always.
 */
static int security_log_module_init(void)
{
	struct settings_state_message settings_state;
	struct security_log_state_message state = security_log_module_state;

	module_runtime_request_init(&security_log_module_request.request,
				    MODULE_RUNTIME_GET(security_log),
				    security_log_module_handle_request);
	module_runtime_delayable_work_init(&security_log_module_write_delay_work,
					   MODULE_RUNTIME_GET(security_log),
					   security_log_module_write_delay_ended);
	module_runtime_work_init_with_limit(
		&security_log_module_write_work, MODULE_RUNTIME_GET(security_log),
		security_log_module_write_now, SECURITY_LOG_MODULE_STORAGE_TIME_LIMIT);
	module_runtime_work_init_with_limit(
		&security_log_module_erase_work, MODULE_RUNTIME_GET(security_log),
		security_log_module_record_erase, SECURITY_LOG_MODULE_STORAGE_TIME_LIMIT);

	security_log_module_storage = SETTINGS_SERVICE_STORAGE_EMPTY;
	security_log_module_erase_count = 0U;
	if (zbus_chan_read(&settings_state_channel, &settings_state,
			   SECURITY_LOG_MODULE_CHANNEL_TIMEOUT) == 0) {
		security_log_module_storage = settings_state.storage;
		security_log_module_erase_count = settings_state.erase_count;
	}
	security_log_module_storage_available =
		(security_log_module_storage != SETTINGS_SERVICE_STORAGE_UNREADABLE);

	security_log_module_start();

	if (security_log_module_storage_available &&
	    (security_log_storage_read_firmware(&security_log_module_firmware_stored) != 0)) {
		LOG_WRN("Cannot read the firmware record");
	}
	security_log_module_firmware = security_log_module_firmware_stored;

	security_log_module_refill_base = k_uptime_get_32();

	state.writes_pending = security_log_module_pending();
	security_log_module_set_state(&state, true);

	return 0;
}
