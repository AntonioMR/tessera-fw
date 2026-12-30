/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_log
 * @brief Security event log: public interface.
 */

#ifndef TESSERA_SECURITY_LOG_H_
#define TESSERA_SECURITY_LOG_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/user_data_erase.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup security_log Security event log
 * @ingroup platform_layer
 * @brief Persistent record of the security events of the device.
 *
 * The log keeps the last SECURITY_LOG_SLOTS events in the settings storage, one key per slot of
 * a ring, tessera/log/\<slot\>, where the slot of an event is its sequence number modulo
 * SECURITY_LOG_SLOTS: a new event takes the place of the oldest one, and the latest event is
 * always kept. Each event has a sequence number, never reused, the number of the start-up and
 * the uptime at which it happened, and a code from the catalog below with two values. An event
 * never holds personal data, a key or a PIN.
 *
 * A service records an event with security_log_record(), which hands it to the queue of the log
 * without waiting. The log writes it to the storage at once, except:
 *
 * - **Repetitions.** An event of the same type and detail as one already recorded in this
 *   start-up is merged into it: its count rises, and the new count is written at most once every
 *   CONFIG_TESSERA_SECURITY_LOG_MERGE_WRITE_INTERVAL_MS.
 * - **Rate.** The writes take tokens from a bucket of CONFIG_TESSERA_SECURITY_LOG_BUCKET_CAPACITY
 *   tokens, which gains one every CONFIG_TESSERA_SECURITY_LOG_BUCKET_REFILL_MS: a host that
 *   repeats events cannot wear the flash. Without a token an event waits; when too many wait,
 *   the next ones are counted in an event of type SECURITY_LOG_EVENT_EVENTS_SUPPRESSED.
 * - **Image in test mode.** Nothing is written before the image is confirmed: the events of an
 *   image in test mode wait, and are dropped if the image is reverted.
 *
 * A reboot, a bootloader request and System OFF write every event that waits. The start-up
 * number, the bucket and the events that wait are kept in retained RAM across resets and System
 * OFF; after a power loss the start-up number follows the latest event of the storage.
 *
 * The catalog is fixed: a new event type or detail value is added at the end, and a value is
 * never reordered or reused, so that a host tool reads the events of every firmware version.
 *
 * The state of the log is published on security_log_state_channel. Without its module
 * (CONFIG_TESSERA_SECURITY_LOG_MODULE) the log records nothing: only the channel and
 * security_log_record() exist, whose reports reach no one.
 * @{
 */

/** Number of events that the log keeps: the slots of the ring. Fixed for the life of a device. */
#define SECURITY_LOG_SLOTS 64U

/** Most events of one page of security_log_read(). */
#define SECURITY_LOG_PAGE_EVENTS 12U

/** Detail of an event about every password slot. */
#define SECURITY_LOG_DETAIL_ALL_SLOTS 0xFFU

/**
 * @brief Pack the version of an image for an event: major.minor.revision in 8, 8 and 16 bits.
 *
 * @param major Major version.
 * @param minor Minor version.
 * @param revision Revision.
 */
#define SECURITY_LOG_VERSION(major, minor, revision)                                               \
	((((uint32_t)(major) & 0xFFU) << 24) | (((uint32_t)(minor) & 0xFFU) << 16) |               \
	 ((uint32_t)(revision) & 0xFFFFU))

/** Type of an event. The values are fixed: a new type goes at the end. */
enum security_log_event_type {
	/**
	 * Events not recorded: value, the events that the bucket could not keep; value2, the
	 * events lost before they reached the log.
	 */
	SECURITY_LOG_EVENT_EVENTS_SUPPRESSED = 1,
	/** End of the setup of the first PINs of the token: detail, an enum security_log_outcome.
	 */
	SECURITY_LOG_EVENT_PIN_SETUP = 2,
	/** A wrong PIN: detail, an enum security_log_pin; value, the retries left. */
	SECURITY_LOG_EVENT_PIN_WRONG = 3,
	/**
	 * A PIN has just been blocked: detail, an enum security_log_pin; value, an enum
	 * security_log_pin_block. A presentation of a PIN already blocked is not an event.
	 */
	SECURITY_LOG_EVENT_PIN_BLOCKED = 4,
	/** A PIN changed: detail, an enum security_log_pin; value, an enum security_log_pin_change.
	 */
	SECURITY_LOG_EVENT_PIN_CHANGED = 5,
	/**
	 * Factory reset of a function: detail, an enum security_log_function; value, an enum
	 * security_log_factory_reset.
	 */
	SECURITY_LOG_EVENT_FACTORY_RESET = 6,
	/** The vCard of the NFC tag changed: detail, an enum security_log_change. */
	SECURITY_LOG_EVENT_VCARD_CHANGED = 7,
	/**
	 * A password changed: detail, its slot, or SECURITY_LOG_DETAIL_ALL_SLOTS; value, an enum
	 * security_log_change.
	 */
	SECURITY_LOG_EVENT_PASSWORD_CHANGED = 8,
	/**
	 * Another firmware runs: detail, an enum security_log_installation; value, its version;
	 * value2, the version before it (SECURITY_LOG_VERSION()).
	 */
	SECURITY_LOG_EVENT_FIRMWARE_INSTALLED = 9,
	/**
	 * The bootloader reverted an update: detail, 1 when value holds the version of the reverted
	 * image; value2, the version that runs.
	 */
	SECURITY_LOG_EVENT_UPDATE_REVERTED = 10,
	/**
	 * The bootloader refused an uploaded update: value, its version; value2, the version that
	 * runs.
	 */
	SECURITY_LOG_EVENT_UPDATE_REFUSED = 11,
	/**
	 * An image was uploaded to the secondary slot: value, its version. The log also keeps it as
	 * the pending version of the firmware record, until the application finds its outcome.
	 */
	SECURITY_LOG_EVENT_IMAGE_UPLOADED = 12,
	/** End of a request of the upload window: detail, an enum security_log_outcome. */
	SECURITY_LOG_EVENT_UPLOAD_WINDOW = 13,
	/** End of a request of the access window: detail, an enum security_log_outcome. */
	SECURITY_LOG_EVENT_ACCESS_WINDOW = 14,
	/** A bootloader request was accepted. */
	SECURITY_LOG_EVENT_BOOTLOADER_REQUEST = 15,
	/**
	 * A runtime parameter changed: detail, its identifier (an enum settings_service_parameter);
	 * value, its new value; value2, an enum security_log_parameter_change.
	 */
	SECURITY_LOG_EVENT_PARAMETER_CHANGED = 16,
	/** Reserved: a BLE bond was created. */
	SECURITY_LOG_EVENT_BOND_CREATED = 17,
	/** Reserved: a BLE bond was removed. */
	SECURITY_LOG_EVENT_BOND_REMOVED = 18,
	/**
	 * The user data were erased, and the earlier events with them: detail, the mask of the
	 * parts that failed before the record (BIT() of enum user_data_erase_part), 0 for none.
	 */
	SECURITY_LOG_EVENT_USER_DATA_ERASED = 19,
};

/** PIN of an event. */
enum security_log_pin {
	/** User PIN of the token (PW1). */
	SECURITY_LOG_PIN_TOKEN_USER = 1,
	/** Resetting code of the token. */
	SECURITY_LOG_PIN_TOKEN_RESETTING_CODE = 2,
	/** Admin PIN of the token (PW3). */
	SECURITY_LOG_PIN_TOKEN_ADMIN = 3,
	/** PIN of the security key (clientPIN). */
	SECURITY_LOG_PIN_SECURITY_KEY = 4,
};

/** How a blocked PIN can be used again. */
enum security_log_pin_block {
	/** Only after a reset of the PIN or of its function. */
	SECURITY_LOG_PIN_BLOCK_UNTIL_RESET = 1,
	/** After a power cycle. */
	SECURITY_LOG_PIN_BLOCK_UNTIL_POWER_CYCLE = 2,
};

/** How a PIN changed. */
enum security_log_pin_change {
	/** Changed with its current value. */
	SECURITY_LOG_PIN_CHANGE_CHANGED = 1,
	/** Reset with the resetting code. */
	SECURITY_LOG_PIN_CHANGE_RESET_WITH_RESETTING_CODE = 2,
	/** Reset after the admin PIN. */
	SECURITY_LOG_PIN_CHANGE_RESET_WITH_ADMIN_PIN = 3,
	/** Set where there was none. */
	SECURITY_LOG_PIN_CHANGE_SET = 4,
	/** Cleared. */
	SECURITY_LOG_PIN_CHANGE_CLEARED = 5,
};

/** Outcome of a request that waits for the user. */
enum security_log_outcome {
	/** Confirmed, and done. */
	SECURITY_LOG_OUTCOME_SUCCEEDED = 1,
	/** Rejected by the user. */
	SECURITY_LOG_OUTCOME_REJECTED = 2,
	/** Not answered in time. */
	SECURITY_LOG_OUTCOME_TIMED_OUT = 3,
	/** Confirmed, but it failed. */
	SECURITY_LOG_OUTCOME_FAILED = 4,
};

/** Function of a factory reset. */
enum security_log_function {
	/** The token (OpenPGP card). */
	SECURITY_LOG_FUNCTION_TOKEN = 1,
	/** The security key (FIDO2). */
	SECURITY_LOG_FUNCTION_SECURITY_KEY = 2,
};

/** Step of a factory reset. */
enum security_log_factory_reset {
	/** The function was erased. */
	SECURITY_LOG_FACTORY_RESET_ERASED = 1,
	/** An erase cut by a power loss was completed. */
	SECURITY_LOG_FACTORY_RESET_COMPLETED_AFTER_POWER_LOSS = 2,
	/** The function went back to its factory state. */
	SECURITY_LOG_FACTORY_RESET_ACTIVATED = 3,
};

/** Change of a stored item. */
enum security_log_change {
	/** Written. */
	SECURITY_LOG_CHANGE_WRITTEN = 1,
	/** Erased. */
	SECURITY_LOG_CHANGE_ERASED = 2,
};

/** How another firmware came to run. */
enum security_log_installation {
	/** An update in test mode was confirmed. */
	SECURITY_LOG_INSTALLATION_TEST_CONFIRMED = 1,
	/** Another version runs at the start-up: a permanent update or a serial recovery. */
	SECURITY_LOG_INSTALLATION_NEW_VERSION = 2,
};

/** How a runtime parameter changed: value2 of SECURITY_LOG_EVENT_PARAMETER_CHANGED. */
enum security_log_parameter_change {
	/** A value was set. */
	SECURITY_LOG_PARAMETER_CHANGE_SET = 0,
	/** The parameter went back to its default. */
	SECURITY_LOG_PARAMETER_CHANGE_DEFAULT = 1,
};

/** An event of the log. */
struct security_log_event {
	/** Number of the event since the log was created, from 1. Never reused. */
	uint32_t sequence;
	/** Number of the start-up in which the event happened, from 1. */
	uint32_t boot;
	/** Uptime of the event in its start-up, in seconds. */
	uint32_t uptime;
	/** Time of the event in seconds since 1970 (UTC), 0 when unknown. */
	uint32_t time;
	/** Type: an enum security_log_event_type. */
	uint8_t type;
	/** Detail of the event, by type. */
	uint8_t detail;
	/** Occurrences of the event merged into it, from 1. */
	uint16_t count;
	/** First value, by type: of the latest occurrence. */
	uint32_t value;
	/** Second value, by type: of the latest occurrence. */
	uint32_t value2;
};

/** A page of events, from security_log_read(). */
struct security_log_page {
	/** Events, by sequence number. */
	struct security_log_event events[SECURITY_LOG_PAGE_EVENTS];
	/** Number of events. */
	size_t count;
	/** Sequence number from which to read the next page. */
	uint32_t next;
	/** Sequence number of the latest event, 0 when the log is empty. */
	uint32_t latest;
	/** The log keeps its events: no write failed. */
	bool healthy;
};

/** Firmware record of the log: what the application knows of the images across start-ups. */
struct security_log_firmware {
	/** running holds the version of the image that ran at the last start-up. */
	bool running_known;
	/** Version of the image that ran at the last start-up (SECURITY_LOG_VERSION()). */
	uint32_t running;
	/** An uploaded image waits for its outcome: installed, reverted or refused. */
	bool pending;
	/** Version of the uploaded image (SECURITY_LOG_VERSION()). */
	uint32_t pending_version;
};

/** Message of security_log_state_channel. */
struct security_log_state_message {
	/** false when a write of the storage failed: the events wait in RAM. */
	bool healthy;
	/** Events wait to be written, or a merged count, or the firmware record. */
	bool writes_pending;
	/**
	 * In a reboot, a bootloader request, System OFF or a revert of the application: nothing
	 * that may be written waits.
	 */
	bool quiesced;
	/**
	 * In the storage step of the erase of the user data: whether the log started again and the
	 * erase is recorded. USER_DATA_ERASE_RESULT_NONE before the end, and outside that step.
	 */
	enum user_data_erase_result erase_result;
};

/** State of the security event log. Published by the log only. */
ZBUS_CHAN_DECLARE(security_log_state_channel);

#if defined(CONFIG_TESSERA_SECURITY_LOG) || defined(__DOXYGEN__)
/**
 * @brief Record an event.
 *
 * Hands the event to the queue of the log, with the uptime of the call, without waiting for its
 * write. Callable from any thread. An event that cannot reach the log is counted, and the count
 * is recorded later.
 *
 * @param type Type: an enum security_log_event_type.
 * @param detail Detail, by type.
 * @param value First value, by type.
 * @param value2 Second value, by type.
 */
void security_log_record(enum security_log_event_type type, uint8_t detail, uint32_t value,
			 uint32_t value2);
#else
/**
 * @brief Record an event: nothing, without the security event log.
 *
 * @param type Unused.
 * @param detail Unused.
 * @param value Unused.
 * @param value2 Unused.
 */
static inline void security_log_record(enum security_log_event_type type, uint8_t detail,
				       uint32_t value, uint32_t value2)
{
	ARG_UNUSED(type);
	ARG_UNUSED(detail);
	ARG_UNUSED(value);
	ARG_UNUSED(value2);
}
#endif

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
int security_log_read(uint32_t from, struct security_log_page *page, k_timeout_t timeout);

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
int security_log_firmware_get(struct security_log_firmware *firmware, k_timeout_t timeout);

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
int security_log_firmware_set(const struct security_log_firmware *firmware, k_timeout_t timeout);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_SECURITY_LOG_H_ */
