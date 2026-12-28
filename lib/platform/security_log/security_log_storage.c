/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_log
 * @brief Security event log: its entries in the settings storage of Zephyr.
 *
 * The log has the tree tessera/log of the settings storage: one key per slot of the ring,
 * tessera/log/\<slot\>, and the firmware record, tessera/log/firmware. The settings service owns
 * the storage: it mounts it before the log starts, and erases it.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <zephyr/settings/settings.h>
#include <zephyr/sys/util.h>

#include <tessera/security_log.h>

#include "security_log_internal.h"

/** Most digits of the name of a slot. */
#define SECURITY_LOG_STORAGE_SLOT_DIGITS_MAX 3U

/** Context of a load of every event. */
struct security_log_storage_load_context {
	/** Called with each event. */
	void (*callback)(const struct security_log_event *event, void *argument);
	/** Argument of the callback. */
	void *argument;
};

/** Context of a read of one entry. */
struct security_log_storage_entry {
	/** Buffer of the value. */
	uint8_t *data;
	/** Size of the buffer. */
	size_t size;
	/** Length of the entry, or -ENOENT. */
	int length;
};

/**
 * @brief Keep the entries of the log away from the handler of the settings service. Set handler
 * of the tree of the log.
 *
 * The log reads its entries itself, with direct loads: a load of the whole storage by another user
 * changes nothing.
 *
 * @param name Unused.
 * @param length Unused.
 * @param read_callback Unused.
 * @param callback_argument Unused.
 *
 * @retval 0 Always.
 */
static int security_log_storage_set(const char *name, size_t length, settings_read_cb read_callback,
				    void *callback_argument)
{
	ARG_UNUSED(name);
	ARG_UNUSED(length);
	ARG_UNUSED(read_callback);
	ARG_UNUSED(callback_argument);

	return 0;
}

/** Handler of the tree of the log in the settings storage. */
SETTINGS_STATIC_HANDLER_DEFINE(security_log, SECURITY_LOG_TREE, NULL, security_log_storage_set,
			       NULL, NULL);

/**
 * @brief Read the slot that the name of an entry gives.
 *
 * @param name Name of the entry under the tree of the log.
 * @param[out] slot Slot.
 *
 * @retval true  The name is a slot: decimal digits, below SECURITY_LOG_SLOTS.
 * @retval false It is not.
 */
static bool security_log_storage_parse_slot(const char *name, uint32_t *slot)
{
	uint32_t value = 0U;
	size_t length = 0U;

	if (name == NULL) {
		return false;
	}

	for (; name[length] != '\0'; length++) {
		if ((length >= SECURITY_LOG_STORAGE_SLOT_DIGITS_MAX) || (name[length] < '0') ||
		    (name[length] > '9')) {
			return false;
		}
		value = (value * 10U) + (uint32_t)(name[length] - '0');
	}

	if ((length == 0U) || (value >= SECURITY_LOG_SLOTS)) {
		return false;
	}

	*slot = value;
	return true;
}

/**
 * @brief Take an entry of the log during a load of every event. Callback of a direct load.
 *
 * An entry that is not an event, or not the event of its slot, is ignored.
 *
 * @param key Name of the entry under the tree of the log, NULL for the tree itself.
 * @param length Length of the entry.
 * @param read_callback Reads the entry.
 * @param callback_argument Argument of read_callback.
 * @param parameter The struct security_log_storage_load_context.
 *
 * @retval 0 Always: the load goes on.
 */
static int security_log_storage_on_event(const char *key, size_t length,
					 settings_read_cb read_callback, void *callback_argument,
					 void *parameter)
{
	const struct security_log_storage_load_context *context = parameter;
	uint8_t data[SECURITY_LOG_EVENT_SIZE];
	struct security_log_event event;
	uint32_t slot;

	if (!security_log_storage_parse_slot(key, &slot) || (length != sizeof(data)) ||
	    (read_callback(callback_argument, data, sizeof(data)) != (ssize_t)sizeof(data))) {
		return 0;
	}

	if ((security_log_event_decode(data, sizeof(data), &event) == 0) &&
	    (security_log_slot(event.sequence) == slot)) {
		context->callback(&event, context->argument);
	}

	return 0;
}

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
			      void *argument)
{
	struct security_log_storage_load_context context = {
		.callback = callback,
		.argument = argument,
	};

	return settings_load_subtree_direct(SECURITY_LOG_TREE, security_log_storage_on_event,
					    &context);
}

/**
 * @brief Take the value of the key of a direct load. Callback of a direct load.
 *
 * @param key Rest of the key: NULL for the key itself.
 * @param length Length of the entry.
 * @param read_callback Reads the entry.
 * @param callback_argument Argument of read_callback.
 * @param parameter The struct security_log_storage_entry to fill.
 *
 * @retval 0 Always.
 */
static int security_log_storage_on_entry(const char *key, size_t length,
					 settings_read_cb read_callback, void *callback_argument,
					 void *parameter)
{
	struct security_log_storage_entry *entry = parameter;

	if (key != NULL) {
		return 0;
	}

	entry->length = (int)length;
	if ((length <= entry->size) &&
	    (read_callback(callback_argument, entry->data, length) != (ssize_t)length)) {
		entry->length = -EIO;
	}

	return 0;
}

/**
 * @brief Read an entry of the log.
 *
 * @param name Name of the entry under the tree of the log.
 * @param[out] data Value.
 * @param size Size of data.
 *
 * @return Length of the entry, -ENOENT if the storage holds none, or another error.
 */
static int security_log_storage_read_entry(const char *name, uint8_t *data, size_t size)
{
	struct security_log_storage_entry entry = {.data = data, .size = size, .length = -ENOENT};
	char key[SECURITY_LOG_KEY_SIZE];
	int result;

	(void)snprintf(key, sizeof(key), "%s/%s", SECURITY_LOG_TREE, name);
	result = settings_load_subtree_direct(key, security_log_storage_on_entry, &entry);

	return (result != 0) ? result : entry.length;
}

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
int security_log_storage_read_slot(uint32_t slot, struct security_log_event *event)
{
	uint8_t data[SECURITY_LOG_EVENT_SIZE];
	char name[SECURITY_LOG_KEY_SIZE];
	int length;

	(void)snprintf(name, sizeof(name), "%u", (unsigned int)slot);
	length = security_log_storage_read_entry(name, data, sizeof(data));
	if (length < 0) {
		return length;
	}

	if ((security_log_event_decode(data, (size_t)length, event) != 0) ||
	    (security_log_slot(event->sequence) != slot)) {
		return -ENOENT;
	}

	return 0;
}

/**
 * @brief Write an event to its slot.
 *
 * @param event Event.
 *
 * @retval 0  Success.
 * @retval <0 Error of the settings storage.
 */
int security_log_storage_write(const struct security_log_event *event)
{
	uint8_t data[SECURITY_LOG_EVENT_SIZE];
	char key[SECURITY_LOG_KEY_SIZE];

	security_log_event_encode(event, data);
	(void)snprintf(key, sizeof(key), "%s/%u", SECURITY_LOG_TREE,
		       (unsigned int)security_log_slot(event->sequence));

	return settings_save_one(key, data, sizeof(data));
}

/**
 * @brief Read the firmware record.
 *
 * @param[out] firmware Record: nothing known when the storage holds none.
 *
 * @retval 0  Success, also without a record.
 * @retval <0 Error of the settings storage.
 */
int security_log_storage_read_firmware(struct security_log_firmware *firmware)
{
	uint8_t data[SECURITY_LOG_FIRMWARE_SIZE];
	int length;

	*firmware = (struct security_log_firmware){0};

	length = security_log_storage_read_entry(SECURITY_LOG_FIRMWARE_NAME, data, sizeof(data));
	if (length == -ENOENT) {
		return 0;
	}
	if (length < 0) {
		return length;
	}

	if (security_log_firmware_decode(data, (size_t)length, firmware) != 0) {
		*firmware = (struct security_log_firmware){0};
	}

	return 0;
}

/**
 * @brief Write the firmware record.
 *
 * @param firmware Record.
 *
 * @retval 0  Success.
 * @retval <0 Error of the settings storage.
 */
int security_log_storage_write_firmware(const struct security_log_firmware *firmware)
{
	uint8_t data[SECURITY_LOG_FIRMWARE_SIZE];

	security_log_firmware_encode(firmware, data);

	return settings_save_one(SECURITY_LOG_TREE "/" SECURITY_LOG_FIRMWARE_NAME, data,
				 sizeof(data));
}
