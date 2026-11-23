/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service: the keyboard and the typing of a slot.
 *
 * See <tessera/password.h>.
 *
 * A typing reads the header of the slot and only the bytes it types, then sends the reports of
 * password_typing.c one at a time: each one after the keyboard sent the previous one, and after a
 * pause of CONFIG_TESSERA_PASSWORD_REPORT_PAUSE_MS. The keyboard keeps a reference to the report
 * until it is sent, so a new typing waits until no report of the previous one is in flight. The
 * keyboard callbacks run in the context of the USB device stack: they update atomic variables and
 * queue work items of the module.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/usb/class/hid.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/password.h>

#include "password_keyboard.h"
#include "password_module.h"
#include "password_slot.h"
#include "password_typing.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(password, CONFIG_TESSERA_PASSWORD_LOG_LEVEL);

/** Longest wait to publish a zbus message. */
#define PASSWORD_MODULE_TYPING_CHANNEL_TIMEOUT K_MSEC(100)

/** Report being sent, aligned as the HID class requires. Erased when no report is in flight. */
static uint8_t password_module_typing_report[PASSWORD_TYPING_REPORT_SIZE] __aligned(sizeof(void *));

/** Report that releases every key, sent when a typing stops before its end. */
static const uint8_t password_module_typing_release_report[PASSWORD_TYPING_REPORT_SIZE]
	__aligned(sizeof(void *)) = {0};

/** Bytes of the password being typed. Erased when the typing ends. */
static uint8_t password_module_typing_text[PASSWORD_SIZE_MAX];

/** Sequencer of the reports. Erased when the typing ends. */
static struct password_typing password_module_typing_sequencer;

/** A password is being typed. Changed on the module queue only. */
static bool password_module_typing_active;

/** Slot being typed. */
static uint8_t password_module_typing_slot;

/** The application is in Run on USB power. Changed on the module queue only. */
static bool password_module_typing_usb_powered;

/** Typing user mode of the application, last published. Changed on the module queue only. */
static bool password_module_typing_application_mode;

/** Reports accepted by the keyboard and not sent yet. */
static atomic_t password_module_typing_reports_in_flight;

/** Last readiness of the keyboard given by its callback. */
static atomic_t password_module_typing_keyboard_ready;

/** LEDs last set by the host. */
static atomic_t password_module_typing_leds;

/** Applies a change of readiness of the keyboard. */
static struct module_runtime_work password_module_typing_ready_work;

/** Continues the typing after a report was sent. */
static struct module_runtime_work password_module_typing_report_done_work;

/** Sends the next report after the pause. */
static struct module_runtime_delayable_work password_module_typing_pause_work;

/** Stops the typing when a report is not sent in time. */
static struct module_runtime_delayable_work password_module_typing_timeout_work;

/**
 * @brief Keyboard callback: the interface became ready, or stopped being ready.
 *
 * @param ready The host configured the interface.
 */
static void password_module_typing_on_keyboard_ready(bool ready)
{
	atomic_set(&password_module_typing_keyboard_ready, ready ? 1 : 0);
	(void)module_runtime_work_submit(&password_module_typing_ready_work);
}

/**
 * @brief Keyboard callback: a report was sent, or its transfer was cancelled.
 */
static void password_module_typing_on_report_done(void)
{
	(void)atomic_dec(&password_module_typing_reports_in_flight);
	(void)module_runtime_work_submit(&password_module_typing_report_done_work);
}

/**
 * @brief Keyboard callback: the host set the LEDs.
 *
 * @param leds HID_KBD_LED_* bits.
 */
static void password_module_typing_on_leds(uint8_t leds)
{
	atomic_set(&password_module_typing_leds, leds);
}

/** Callbacks given to the keyboard. */
static const struct password_keyboard_callbacks password_module_typing_keyboard_callbacks = {
	.ready = password_module_typing_on_keyboard_ready,
	.report_done = password_module_typing_on_report_done,
	.leds = password_module_typing_on_leds,
};

/**
 * @brief Publish the outcome of a password gesture.
 *
 * @param slot Slot of the gesture.
 * @param result 0 when typed, otherwise the reason.
 */
static void password_module_typing_publish_outcome(uint8_t slot, int result)
{
	const struct password_event_message message = {
		.type = (result == 0) ? PASSWORD_EVENT_TYPE_TYPED : PASSWORD_EVENT_TYPE_NOT_TYPED,
		.slot = slot,
		.result = result,
	};
	int publish_result;

	if (result == 0) {
		LOG_INF("Password of slot %u typed", slot);
	} else {
		LOG_WRN("Password of slot %u not typed (%d)", slot, result);
	}

	publish_result = zbus_chan_pub(&password_event_channel, &message,
				       PASSWORD_MODULE_TYPING_CHANNEL_TIMEOUT);
	if (publish_result != 0) {
		LOG_ERR("Cannot publish the outcome (%d)", publish_result);
	}
}

/**
 * @brief Set the typing flag of the state.
 *
 * @param typing A password is being typed.
 */
static void password_module_typing_set_flag(bool typing)
{
	struct password_state_message state = password_module_get_state();

	password_module_typing_active = typing;
	state.typing = typing;
	password_module_set_state(&state);
}

/**
 * @brief End the typing: erase what it held, publish the state and the outcome.
 *
 * @param result 0 when the password was typed, otherwise the reason it stopped.
 */
static void password_module_typing_finish(int result)
{
	(void)module_runtime_delayable_work_cancel(&password_module_typing_timeout_work);
	(void)module_runtime_delayable_work_cancel(&password_module_typing_pause_work);

	password_typing_erase(&password_module_typing_sequencer);
	password_module_erase(password_module_typing_text, sizeof(password_module_typing_text));
	if (atomic_get(&password_module_typing_reports_in_flight) == 0) {
		password_module_erase(password_module_typing_report,
				      sizeof(password_module_typing_report));
	}

	password_module_typing_set_flag(false);
	password_module_typing_publish_outcome(password_module_typing_slot, result);
}

/**
 * @brief Stop the typing before its end, releasing the key pressed by the last report.
 *
 * @param reason Reason of the stop.
 */
static void password_module_typing_stop(int reason)
{
	if (password_module_typing_sequencer.pressed &&
	    (atomic_get(&password_module_typing_keyboard_ready) != 0)) {
		(void)atomic_inc(&password_module_typing_reports_in_flight);
		if (password_keyboard_send(password_module_typing_release_report) != 0) {
			(void)atomic_dec(&password_module_typing_reports_in_flight);
		}
	}

	password_module_typing_finish(reason);
}

/**
 * @brief Send the next report of the typing, or end it after the last one.
 */
static void password_module_typing_continue(void)
{
	const bool caps_lock =
		(atomic_get(&password_module_typing_leds) & HID_KBD_LED_CAPS_LOCK) != 0;
	int result;

	result = password_typing_next(&password_module_typing_sequencer, caps_lock,
				      password_module_typing_report);
	if (result == -ENODATA) {
		password_module_typing_finish(0);
		return;
	}
	if (result != 0) {
		password_module_typing_finish(result);
		return;
	}

	(void)atomic_inc(&password_module_typing_reports_in_flight);
	result = password_keyboard_send(password_module_typing_report);
	if (result != 0) {
		(void)atomic_dec(&password_module_typing_reports_in_flight);
		/* Nothing was sent: the previous report released every key, or the host is gone. */
		password_module_typing_finish((result == -EACCES) ? -ECANCELED : -EIO);
		return;
	}

	(void)module_runtime_delayable_work_reschedule(
		&password_module_typing_timeout_work,
		K_MSEC(CONFIG_TESSERA_PASSWORD_REPORT_TIMEOUT_MS));
}

/**
 * @brief Read the bytes to type from a slot and start the typing.
 *
 * @param slot Slot.
 *
 * @retval 0  The typing started: its outcome follows.
 * @retval <0 Nothing was typed: see struct password_event_message.
 */
static int password_module_typing_start(uint8_t slot)
{
	uint8_t bytes[PASSWORD_SLOT_RECORD_HEADER_SIZE];
	struct password_slot_header header;
	struct password_slot_selection selection;
	int result;

	if (password_module_typing_active ||
	    (atomic_get(&password_module_typing_reports_in_flight) != 0)) {
		return -EBUSY;
	}
	if (slot >= PASSWORD_SLOT_COUNT) {
		return -EINVAL;
	}
	if (!password_module_typing_usb_powered) {
		return -ECANCELED;
	}
	if (atomic_get(&password_module_typing_keyboard_ready) == 0) {
		return -ENOTCONN;
	}

	result = password_module_check_area();
	if (result == 0) {
		result = password_module_read(PASSWORD_SLOT_RECORD_OFFSET(slot), bytes,
					      sizeof(bytes));
	}
	if (result == 0) {
		result = password_slot_decode_header(bytes, &header);
	}
	if (result != 0) {
		password_module_record_failure(result);
		return result;
	}

	result = password_slot_select(&header, password_module_trusted_phone_connected(),
				      &selection);
	if (result != 0) {
		return result;
	}

	/* Only the bytes typed leave the secure element. */
	result = password_module_read(PASSWORD_SLOT_PASSWORD_OFFSET(slot),
				      password_module_typing_text, selection.size);
	if (result == 0) {
		result = password_slot_check_selection(&selection, password_module_typing_text);
	}
	if (result == 0) {
		result = password_typing_start(&password_module_typing_sequencer, selection.layout,
					       password_module_typing_text, selection.size,
					       selection.enter);
	}
	if (result != 0) {
		password_module_erase(password_module_typing_text,
				      sizeof(password_module_typing_text));
		password_module_record_failure(result);
		return result;
	}

	password_module_typing_slot = slot;
	password_module_typing_set_flag(true);
	LOG_INF("Typing the password of slot %u", slot);
	password_module_typing_continue();

	return 0;
}

/**
 * @brief Apply a change of readiness of the keyboard. Handler of its work item.
 *
 * @param work Unused.
 */
static void password_module_typing_on_ready_work(struct module_runtime_work *work)
{
	struct password_state_message state = password_module_get_state();
	const bool ready = atomic_get(&password_module_typing_keyboard_ready) != 0;

	ARG_UNUSED(work);

	state.keyboard_ready = ready;
	password_module_set_state(&state);

	/* The host released the keyboard: no report can release the keys any more. */
	if (!ready && password_module_typing_active) {
		password_module_typing_finish(-ECANCELED);
	}
}

/**
 * @brief Continue the typing once no report is in flight. Handler of its work item.
 *
 * @param work Unused.
 */
static void password_module_typing_on_report_done_work(struct module_runtime_work *work)
{
	ARG_UNUSED(work);

	if (atomic_get(&password_module_typing_reports_in_flight) != 0) {
		return;
	}

	if (!password_module_typing_active) {
		password_module_erase(password_module_typing_report,
				      sizeof(password_module_typing_report));
		return;
	}

	(void)module_runtime_delayable_work_cancel(&password_module_typing_timeout_work);

	if (CONFIG_TESSERA_PASSWORD_REPORT_PAUSE_MS > 0) {
		(void)module_runtime_delayable_work_reschedule(
			&password_module_typing_pause_work,
			K_MSEC(CONFIG_TESSERA_PASSWORD_REPORT_PAUSE_MS));
	} else {
		password_module_typing_continue();
	}
}

/**
 * @brief Send the next report after the pause. Handler of the pause work item.
 *
 * @param work Unused.
 */
static void password_module_typing_on_pause_work(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);

	if (password_module_typing_active) {
		password_module_typing_continue();
	}
}

/**
 * @brief Stop the typing: a report was not sent in time. Handler of the timeout work item.
 *
 * @param work Unused.
 */
static void password_module_typing_on_timeout_work(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);

	if (password_module_typing_active) {
		password_module_typing_stop(-ETIMEDOUT);
	}
}

/**
 * @brief Initialise the typing: work items and registration of the keyboard.
 *
 * Called by the init function of the module, before the USB transport initialises the USB device.
 *
 * @retval 0  Success.
 * @retval <0 Error of password_keyboard_register().
 */
int password_module_typing_init(void)
{
	module_runtime_work_init(&password_module_typing_ready_work, MODULE_RUNTIME_GET(password),
				 password_module_typing_on_ready_work);
	module_runtime_work_init(&password_module_typing_report_done_work,
				 MODULE_RUNTIME_GET(password),
				 password_module_typing_on_report_done_work);
	module_runtime_delayable_work_init(&password_module_typing_pause_work,
					   MODULE_RUNTIME_GET(password),
					   password_module_typing_on_pause_work);
	module_runtime_delayable_work_init(&password_module_typing_timeout_work,
					   MODULE_RUNTIME_GET(password),
					   password_module_typing_on_timeout_work);

	return password_keyboard_register(&password_module_typing_keyboard_callbacks);
}

/**
 * @brief React to the application state: stop the typing outside Run on USB power, or when the
 * application ends its typing user mode.
 *
 * @param message Application state.
 */
void password_module_typing_on_application_state(const struct application_state_message *message)
{
	const bool mode_ended = password_module_typing_application_mode && !message->typing;

	password_module_typing_usb_powered =
		(message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN) &&
		(message->run_substate == APPLICATION_RUN_SUBSTATE_USB_POWERED);
	password_module_typing_application_mode = message->typing;

	if ((!password_module_typing_usb_powered || mode_ended) && password_module_typing_active) {
		password_module_typing_stop(-ECANCELED);
	}
}

/**
 * @brief React to an application event: type the slot of an accepted password gesture.
 *
 * @param message Application event.
 */
void password_module_typing_on_application_event(const struct application_event_message *message)
{
	int result;

	if ((message->type != APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED) ||
	    !APPLICATION_GESTURE_ACTION_TYPES_PASSWORD(message->action)) {
		return;
	}

	result = password_module_typing_start(message->slot);
	if (result != 0) {
		password_module_typing_publish_outcome(message->slot, result);
	}
}
