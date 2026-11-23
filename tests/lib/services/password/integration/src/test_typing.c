/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the password keyboard service: typing a slot on a fake keyboard, from the
 * gestures that the application publishes.
 *
 * The expected reports come from the report sequencer, which its unit tests check report by report.
 * The bytes read from the secure element come from the statistics of its emulator: the area header
 * (8 bytes), the header of the slot (8 bytes) and the bytes typed.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/usb/class/hid.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/password.h>

#include "fake_password_keyboard.h"
#include "password_module.h"
#include "password_slot.h"
#include "password_test.h"
#include "password_typing.h"

/* Notification priority of the event listener of the tests, after the modules. */
#define PASSWORD_TEST_OBSERVER_PRIORITY 3

/* Bytes read before the password: the area header and the header of the slot. */
#define PASSWORD_TEST_HEADERS_READ 16U

/* Size of the first 9 characters of the test password, typed without the trusted phone. */
#define PASSWORD_TEST_PREFIX_SIZE 10U

/* Wait that shows that no message comes. */
#define PASSWORD_TEST_SILENCE K_MSEC(50)

/* Outcomes published by the service. */
K_MSGQ_DEFINE(password_test_events, sizeof(struct password_event_message), 8, 4);

/**
 * @brief Listener of password_event_channel: queue each outcome for the test.
 *
 * Runs in the context of the publisher, the queue of the module.
 *
 * @param channel password_event_channel.
 */
static void password_test_on_event(const struct zbus_channel *channel)
{
	const struct password_event_message *message = zbus_chan_const_msg(channel);

	(void)k_msgq_put(&password_test_events, message, K_NO_WAIT);
}

ZBUS_LISTENER_DEFINE(password_test_event_listener, password_test_on_event);

ZBUS_CHAN_ADD_OBS(password_event_channel, password_test_event_listener,
		  PASSWORD_TEST_OBSERVER_PRIORITY);

/**
 * @brief Publish a gesture outcome, as the application does.
 *
 * @param type Accepted or refused.
 * @param action Action of the gesture.
 * @param slot Slot of a password action.
 */
static void password_test_publish_gesture(enum application_event_type type,
					  enum application_gesture_action action, uint8_t slot)
{
	const struct application_event_message message = {
		.type = type,
		.action = action,
		.slot = slot,
	};

	zassert_ok(zbus_chan_pub(&application_event_channel, &message, K_MSEC(100)));
}

/**
 * @brief Publish an accepted password gesture on a slot.
 *
 * @param slot Slot.
 */
static void password_test_type(uint8_t slot)
{
	password_test_publish_gesture(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
				      APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0, slot);
}

/**
 * @brief Wait for the next outcome and check it.
 *
 * @param slot Slot expected.
 * @param result Result expected: 0 for a password typed.
 */
static void password_test_expect_outcome(uint8_t slot, int result)
{
	struct password_event_message event;

	zassert_ok(k_msgq_get(&password_test_events, &event, PASSWORD_TEST_TIMEOUT), "no outcome");
	zassert_equal(event.slot, slot);
	zassert_equal(event.result, result);
	zassert_equal(event.type,
		      (result == 0) ? PASSWORD_EVENT_TYPE_TYPED : PASSWORD_EVENT_TYPE_NOT_TYPED);
}

/**
 * @brief Check that no outcome comes.
 */
static void password_test_expect_no_outcome(void)
{
	struct password_event_message event;

	zassert_equal(k_msgq_get(&password_test_events, &event, PASSWORD_TEST_SILENCE), -EAGAIN);
}

/**
 * @brief Wait until the keyboard readiness and the typable slots of the state have values.
 *
 * @param keyboard_ready Readiness expected.
 * @param typable_slots Typable slots expected.
 */
static void password_test_wait_for_state(bool keyboard_ready, uint8_t typable_slots)
{
	struct password_state_message state = {0};

	for (int elapsed = 0; elapsed < PASSWORD_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		state = password_test_read_state();
		if ((state.keyboard_ready == keyboard_ready) &&
		    (state.typable_slots == typable_slots)) {
			return;
		}
		k_sleep(K_MSEC(1));
	}

	zassert_unreachable("state: keyboard %d, typable slots 0x%02x", state.keyboard_ready,
			    state.typable_slots);
}

/**
 * @brief Wait until the keyboard holds a number of reports.
 *
 * @param count Number of reports.
 */
static void password_test_wait_for_reports(size_t count)
{
	for (int elapsed = 0; elapsed < PASSWORD_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		if (fake_password_keyboard_report_count() >= count) {
			return;
		}
		k_sleep(K_MSEC(1));
	}

	zassert_unreachable("%zu reports instead of %zu", fake_password_keyboard_report_count(),
			    count);
}

/**
 * @brief Check the reports of the keyboard against the reports that type a text.
 *
 * @param layout Keyboard layout.
 * @param text Text.
 * @param size Size of the text in bytes.
 * @param enter Enter after the text.
 * @param caps_lock Caps Lock on at the host.
 */
static void password_test_assert_reports(enum password_layout layout, const uint8_t *text,
					 size_t size, bool enter, bool caps_lock)
{
	struct password_typing typing;
	uint8_t expected[PASSWORD_TYPING_REPORT_SIZE];
	size_t index = 0U;

	zassert_ok(password_typing_start(&typing, layout, text, size, enter));
	while (password_typing_next(&typing, caps_lock, expected) == 0) {
		zassert_true(index < fake_password_keyboard_report_count(), "report %zu missing",
			     index);
		zassert_mem_equal(fake_password_keyboard_report(index), expected, sizeof(expected),
				  "report %zu", index);
		index++;
	}
	zassert_equal(fake_password_keyboard_report_count(), index, "more reports than expected");
}

/**
 * @brief Check that the last report releases every key.
 */
static void password_test_assert_last_report_releases_every_key(void)
{
	static const uint8_t release[PASSWORD_TYPING_REPORT_SIZE] = {0};
	const size_t count = fake_password_keyboard_report_count();

	zassert_true(count > 0U);
	zassert_mem_equal(fake_password_keyboard_report(count - 1U), release, sizeof(release));
}

/**
 * @brief Before each test: a new paired secure element, the keyboard configured by the host, no
 * trusted phone, Caps Lock off, no outcome queued.
 *
 * @param fixture Unused.
 */
static void password_test_before_typing(void *fixture)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	password_test_before(fixture);

	/* The state follows the new secure element. */
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	password_module_set_trusted_phone(false);
	fake_password_keyboard_reset();
	fake_password_keyboard_set_leds(0U);
	fake_password_keyboard_set_ready(true);
	password_test_wait_for_state(true, 0U);
	k_msgq_purge(&password_test_events);
}

ZTEST_SUITE(password_typing_service, NULL, password_test_setup, password_test_before_typing, NULL,
	    NULL);

/** @verifies FR-15 */
ZTEST(password_typing_service, test_without_the_trusted_phone_only_the_prefix_is_read_and_typed)
{
	unsigned int read_bytes;

	password_test_write(0U);
	read_bytes = password_test_read_bytes();

	password_test_type(0U);
	password_test_expect_outcome(0U, 0);

	/* The first 9 characters, without Enter: the 3 others never left the secure element. */
	password_test_assert_reports(PASSWORD_LAYOUT_SPANISH_SPAIN, password_test_password,
				     PASSWORD_TEST_PREFIX_SIZE, false, false);
	zassert_equal(password_test_read_bytes() - read_bytes,
		      PASSWORD_TEST_HEADERS_READ + PASSWORD_TEST_PREFIX_SIZE);
	zassert_false(password_test_read_state().typing);
}

/** @verifies FR-15 */
ZTEST(password_typing_service, test_with_the_trusted_phone_the_password_and_enter_are_typed)
{
	unsigned int read_bytes;

	password_test_write(2U);
	password_module_set_trusted_phone(true);
	password_test_wait_for_state(true, BIT(2));
	read_bytes = password_test_read_bytes();

	password_test_type(2U);
	password_test_expect_outcome(2U, 0);

	password_test_assert_reports(PASSWORD_LAYOUT_SPANISH_SPAIN, password_test_password,
				     sizeof(password_test_password), true, false);
	zassert_equal(password_test_read_bytes() - read_bytes,
		      PASSWORD_TEST_HEADERS_READ + sizeof(password_test_password));
}

/** @verifies FR-15 */
ZTEST(password_typing_service, test_a_slot_that_leaves_out_nothing_needs_the_trusted_phone)
{
	unsigned int read_bytes;

	zassert_ok(password_write(1U, (const uint8_t *)"abc", 3U,
				  (struct password_slot_settings){.omitted_count = 0U}, NULL,
				  PASSWORD_TEST_TIMEOUT));
	password_test_write(3U);
	password_test_wait_for_state(true, BIT(3));
	zassert_equal(password_test_read_state().stored_slots, BIT(1) | BIT(3));

	/* Refused after its header: no byte of the password is read. */
	read_bytes = password_test_read_bytes();
	password_test_type(1U);
	password_test_expect_outcome(1U, -EACCES);
	zassert_equal(fake_password_keyboard_report_count(), 0U);
	zassert_equal(password_test_read_bytes() - read_bytes, PASSWORD_TEST_HEADERS_READ);

	password_module_set_trusted_phone(true);
	password_test_wait_for_state(true, BIT(1) | BIT(3));
	password_test_type(1U);
	password_test_expect_outcome(1U, 0);
	password_test_assert_reports(PASSWORD_LAYOUT_SPANISH_SPAIN, (const uint8_t *)"abc", 3U,
				     false, false);
}

/** @verifies FR-15 */
ZTEST(password_typing_service, test_caps_lock_at_the_host_is_compensated)
{
	password_test_write(0U);
	fake_password_keyboard_set_leds(HID_KBD_LED_CAPS_LOCK);

	password_test_type(0U);
	password_test_expect_outcome(0U, 0);
	password_test_assert_reports(PASSWORD_LAYOUT_SPANISH_SPAIN, password_test_password,
				     PASSWORD_TEST_PREFIX_SIZE, false, true);
}

ZTEST(password_typing_service, test_gestures_that_cannot_type)
{
	unsigned int commands;

	password_test_write(0U);

	/* An empty slot, and a slot that does not exist. */
	password_test_type(3U);
	password_test_expect_outcome(3U, -ENOENT);
	password_test_type(PASSWORD_SLOT_COUNT);
	password_test_expect_outcome(PASSWORD_SLOT_COUNT, -EINVAL);

	/* A keyboard that the host has not configured: the secure element is not read. */
	fake_password_keyboard_set_ready(false);
	password_test_wait_for_state(false, BIT(0));
	commands = password_test_commands();
	password_test_type(0U);
	password_test_expect_outcome(0U, -ENOTCONN);
	zassert_equal(password_test_commands(), commands);
	fake_password_keyboard_set_ready(true);
	password_test_wait_for_state(true, BIT(0));

	/* Not in Run on USB power. */
	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_BATTERY);
	password_test_type(0U);
	password_test_expect_outcome(0U, -ECANCELED);

	/* Gestures that are not an accepted password gesture. */
	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_USB_POWERED);
	password_test_publish_gesture(APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
				      APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_1, 0U);
	password_test_publish_gesture(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
				      APPLICATION_GESTURE_ACTION_CONFIRM, 0U);
	password_test_expect_no_outcome();
	zassert_equal(fake_password_keyboard_report_count(), 0U);

	/* Another password action types too: the slot is in the message. */
	password_test_publish_gesture(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
				      APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_1, 0U);
	password_test_expect_outcome(0U, 0);
}

ZTEST(password_typing_service, test_a_gesture_while_typing_is_refused)
{
	password_test_write(0U);
	fake_password_keyboard_hold(true);

	password_test_type(0U);
	password_test_wait_for_reports(1U);
	zassert_true(password_test_read_state().typing);

	password_test_type(2U);
	password_test_expect_outcome(2U, -EBUSY);

	/* The host polls again: the first typing goes on to its end. */
	fake_password_keyboard_hold(false);
	(void)fake_password_keyboard_send_held();
	password_test_expect_outcome(0U, 0);
	password_test_assert_reports(PASSWORD_LAYOUT_SPANISH_SPAIN, password_test_password,
				     PASSWORD_TEST_PREFIX_SIZE, false, false);
}

ZTEST(password_typing_service, test_the_host_releases_the_keyboard_while_typing)
{
	password_test_write(0U);
	fake_password_keyboard_hold(true);

	password_test_type(0U);
	password_test_wait_for_reports(1U);

	/* No report can release the key: the interface is gone. */
	fake_password_keyboard_set_ready(false);
	password_test_expect_outcome(0U, -ECANCELED);
	zassert_equal(fake_password_keyboard_report_count(), 1U);
	zassert_false(password_test_read_state().typing);

	/* The stack cancels the report in flight; a new typing then starts. */
	(void)fake_password_keyboard_send_held();
	fake_password_keyboard_hold(false);
	fake_password_keyboard_set_ready(true);
	password_test_wait_for_state(true, BIT(0));
	password_test_type(0U);
	password_test_expect_outcome(0U, 0);
}

ZTEST(password_typing_service, test_leaving_usb_power_stops_the_typing_and_releases_the_keys)
{
	password_test_write(0U);
	fake_password_keyboard_hold(true);

	password_test_type(0U);
	password_test_wait_for_reports(1U);

	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_BATTERY);
	password_test_expect_outcome(0U, -ECANCELED);
	zassert_equal(fake_password_keyboard_report_count(), 2U);
	password_test_assert_last_report_releases_every_key();

	(void)fake_password_keyboard_send_held();
	fake_password_keyboard_hold(false);
	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_USB_POWERED);
	password_test_type(0U);
	password_test_expect_outcome(0U, 0);
}

ZTEST(password_typing_service, test_a_report_not_sent_in_time_stops_the_typing)
{
	password_test_write(0U);
	fake_password_keyboard_hold(true);

	/* A suspended bus: the report stays in flight. */
	password_test_type(0U);
	password_test_expect_outcome(0U, -ETIMEDOUT);
	zassert_equal(fake_password_keyboard_report_count(), 2U);
	password_test_assert_last_report_releases_every_key();

	/* Its reports still hold their buffer: no new typing until they are sent. */
	password_test_type(0U);
	password_test_expect_outcome(0U, -EBUSY);

	(void)fake_password_keyboard_send_held();
	fake_password_keyboard_hold(false);
	password_test_type(0U);
	password_test_expect_outcome(0U, 0);
}

ZTEST(password_typing_service, test_a_damaged_record_is_not_typed)
{
	/* 12 characters in 5 bytes. */
	static const uint8_t damaged[PASSWORD_SLOT_RECORD_HEADER_SIZE] = {
		0x01, 0x05, 0x0c, 0x01, 0x04, 0x00, 0x00, 0x00,
	};

	zassert_ok(stsafe_a120_emulator_write_zone(
		password_test_emulator, PASSWORD_TEST_DEVICE_ZONE, PASSWORD_SLOT_RECORD_OFFSET(3U),
		damaged, sizeof(damaged)));
	password_test_type(3U);
	password_test_expect_outcome(3U, -EBADMSG);
	zassert_false(password_test_read_state().healthy);
	zassert_equal(fake_password_keyboard_report_count(), 0U);
}

ZTEST(password_typing_service, test_an_unpaired_unit_does_not_type)
{
	password_test_new_secure_element(false);

	password_test_type(0U);
	password_test_expect_outcome(0U, -EPERM);
	zassert_equal(fake_password_keyboard_report_count(), 0U);
}

ZTEST(password_typing_service, test_a_report_that_the_keyboard_refuses_stops_the_typing)
{
	password_test_write(0U);

	/* The interface stops between its callback and the report. */
	fake_password_keyboard_fail_sends(-EACCES);
	password_test_type(0U);
	password_test_expect_outcome(0U, -ECANCELED);

	/* Another error of the USB stack. */
	fake_password_keyboard_fail_sends(-ENOMEM);
	password_test_type(0U);
	password_test_expect_outcome(0U, -EIO);
	zassert_equal(fake_password_keyboard_report_count(), 0U);

	/* The release of a stopped typing cannot be queued either: the stop still ends it. */
	fake_password_keyboard_fail_sends(0);
	fake_password_keyboard_hold(true);
	password_test_type(0U);
	password_test_wait_for_reports(1U);
	fake_password_keyboard_fail_sends(-ENOMEM);
	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_BATTERY);
	password_test_expect_outcome(0U, -ECANCELED);
	zassert_equal(fake_password_keyboard_report_count(), 1U);
	(void)fake_password_keyboard_send_held();
}

ZTEST(password_typing_service, test_damaged_password_bytes_are_not_typed)
{
	static const uint8_t damaged = 0xffU;

	/* A valid header, but the bytes typed are not UTF-8 any more. */
	password_test_write(0U);
	zassert_ok(stsafe_a120_emulator_write_zone(
		password_test_emulator, PASSWORD_TEST_DEVICE_ZONE,
		PASSWORD_SLOT_PASSWORD_OFFSET(0U) + 1U, &damaged, 1U));
	password_test_type(0U);
	password_test_expect_outcome(0U, -EBADMSG);
	zassert_false(password_test_read_state().healthy);
	zassert_equal(fake_password_keyboard_report_count(), 0U);
}

/**
 * @brief Publish Run on USB power with a typing user mode, as the application does.
 *
 * @param typing Typing user mode.
 */
static void password_test_publish_typing_mode(bool typing)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN,
		.run_substate = APPLICATION_RUN_SUBSTATE_USB_POWERED,
		.typing = typing,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

ZTEST(password_typing_service, test_the_end_of_the_typing_mode_stops_the_typing)
{
	password_test_write(0U);
	fake_password_keyboard_hold(true);

	/* The application accepts the gesture, then enters its typing user mode. */
	password_test_type(0U);
	password_test_publish_typing_mode(true);
	password_test_wait_for_reports(1U);

	/* The application ends the mode, for example on a suspended bus. */
	password_test_publish_typing_mode(false);
	password_test_expect_outcome(0U, -ECANCELED);
	zassert_equal(fake_password_keyboard_report_count(), 2U);
	password_test_assert_last_report_releases_every_key();
	(void)fake_password_keyboard_send_held();
}
