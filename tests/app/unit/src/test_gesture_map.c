/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the application: gesture map.
 *
 * The expected actions are written out here from the gesture map of the specification, one row
 * per gesture with the action on USB power and on battery, so that the tables of the map are
 * checked against an independent copy.
 */

#include <stdbool.h>
#include <stddef.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/input_service.h>
#include <tessera/power.h>

#include "application_gesture_map.h"

#define TEST_NONE        APPLICATION_GESTURE_ACTION_NONE
#define TEST_CONFIRM     APPLICATION_GESTURE_ACTION_CONFIRM
#define TEST_REJECT      APPLICATION_GESTURE_ACTION_REJECT
#define TEST_ADVERTISING APPLICATION_GESTURE_ACTION_BLE_ADVERTISING_TOGGLE
#define TEST_SCANNING    APPLICATION_GESTURE_ACTION_BLE_SCANNING_TOGGLE
#define TEST_BOOTLOADER  APPLICATION_GESTURE_ACTION_BOOTLOADER
#define TEST_DEEP_SLEEP  APPLICATION_GESTURE_ACTION_DEEP_SLEEP
#define TEST_SLOT_0      APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0
#define TEST_SLOT_1      APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_1
#define TEST_SLOT_2      APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_2
#define TEST_SLOT_3      APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_3

/** Expected actions of a gesture on USB power and on battery. */
struct test_row {
	enum input_service_gesture gesture;
	enum application_gesture_action usb_power;
	enum application_gesture_action battery;
};

/** Expected actions of the gestures of one button of a board. */
struct test_table {
	const char *name;
	size_t button_count;
	enum input_service_button button;
	const struct test_row *rows;
};

/* Run, no confirmation pending: confirm and reject have nothing to act on. */

static const struct test_row test_one_button_boot_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_DEEP_SLEEP},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_ADVERTISING, TEST_ADVERTISING},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_BOOTLOADER, TEST_NONE},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_SLOT_0, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_SLOT_1, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_SCANNING, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_NONE, TEST_NONE},
};

static const struct test_row test_two_buttons_boot_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_ADVERTISING, TEST_ADVERTISING},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_BOOTLOADER, TEST_NONE},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_SLOT_0, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_SLOT_1, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_SCANNING, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_NONE, TEST_NONE},
};

static const struct test_row test_two_buttons_user_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_NONE, TEST_DEEP_SLEEP},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_SLOT_2, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_SLOT_3, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_NONE, TEST_NONE},
};

/* Run, confirmation pending: confirm, reject, and the extra-long press keeps its action. */

static const struct test_row test_one_button_boot_pending_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_CONFIRM, TEST_CONFIRM},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_BOOTLOADER, TEST_NONE},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_REJECT, TEST_REJECT},
};

static const struct test_row test_two_buttons_boot_pending_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_CONFIRM, TEST_CONFIRM},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_BOOTLOADER, TEST_NONE},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_REJECT, TEST_REJECT},
};

static const struct test_row test_two_buttons_user_pending_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_CONFIRM, TEST_CONFIRM},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_NONE, TEST_DEEP_SLEEP},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_REJECT, TEST_REJECT},
};

/* Error: only the bootloader and deep sleep. */

static const struct test_row test_one_button_boot_error_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_DEEP_SLEEP},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_BOOTLOADER, TEST_NONE},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_NONE, TEST_NONE},
};

static const struct test_row test_two_buttons_boot_error_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_BOOTLOADER, TEST_NONE},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_NONE, TEST_NONE},
};

static const struct test_row test_two_buttons_user_error_rows[INPUT_SERVICE_GESTURE_COUNT] = {
	{INPUT_SERVICE_GESTURE_SHORT_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_DOUBLE_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, TEST_NONE, TEST_DEEP_SLEEP},
	{INPUT_SERVICE_GESTURE_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SECOND_PASSWORD, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS, TEST_NONE, TEST_NONE},
	{INPUT_SERVICE_GESTURE_MULTIPLE_PRESS, TEST_NONE, TEST_NONE},
};

/**
 * @brief Context of a gesture in Run, without user mode.
 *
 * @param button_count Number of buttons of the board.
 * @param power_source Power source.
 *
 * @return Context.
 */
static struct application_gesture_map_context test_run_context(size_t button_count,
							       enum power_source power_source)
{
	return (struct application_gesture_map_context){
		.button_count = button_count,
		.power_source = power_source,
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN,
		.confirmation_pending = false,
		.typing = false,
	};
}

/**
 * @brief Check the action of every gesture of a button, on USB power and on battery.
 *
 * @param table Expected actions, one row per gesture.
 * @param base Context of the check; its power source is replaced.
 */
static void test_check_table(const struct test_table *table,
			     const struct application_gesture_map_context *base)
{
	for (size_t index = 0; index < INPUT_SERVICE_GESTURE_COUNT; index++) {
		const struct test_row *row = &table->rows[index];
		struct application_gesture_map_context context = *base;
		enum application_gesture_action action;

		zassert_equal(row->gesture, (enum input_service_gesture)index,
			      "%s: row %zu out of order", table->name, index);

		context.button_count = table->button_count;
		context.power_source = POWER_SOURCE_USB;
		action = application_gesture_map(table->button, row->gesture, &context);
		zassert_equal(action, row->usb_power,
			      "%s, gesture %d, USB power: action %d, expected %d", table->name,
			      row->gesture, action, row->usb_power);

		context.power_source = POWER_SOURCE_BATTERY;
		action = application_gesture_map(table->button, row->gesture, &context);
		zassert_equal(action, row->battery,
			      "%s, gesture %d, battery: action %d, expected %d", table->name,
			      row->gesture, action, row->battery);
	}
}

/**
 * @brief Check that every gesture of every button is ignored in a context.
 *
 * @param base Context of the check; its button count and power source are replaced.
 * @param description Description of the context, for the failure message.
 */
static void test_check_all_ignored(const struct application_gesture_map_context *base,
				   const char *description)
{
	for (size_t button_count = 1U; button_count <= 2U; button_count++) {
		for (int button = 0; button < (int)INPUT_SERVICE_BUTTON_COUNT; button++) {
			for (int gesture = 0; gesture < (int)INPUT_SERVICE_GESTURE_COUNT;
			     gesture++) {
				struct application_gesture_map_context context = *base;

				context.button_count = button_count;
				context.power_source = POWER_SOURCE_USB;
				zassert_equal(
					application_gesture_map((enum input_service_button)button,
								(enum input_service_gesture)gesture,
								&context),
					TEST_NONE, "%s: button %d, gesture %d acts on USB",
					description, button, gesture);

				context.power_source = POWER_SOURCE_BATTERY;
				zassert_equal(
					application_gesture_map((enum input_service_button)button,
								(enum input_service_gesture)gesture,
								&context),
					TEST_NONE, "%s: button %d, gesture %d acts on battery",
					description, button, gesture);
			}
		}
	}
}

ZTEST_SUITE(application_gesture_map, NULL, NULL, NULL, NULL, NULL);

/** @verifies SW-10, FR-09 */
ZTEST(application_gesture_map, test_gestures_of_a_board_with_one_button)
{
	const struct test_table table = {"one button, BOOT", 1U, INPUT_SERVICE_BUTTON_BOOT,
					 test_one_button_boot_rows};
	const struct application_gesture_map_context context =
		test_run_context(1U, POWER_SOURCE_USB);

	test_check_table(&table, &context);
}

/** @verifies SW-10, FR-09 */
ZTEST(application_gesture_map, test_gestures_of_a_board_with_two_buttons)
{
	const struct test_table tables[] = {
		{"two buttons, BOOT", 2U, INPUT_SERVICE_BUTTON_BOOT, test_two_buttons_boot_rows},
		{"two buttons, USER", 2U, INPUT_SERVICE_BUTTON_USER, test_two_buttons_user_rows},
	};
	const struct application_gesture_map_context context =
		test_run_context(2U, POWER_SOURCE_USB);

	for (size_t index = 0; index < ARRAY_SIZE(tables); index++) {
		test_check_table(&tables[index], &context);
	}
}

ZTEST(application_gesture_map, test_pending_confirmation_leaves_confirm_reject_and_extra_long)
{
	const struct test_table tables[] = {
		{"pending, one button, BOOT", 1U, INPUT_SERVICE_BUTTON_BOOT,
		 test_one_button_boot_pending_rows},
		{"pending, two buttons, BOOT", 2U, INPUT_SERVICE_BUTTON_BOOT,
		 test_two_buttons_boot_pending_rows},
		{"pending, two buttons, USER", 2U, INPUT_SERVICE_BUTTON_USER,
		 test_two_buttons_user_pending_rows},
	};
	struct application_gesture_map_context context = test_run_context(1U, POWER_SOURCE_USB);

	context.confirmation_pending = true;
	for (size_t index = 0; index < ARRAY_SIZE(tables); index++) {
		test_check_table(&tables[index], &context);
	}
}

/** @verifies FR-09 */
ZTEST(application_gesture_map, test_error_leaves_bootloader_and_deep_sleep_only)
{
	const struct test_table tables[] = {
		{"Error, one button, BOOT", 1U, INPUT_SERVICE_BUTTON_BOOT,
		 test_one_button_boot_error_rows},
		{"Error, two buttons, BOOT", 2U, INPUT_SERVICE_BUTTON_BOOT,
		 test_two_buttons_boot_error_rows},
		{"Error, two buttons, USER", 2U, INPUT_SERVICE_BUTTON_USER,
		 test_two_buttons_user_error_rows},
	};
	struct application_gesture_map_context context = test_run_context(1U, POWER_SOURCE_USB);

	context.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERROR;
	for (size_t index = 0; index < ARRAY_SIZE(tables); index++) {
		test_check_table(&tables[index], &context);
	}
}

ZTEST(application_gesture_map, test_typing_ignores_every_gesture)
{
	struct application_gesture_map_context context = test_run_context(1U, POWER_SOURCE_USB);

	context.typing = true;
	test_check_all_ignored(&context, "typing");

	context.confirmation_pending = true;
	test_check_all_ignored(&context, "typing, confirmation pending");
}

ZTEST(application_gesture_map, test_states_other_than_run_and_error_ignore_every_gesture)
{
	static const enum application_lifecycle_state states[] = {
		APPLICATION_LIFECYCLE_STATE_INIT,
		APPLICATION_LIFECYCLE_STATE_REVERT,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
		APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
		APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
	};
	struct application_gesture_map_context context = test_run_context(1U, POWER_SOURCE_USB);

	for (size_t index = 0; index < ARRAY_SIZE(states); index++) {
		context.lifecycle_state = states[index];
		test_check_all_ignored(&context, "transient or Init state");
	}
}

ZTEST(application_gesture_map, test_user_button_of_a_board_with_one_button_is_ignored)
{
	const struct application_gesture_map_context context =
		test_run_context(1U, POWER_SOURCE_USB);

	for (int gesture = 0; gesture < (int)INPUT_SERVICE_GESTURE_COUNT; gesture++) {
		zassert_equal(application_gesture_map(INPUT_SERVICE_BUTTON_USER,
						      (enum input_service_gesture)gesture,
						      &context),
			      TEST_NONE, "gesture %d of USER acts", gesture);
	}
}

ZTEST(application_gesture_map, test_values_out_of_range_are_ignored)
{
	const struct application_gesture_map_context context =
		test_run_context(2U, POWER_SOURCE_USB);

	zassert_equal(application_gesture_map(INPUT_SERVICE_BUTTON_COUNT,
					      INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS, &context),
		      TEST_NONE);
	zassert_equal(application_gesture_map(INPUT_SERVICE_BUTTON_BOOT,
					      INPUT_SERVICE_GESTURE_COUNT, &context),
		      TEST_NONE);
}
