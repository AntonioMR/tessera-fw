/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration test of the erase of the user data: the whole application, with its main() and its
 * supervisor, on the emulators of the NFC tag and of the secure element. A thread of the test
 * plays the host and the user.
 *
 * First start: the test writes user data in every service, asks for the erase as the USB transport
 * does, and presses BOOT. When the application publishes the completed step, it checks the raw
 * content of the devices and of the flash, and saves the content of the emulators. The application
 * then restarts the device: native_sim starts the process again on the same flash file. Second
 * start: the unit is in its factory default state, and nothing is erased again.
 *
 * The console harness checks the lines of the test in order. A failure ends the process. The
 * requirements (REG-08, REG-05, FR-03) are tagged in the Ztest suites of each service: this test
 * is not one.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <posix_board_if.h>

#include <tessera/application.h>
#include <tessera/fault.h>
#include <tessera/test/emulator_storage.h>
#include <tessera/usb_transport.h>
#include <tessera/user_data_erase.h>

#include "user_data.h"

/** Priority of the thread of the test: below every module. */
#define TEST_THREAD_PRIORITY 14

/** Stack of the thread of the test: the cryptography of the services runs on it. */
#define TEST_THREAD_STACK_SIZE 8192

/** Notification priority of the listener of the test. */
#define TEST_OBSERVER_PRIORITY 0

/** Longest wait to publish or read a channel. */
#define TEST_CHANNEL_TIMEOUT K_MSEC(100)

/** Longest wait for Run and for a confirmation. */
#define TEST_STATE_TIMEOUT K_SECONDS(10)

/** Longest wait for the end of the erase. */
#define TEST_ERASE_TIMEOUT K_SECONDS(60)

/** Time for the restart after the completed step, and after Run to see that no erase starts. */
#define TEST_RESTART_TIME K_SECONDS(10)

/** Time for the services to handle Run. */
#define TEST_SETTLE_TIME K_MSEC(500)

/** Steps of an erase, in order. */
static const uint8_t test_expected_steps[] = {
	USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_STEP_SERVICES,  USER_DATA_ERASE_STEP_STORAGE,
	USER_DATA_ERASE_STEP_END,   USER_DATA_ERASE_STEP_COMPLETED,
};

/** Steps published since the start-up, in order. */
static uint8_t test_steps[2U * ARRAY_SIZE(test_expected_steps)];

/** Number of steps published. */
static size_t test_step_count;

/** Failed parts published last. */
static uint8_t test_failed_parts;

/** The application entered Run. */
static K_SEM_DEFINE(test_run_semaphore, 0, 1);

/** The erase waits for its confirmation. */
static K_SEM_DEFINE(test_confirmation_semaphore, 0, 1);

/** The erase is completed. */
static K_SEM_DEFINE(test_completed_semaphore, 0, 1);

/**
 * @brief Listener of the application state: keep the steps of the erase.
 *
 * @param channel Channel of the application state.
 */
static void test_on_application_state(const struct zbus_channel *channel)
{
	const struct application_state_message *message = zbus_chan_const_msg(channel);
	const uint8_t step = message->user_data_erase_step;

	test_failed_parts = message->user_data_erase_failed_parts;

	if (message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN) {
		k_sem_give(&test_run_semaphore);
	}
	if (message->confirmation_request == APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE) {
		k_sem_give(&test_confirmation_semaphore);
	}

	if ((step != USER_DATA_ERASE_STEP_NONE) && (test_step_count < ARRAY_SIZE(test_steps)) &&
	    ((test_step_count == 0U) || (test_steps[test_step_count - 1U] != step))) {
		test_steps[test_step_count] = step;
		test_step_count++;
	}
	if (step == USER_DATA_ERASE_STEP_COMPLETED) {
		k_sem_give(&test_completed_semaphore);
	}
}

ZBUS_LISTENER_DEFINE(test_application_state_listener, test_on_application_state);

ZBUS_CHAN_ADD_OBS(application_state_channel, test_application_state_listener,
		  TEST_OBSERVER_PRIORITY);

/**
 * @brief Tell whether the device restarted by software: the second start of the test.
 *
 * The fault service has read the reset cause, and cleared it.
 *
 * @retval true  Second start.
 * @retval false First start.
 */
static bool test_restarted(void)
{
	struct fault_status status;

	fault_status_get(&status);

	return (status.reset_cause & RESET_SOFTWARE) != 0U;
}

/**
 * @brief Before main(): empty the flash at the first start, which an earlier run may have left,
 * and give the emulators their content back at the second one.
 *
 * After the test pairing of the secure element, which has the same level and a lower priority
 * number.
 *
 * @retval 0 Always: a failure ends the process.
 */
static int test_prepare_devices(void)
{
	const struct flash_area *area;

	if (test_restarted()) {
		test_require("content of the emulators", emulator_storage_restore() == 0);
		return 0;
	}

	test_require("erase of the content of the emulators", emulator_storage_erase() == 0);
	test_require("settings partition",
		     flash_area_open(PARTITION_ID(storage_partition), &area) == 0);
	test_require("erase of the settings partition",
		     flash_area_erase(area, 0, area->fa_size) == 0);
	flash_area_close(area);

	return 0;
}

SYS_INIT(test_prepare_devices, APPLICATION, 99);

/**
 * @brief Ask for the erase of the user data as the USB transport does, and confirm it with BOOT.
 *
 * The access window, which the management interface asks for before, is its own check.
 */
static void test_request_erase(void)
{
	struct usb_transport_state_message message;

	test_require("state of the USB transport",
		     zbus_chan_read(&usb_transport_state_channel, &message, TEST_CHANNEL_TIMEOUT) ==
			     0);
	message.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE;
	test_require("request of the erase", zbus_chan_pub(&usb_transport_state_channel, &message,
							   TEST_CHANNEL_TIMEOUT) == 0);

	test_require("wait for the confirmation",
		     k_sem_take(&test_confirmation_semaphore, TEST_STATE_TIMEOUT) == 0);
	test_require("nothing erased without the confirmation", test_step_count == 0U);
	user_data_press_boot();
}

/**
 * @brief First start: write the user data, erase them, check, and let the application restart.
 */
static void test_first_start(void)
{
	user_data_provision();
	user_data_write();
	printk("Test: user data written\n");

	test_request_erase();
	test_require("end of the erase",
		     k_sem_take(&test_completed_semaphore, TEST_ERASE_TIMEOUT) == 0);

	test_require("every part erased", test_failed_parts == 0U);
	test_require("steps of the erase", test_step_count == ARRAY_SIZE(test_expected_steps));
	ARRAY_FOR_EACH(test_expected_steps, index) {
		test_require("order of the steps", test_steps[index] == test_expected_steps[index]);
	}
	user_data_check_erased();

	test_require("save of the emulators", emulator_storage_save() == 0);
	printk("Test: user data erased, restart\n");

	k_sleep(TEST_RESTART_TIME);
	test_require("restart after the erase", false);
}

/**
 * @brief Second start: the unit is as new, and no erase starts.
 */
static void test_second_start(void)
{
	user_data_check_factory_state();

	k_sleep(TEST_RESTART_TIME);
	test_require("no other erase", test_step_count == 0U);

	printk("Test: factory default state after the restart\n");
	posix_exit(0);
}

/**
 * @brief Thread of the test: the host and the user.
 *
 * @param argument1 Unused.
 * @param argument2 Unused.
 * @param argument3 Unused.
 */
static void test_thread(void *argument1, void *argument2, void *argument3)
{
	ARG_UNUSED(argument1);
	ARG_UNUSED(argument2);
	ARG_UNUSED(argument3);

	test_require("Run", k_sem_take(&test_run_semaphore, TEST_STATE_TIMEOUT) == 0);
	k_sleep(TEST_SETTLE_TIME);

	if (test_restarted()) {
		test_second_start();
	} else {
		test_first_start();
	}
}

K_THREAD_DEFINE(test_thread_id, TEST_THREAD_STACK_SIZE, test_thread, NULL, NULL, NULL,
		TEST_THREAD_PRIORITY, 0, 0);
