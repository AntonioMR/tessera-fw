/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration test of the erase of the user data: the whole application, with its main() and its
 * supervisor, on the emulators of the NFC tag and of the secure element. A thread of the test
 * plays the host and the user.
 *
 * The test goes through rounds (test_rounds). In each one it writes user data in every service,
 * asks for the erase as the USB transport does, and presses BOOT. The first round lets the erase
 * end. The others cut the power at a point of it: the content of the emulators is saved, and
 * native_sim starts the process again on the same flash file, without the RAM. The start-up after
 * the cut must complete the erase before Run. In the last round the NFC tag does not answer: the
 * rest is erased, and no start-up erases again.
 *
 * At the end of each erase the test compares the raw content of the devices and of the flash with
 * the one before the first user data. The application then restarts the device by itself, and the
 * unit must be in its factory default state, with one erase in the security event log and no other
 * erase. The next round starts from there. The flash keeps the progress of the test.
 *
 * The console harness checks the lines of the test in order. A failure ends the process. The
 * requirements (REG-08, REG-05, FR-03) are tagged in the Ztest suites of each service: this test
 * is not one.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/hwinfo.h>
#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <posix_board_if.h>

#include <tessera/application.h>
#include <tessera/fault.h>
#include <tessera/settings_service.h>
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

/** Priority of the thread that cuts the power: above every module. */
#define TEST_CUT_THREAD_PRIORITY K_HIGHEST_THREAD_PRIO

/** Stack of the thread that cuts the power. */
#define TEST_CUT_THREAD_STACK_SIZE 4096

/** Content of the page whose erase the power loss interrupts: neither erased nor valid. */
#define TEST_DAMAGED_BYTE 0x5a

/** Bytes of the damaged page written at a time. */
#define TEST_DAMAGE_CHUNK_SIZE 256U

/** Page of the settings partition. */
#define TEST_PAGE_SIZE DT_PROP(DT_CHOSEN(zephyr_flash), erase_block_size)

/** Point of the erase where the power is cut. */
enum test_cut {
	/** No cut: the erase ends. */
	TEST_CUT_NONE,
	/** A time after the start of a step. */
	TEST_CUT_STEP,
	/** In the storage step, with half of the settings partition erased. */
	TEST_CUT_HALF_STORAGE,
	/** The settings partition is erased, and the log has not recorded the erase yet. */
	TEST_CUT_STORAGE_ERASED,
};

/** What the start-up after the cut must do. */
enum test_outcome {
	/** Complete the erase before Run. */
	TEST_OUTCOME_COMPLETED_AT_START,
	/** Nothing: the cut came before the marker, and the user data are intact. */
	TEST_OUTCOME_NOTHING_ERASED,
	/** Nothing: the erase had ended. */
	TEST_OUTCOME_ALREADY_ERASED,
};

/** Round of the test. */
struct test_round {
	/** Name, for the console. */
	const char *name;
	/** Where the power is cut. */
	enum test_cut cut;
	/** Step of TEST_CUT_STEP. */
	uint8_t step;
	/** Time from the start of the step to the cut, in milliseconds, or 0. */
	uint16_t delay_ms;
	/** What the next start-up must do. */
	enum test_outcome outcome;
	/** The cut may lose the last number of the security event log. */
	bool log_restarts;
	/** The NFC tag does not answer during the erase. */
	bool tag_silent;
};

/**
 * Rounds, in order. Without a delay the cut comes before any service knows the step. The delays
 * fall inside the work of the steps: 640 ms in the first one, where the zones of the secure element
 * are zeroed one by one, and 1440 ms in the second one.
 */
static const struct test_round test_rounds[] = {
	{.name = "no cut"},
	{
		.name = "cut before the marker",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_BEGIN,
		.outcome = TEST_OUTCOME_NOTHING_ERASED,
	},
	{
		.name = "cut in the key zones",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_BEGIN,
		.delay_ms = 300U,
	},
	{
		.name = "cut before the services",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_SERVICES,
	},
	{
		.name = "cut early in the services",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_SERVICES,
		.delay_ms = 25U,
	},
	{
		.name = "cut in the middle of the services",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_SERVICES,
		.delay_ms = 700U,
	},
	{
		.name = "cut late in the services",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_SERVICES,
		.delay_ms = 1300U,
	},
	{
		.name = "cut before the storage",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_STORAGE,
	},
	{
		.name = "cut with half of the storage erased",
		.cut = TEST_CUT_HALF_STORAGE,
		.log_restarts = true,
	},
	{
		.name = "cut before the event of the erase",
		.cut = TEST_CUT_STORAGE_ERASED,
		.log_restarts = true,
	},
	{
		.name = "cut before the removal of the marker",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_END,
	},
	{
		.name = "cut after the erase",
		.cut = TEST_CUT_STEP,
		.step = USER_DATA_ERASE_STEP_COMPLETED,
		.outcome = TEST_OUTCOME_ALREADY_ERASED,
	},
	{.name = "silent tag", .tag_silent = true},
};

/** What the test does at a start-up. */
enum test_phase {
	/** First start: provision the unit, then write the user data of the first round. */
	TEST_PHASE_PROVISION,
	/** The power was cut during the erase. */
	TEST_PHASE_AFTER_CUT,
	/** The erase left the vCard, because the NFC tag did not answer. */
	TEST_PHASE_AFTER_FAILURE,
	/** The erase ended, and the application restarted the device. */
	TEST_PHASE_AFTER_ERASE,
	/** The device restarted when the test did not expect it. */
	TEST_PHASE_UNEXPECTED,
};

/** Progress of the test, kept in the flash across the restarts. */
struct test_progress {
	/** Index of the round in test_rounds. */
	uint32_t round;
	/** What the next start-up does, enum test_phase. */
	uint32_t phase;
};

/** Progress of the test. */
static struct test_progress test_progress = {.round = 0U, .phase = TEST_PHASE_PROVISION};

/** Round in progress. The listeners cut the power where it says, once. */
static const struct test_round *test_armed_round;

/** The time to the cut starts. */
static K_SEM_DEFINE(test_cut_semaphore, 0, 1);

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

/** The application is in Run. */
static bool test_in_run;

/** The application entered Run. */
static K_SEM_DEFINE(test_run_semaphore, 0, 1);

/** The erase waits for its confirmation. */
static K_SEM_DEFINE(test_confirmation_semaphore, 0, 1);

/** The erase is completed. */
static K_SEM_DEFINE(test_completed_semaphore, 0, 1);

/**
 * @brief Keep the progress of the test across the restart.
 *
 * @param phase What the next start-up does.
 */
static void test_save_progress(enum test_phase phase)
{
	const struct flash_area *area;

	test_progress.phase = (uint32_t)phase;
	test_require("partition of the progress",
		     flash_area_open(PARTITION_ID(test_progress_partition), &area) == 0);
	test_require("erase of the progress", flash_area_erase(area, 0, area->fa_size) == 0);
	test_require("write of the progress",
		     flash_area_write(area, 0, &test_progress, sizeof(test_progress)) == 0);
	flash_area_close(area);
}

/**
 * @brief Read the progress that the test kept before the restart.
 */
static void test_load_progress(void)
{
	const struct flash_area *area;

	test_require("partition of the progress",
		     flash_area_open(PARTITION_ID(test_progress_partition), &area) == 0);
	test_require("read of the progress",
		     flash_area_read(area, 0, &test_progress, sizeof(test_progress)) == 0);
	flash_area_close(area);
	test_require("round of the progress", test_progress.round < ARRAY_SIZE(test_rounds));
}

/**
 * @brief Lose the power: start the process again with the devices and the flash as they are.
 *
 * No simulated time passes between the save and the restart.
 *
 * @param phase What the next start-up does.
 */
static void test_cut_power(enum test_phase phase)
{
	test_armed_round = NULL;
	test_save_progress(phase);
	test_require("save of the emulators", emulator_storage_save() == 0);
	sys_reboot(SYS_REBOOT_COLD);
}

/**
 * @brief Leave the settings partition as a power loss in the middle of its erase does: the first
 * half erased, the next page damaged, and the rest untouched.
 */
static void test_erase_half_storage(void)
{
	static uint8_t damage[TEST_DAMAGE_CHUNK_SIZE];
	const struct flash_area *area;
	off_t half;

	(void)memset(damage, TEST_DAMAGED_BYTE, sizeof(damage));
	test_require("settings partition",
		     flash_area_open(PARTITION_ID(storage_partition), &area) == 0);
	half = (off_t)ROUND_DOWN(area->fa_size / 2U, TEST_PAGE_SIZE);
	test_require("erase of half of the settings partition",
		     flash_area_erase(area, 0, (size_t)half + TEST_PAGE_SIZE) == 0);
	for (size_t offset = 0U; offset < TEST_PAGE_SIZE; offset += sizeof(damage)) {
		test_require("damage of a page", flash_area_write(area, half + (off_t)offset,
								  damage, sizeof(damage)) == 0);
	}
	flash_area_close(area);
}

/**
 * @brief Cut the power at the start of a step, or start the time to the cut, if the round says so.
 *
 * @param step Step that the application has just published.
 */
static void test_cut_at_step(uint8_t step)
{
	const struct test_round *round = test_armed_round;

	if (round == NULL) {
		return;
	}

	if ((round->cut == TEST_CUT_HALF_STORAGE) && (step == USER_DATA_ERASE_STEP_STORAGE)) {
		test_erase_half_storage();
		test_cut_power(TEST_PHASE_AFTER_CUT);
	}
	if ((round->cut == TEST_CUT_STEP) && (step == round->step)) {
		if (round->delay_ms == 0U) {
			test_cut_power(TEST_PHASE_AFTER_CUT);
		}
		k_sem_give(&test_cut_semaphore);
	}
}

/**
 * @brief Thread that cuts the power a time after the start of a step, whatever the modules do.
 *
 * @param argument1 Unused.
 * @param argument2 Unused.
 * @param argument3 Unused.
 */
static void test_cut_thread(void *argument1, void *argument2, void *argument3)
{
	ARG_UNUSED(argument1);
	ARG_UNUSED(argument2);
	ARG_UNUSED(argument3);

	(void)k_sem_take(&test_cut_semaphore, K_FOREVER);
	k_msleep(test_armed_round->delay_ms);
	test_require("cut inside its step",
		     test_steps[test_step_count - 1U] == test_armed_round->step);
	test_cut_power(TEST_PHASE_AFTER_CUT);
}

K_THREAD_DEFINE(test_cut_thread_id, TEST_CUT_THREAD_STACK_SIZE, test_cut_thread, NULL, NULL, NULL,
		TEST_CUT_THREAD_PRIORITY, 0, 0);

/**
 * @brief Listener of the settings service: cut the power once the storage is erased, before the
 * security event log knows, if the round says so.
 *
 * @param channel Channel of the state of the settings service.
 */
static void test_on_settings_state(const struct zbus_channel *channel)
{
	const struct settings_state_message *message = zbus_chan_const_msg(channel);

	if ((test_armed_round != NULL) && (test_armed_round->cut == TEST_CUT_STORAGE_ERASED) &&
	    (message->erase_result == USER_DATA_ERASE_RESULT_DONE)) {
		test_cut_power(TEST_PHASE_AFTER_CUT);
	}
}

ZBUS_LISTENER_DEFINE(test_settings_state_listener, test_on_settings_state);

ZBUS_CHAN_ADD_OBS(settings_state_channel, test_settings_state_listener, TEST_OBSERVER_PRIORITY);

/**
 * @brief Listener of the application state: keep the steps of the erase, and cut the power at them.
 *
 * @param channel Channel of the application state.
 */
static void test_on_application_state(const struct zbus_channel *channel)
{
	const struct application_state_message *message = zbus_chan_const_msg(channel);
	const uint8_t step = message->user_data_erase_step;

	test_failed_parts = message->user_data_erase_failed_parts;

	if ((message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN) && !test_in_run) {
		k_sem_give(&test_run_semaphore);
	}
	test_in_run = (message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN);
	if (message->confirmation_request == APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE) {
		k_sem_give(&test_confirmation_semaphore);
	}

	if ((step != USER_DATA_ERASE_STEP_NONE) && (test_step_count < ARRAY_SIZE(test_steps)) &&
	    ((test_step_count == 0U) || (test_steps[test_step_count - 1U] != step))) {
		test_steps[test_step_count] = step;
		test_step_count++;
		test_cut_at_step(step);
	}
	if (step == USER_DATA_ERASE_STEP_COMPLETED) {
		k_sem_give(&test_completed_semaphore);
	}
}

ZBUS_LISTENER_DEFINE(test_application_state_listener, test_on_application_state);

ZBUS_CHAN_ADD_OBS(application_state_channel, test_application_state_listener,
		  TEST_OBSERVER_PRIORITY);

/**
 * @brief Tell whether the device restarted: not the first start of the test.
 *
 * The fault service has read the reset cause, and cleared it.
 *
 * @retval true  Later start.
 * @retval false First start.
 */
static bool test_restarted(void)
{
	struct fault_status status;

	fault_status_get(&status);

	return (status.reset_cause & RESET_SOFTWARE) != 0U;
}

/**
 * @brief Before main(): empty the flash at the first start, which an earlier run may have left. At
 * the others, give the emulators their content back, and read what the test kept.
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
		test_load_progress();
		user_data_load_snapshots();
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

	test_step_count = 0U;
	k_sem_reset(&test_run_semaphore);
	k_sem_reset(&test_confirmation_semaphore);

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
 * @brief Check the steps of the erase since its start.
 *
 * @param count Number of steps expected.
 */
static void test_check_steps(size_t count)
{
	test_require("steps of the erase", test_step_count == count);
	for (size_t index = 0U; index < count; index++) {
		test_require("order of the steps", test_steps[index] == test_expected_steps[index]);
	}
}

/**
 * @brief Wait for the end of an erase, check what it left, and let the application restart.
 */
static void test_finish_erase(void)
{
	test_require("end of the erase",
		     k_sem_take(&test_completed_semaphore, TEST_ERASE_TIMEOUT) == 0);
	test_require("every part erased", test_failed_parts == 0U);
	test_check_steps(ARRAY_SIZE(test_expected_steps));
	user_data_check_erased(true);

	test_save_progress(TEST_PHASE_AFTER_ERASE);
	test_require("save of the emulators", emulator_storage_save() == 0);
	k_sleep(TEST_RESTART_TIME);
	test_require("restart after the erase", false);
}

/**
 * @brief Erase with a silent NFC tag: the rest is erased, the application goes back to Run, and the
 * host reads which part failed.
 */
static void test_erase_with_silent_tag(void)
{
	user_data_set_tag_silent(true);
	test_request_erase();
	test_require("Run after the failed erase",
		     k_sem_take(&test_run_semaphore, TEST_ERASE_TIMEOUT) == 0);
	k_sleep(TEST_SETTLE_TIME);
	test_require("only the vCard failed", test_failed_parts == BIT(USER_DATA_ERASE_PART_VCARD));

	/* Every step but the completed one. */
	test_check_steps(ARRAY_SIZE(test_expected_steps) - 1U);
	user_data_set_tag_silent(false);
	user_data_check_erased(false);
	test_cut_power(TEST_PHASE_AFTER_FAILURE);
}

/**
 * @brief Write the user data of the round and erase them, with its cut or its silent tag.
 */
static void test_run_round(void)
{
	const struct test_round *round = &test_rounds[test_progress.round];

	user_data_write();
	user_data_save_snapshots();

	if (round->tag_silent) {
		test_erase_with_silent_tag();
	}

	test_armed_round = round;
	test_request_erase();
	if (round->cut != TEST_CUT_NONE) {
		k_sleep(TEST_ERASE_TIMEOUT);
		test_require("cut of the power", false);
	}
	test_finish_erase();
}

/**
 * @brief Wait for Run at a start-up that must not erase anything, and check that no erase starts.
 */
static void test_wait_run_without_erase(void)
{
	test_require("Run", k_sem_take(&test_run_semaphore, TEST_STATE_TIMEOUT) == 0);
	k_sleep(TEST_RESTART_TIME);
	test_require("no erase after the start-up", test_step_count == 0U);
}

/**
 * @brief The unit is in its factory default state and stays so: end the round, and start the next
 * one or end the test.
 */
static void test_finish_round(void)
{
	const struct test_round *round = &test_rounds[test_progress.round];

	test_wait_run_without_erase();
	user_data_check_erased(true);
	user_data_check_factory_state();
	user_data_check_log(0U, !round->log_restarts);
	printk("Test: %s: passed\n", round->name);

	test_progress.round++;
	if (test_progress.round == ARRAY_SIZE(test_rounds)) {
		printk("Test: every round passed\n");
		posix_exit(0);
	}
	test_run_round();
}

/**
 * @brief Start-up after the cut: the erase is completed before Run, or there is nothing to do.
 */
static void test_after_cut(void)
{
	switch (test_rounds[test_progress.round].outcome) {
	case TEST_OUTCOME_COMPLETED_AT_START:
		test_require("end of the erase at the start-up",
			     k_sem_take(&test_completed_semaphore, TEST_ERASE_TIMEOUT) == 0);
		test_require("erase completed before Run",
			     k_sem_count_get(&test_run_semaphore) == 0U);
		k_sem_give(&test_completed_semaphore);
		test_finish_erase();
		break;
	case TEST_OUTCOME_NOTHING_ERASED:
		test_wait_run_without_erase();
		user_data_check_kept();
		test_request_erase();
		test_finish_erase();
		break;
	default:
		test_finish_round();
		break;
	}
}

/**
 * @brief Start-up after the erase that left the vCard: nothing is erased again until the user asks
 * for it, and then everything is.
 */
static void test_after_failure(void)
{
	test_wait_run_without_erase();
	user_data_check_erased(false);
	user_data_check_log(BIT(USER_DATA_ERASE_PART_VCARD), true);

	test_request_erase();
	test_finish_erase();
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
	const enum test_phase phase = (enum test_phase)test_progress.phase;

	ARG_UNUSED(argument1);
	ARG_UNUSED(argument2);
	ARG_UNUSED(argument3);

	/* Until the test expects a restart. */
	test_save_progress(TEST_PHASE_UNEXPECTED);

	switch (phase) {
	case TEST_PHASE_AFTER_CUT:
		test_after_cut();
		break;
	case TEST_PHASE_AFTER_FAILURE:
		test_after_failure();
		break;
	case TEST_PHASE_AFTER_ERASE:
		test_finish_round();
		break;
	case TEST_PHASE_UNEXPECTED:
		test_require("restart that the test expects", false);
		break;
	default:
		test_require("Run", k_sem_take(&test_run_semaphore, TEST_STATE_TIMEOUT) == 0);
		k_sleep(TEST_SETTLE_TIME);
		user_data_provision();
		test_run_round();
		break;
	}
}

K_THREAD_DEFINE(test_thread_id, TEST_THREAD_STACK_SIZE, test_thread, NULL, NULL, NULL,
		TEST_THREAD_PRIORITY, 0, 0);
