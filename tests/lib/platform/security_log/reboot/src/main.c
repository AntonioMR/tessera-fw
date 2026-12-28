/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * The events of the security event log survive a reboot. At the first start (power-on reset) the
 * test erases the settings partition, which an earlier run may have left, starts the settings
 * service and the log for a confirmed image, records three events and reboots: native_sim starts
 * the process again on the same flash file. At the second start (software reset) it reads them
 * back and records a fourth event, of the second start-up. The console harness checks the two
 * lines in order.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/kernel.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/zbus/zbus.h>

#include <posix_board_if.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/security_log.h>

/** Longest wait for a module or a request. */
#define TEST_TIMEOUT K_SECONDS(1)

/** Time for the services to handle a state or an event. */
#define TEST_HANDLING_TIME K_MSEC(20)

/** Events recorded before the reboot. */
#define TEST_EVENTS 3U

MODULE_RUNTIME_DECLARE(settings_service);
MODULE_RUNTIME_DECLARE(security_log);

/**
 * @brief Stop the test with a message.
 *
 * @param message What failed.
 * @param result Its error.
 */
static void test_fail(const char *message, int result)
{
	printk("%s (%d)\n", message, result);
	posix_exit(1);
}

/**
 * @brief Erase the settings partition, so that the first start begins with an empty log.
 */
static void test_erase_storage(void)
{
	const struct flash_area *area;
	int result = flash_area_open(PARTITION_ID(storage_partition), &area);

	if (result == 0) {
		result = flash_area_erase(area, 0, area->fa_size);
		flash_area_close(area);
	}
	if (result != 0) {
		test_fail("Storage not erased", result);
	}
}

/**
 * @brief Start the settings service and the log, and publish Init for a confirmed image.
 */
static void test_start(void)
{
	const struct application_state_message init = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.image_in_test_mode = false,
	};
	int result = module_runtime_prepare(MODULE_RUNTIME_GET(settings_service));

	if (result == 0) {
		result = module_runtime_start(MODULE_RUNTIME_GET(settings_service), TEST_TIMEOUT);
	}
	if (result == 0) {
		result = module_runtime_prepare(MODULE_RUNTIME_GET(security_log));
	}
	if (result == 0) {
		result = module_runtime_start(MODULE_RUNTIME_GET(security_log), TEST_TIMEOUT);
	}
	if (result == 0) {
		result = zbus_chan_pub(&application_state_channel, &init, TEST_TIMEOUT);
	}
	if (result != 0) {
		test_fail("Services not started", result);
	}
	k_sleep(TEST_HANDLING_TIME);
}

/**
 * @brief Read the first page of the log.
 *
 * @param[out] page The page.
 */
static void test_read(struct security_log_page *page)
{
	const int result = security_log_read(1U, page, TEST_TIMEOUT);

	if (result != 0) {
		test_fail("Log not read", result);
	}
}

/**
 * @brief Tell whether the page starts with the events of the first start: sequence numbers 1 to
 * TEST_EVENTS, of start-up 1.
 *
 * @param page Page.
 *
 * @retval true  It does.
 * @retval false It does not.
 */
static bool test_first_events_present(const struct security_log_page *page)
{
	if (page->count < TEST_EVENTS) {
		return false;
	}

	for (uint32_t index = 0U; index < TEST_EVENTS; index++) {
		if ((page->events[index].sequence != (index + 1U)) ||
		    (page->events[index].boot != 1U) ||
		    (page->events[index].detail != (uint8_t)index)) {
			return false;
		}
	}

	return true;
}

/**
 * @brief First start: record the events and reboot.
 */
static void test_record_and_reboot(void)
{
	struct security_log_page page;

	for (uint32_t index = 0U; index < TEST_EVENTS; index++) {
		security_log_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED, (uint8_t)index,
				    SECURITY_LOG_CHANGE_WRITTEN, 0U);
		k_sleep(TEST_HANDLING_TIME);
	}

	test_read(&page);
	if (!test_first_events_present(&page) || (page.count != TEST_EVENTS)) {
		test_fail("Events not recorded", (int)page.count);
	}

	printk("Log written: events 1 to %u of start-up 1, rebooting\n", TEST_EVENTS);
	sys_reboot(SYS_REBOOT_COLD);
}

/**
 * @brief Run the test.
 *
 * @return Does not return: the process reboots or exits.
 */
int main(void)
{
	struct security_log_page page;
	uint32_t reset_cause = 0U;

	(void)hwinfo_get_reset_cause(&reset_cause);

	if ((reset_cause & RESET_SOFTWARE) == 0U) {
		test_erase_storage();
		test_start();
		test_record_and_reboot();
	}

	test_start();
	test_read(&page);
	if (!test_first_events_present(&page)) {
		test_fail("Events lost in the reboot", (int)page.count);
	}

	security_log_record(SECURITY_LOG_EVENT_VCARD_CHANGED, SECURITY_LOG_CHANGE_WRITTEN, 0U, 0U);
	k_sleep(TEST_HANDLING_TIME);
	test_read(&page);
	if (page.count != (TEST_EVENTS + 1U)) {
		test_fail("New event not recorded", (int)page.count);
	}

	printk("Log after the reboot: events 1 to %u of start-up 1, new event %u of start-up %u\n",
	       TEST_EVENTS, page.events[TEST_EVENTS].sequence, page.events[TEST_EVENTS].boot);
	posix_exit(0);

	return 0;
}
