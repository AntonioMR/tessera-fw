/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security event log: the log and the settings service on NVS, on the
 * flash simulator of native_sim. The suite setup gives the storage its content of the scenario,
 * starts the settings service and the log, and publishes Init for a confirmed image or for an
 * image in test mode (CONFIG_SECURITY_LOG_TEST_*).
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/drivers/flash/flash_simulator.h>
#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/security_log.h>

#include "security_log_internal.h"
#include "security_log_test.h"

MODULE_RUNTIME_DECLARE(settings_service);
MODULE_RUNTIME_DECLARE(security_log);

struct security_log_state_message security_log_test_state_at_start;
atomic_t security_log_test_failing_writes;
atomic_t security_log_test_failing_erases;

int __real_settings_save_one(const char *name, const void *value, size_t value_length);
int __wrap_settings_save_one(const char *name, const void *value, size_t value_length);

/**
 * @brief Write an entry of the storage, or fail if a test asked for it.
 *
 * @param name Key.
 * @param value Value.
 * @param value_length Length of the value.
 *
 * @retval -EIO A failure asked for by a test.
 * @return Otherwise the result of settings_save_one().
 */
int __wrap_settings_save_one(const char *name, const void *value, size_t value_length)
{
	atomic_val_t left;

	do {
		left = atomic_get(&security_log_test_failing_writes);
		if (left <= 0) {
			return __real_settings_save_one(name, value, value_length);
		}
	} while (!atomic_cas(&security_log_test_failing_writes, left, left - 1));

	return -EIO;
}

int __real_flash_area_erase(const struct flash_area *area, off_t offset, size_t length);
int __wrap_flash_area_erase(const struct flash_area *area, off_t offset, size_t length);

/**
 * @brief Erase the flash, or fail if a test asked for it.
 *
 * @param area Flash area.
 * @param offset Offset in the area.
 * @param length Length.
 *
 * @retval -EIO A failure asked for by a test.
 * @return Otherwise the result of flash_area_erase().
 */
int __wrap_flash_area_erase(const struct flash_area *area, off_t offset, size_t length)
{
	if (atomic_cas(&security_log_test_failing_erases, 1, 0)) {
		return -EIO;
	}

	return __real_flash_area_erase(area, offset, length);
}

void security_log_test_publish_application_state(enum application_lifecycle_state lifecycle_state,
						 bool image_in_test_mode)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_USB_POWERED
					: APPLICATION_RUN_SUBSTATE_NONE,
		.image_in_test_mode = image_in_test_mode,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);
}

struct security_log_state_message security_log_test_read_state(void)
{
	struct security_log_state_message state = {0};

	zassert_ok(zbus_chan_read(&security_log_state_channel, &state, K_MSEC(100)));

	return state;
}

void security_log_test_record(enum security_log_event_type type, uint8_t detail, uint32_t value,
			      uint32_t value2)
{
	security_log_record(type, detail, value, value2);
	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);
}

uint32_t security_log_test_latest(void)
{
	struct security_log_page page;

	zassert_ok(security_log_read(UINT32_MAX, &page, SECURITY_LOG_TEST_TIMEOUT));
	zassert_equal(page.count, 0U);

	return page.latest;
}

int security_log_test_read_event(uint32_t sequence, struct security_log_event *event)
{
	struct security_log_page page;

	zassert_ok(security_log_read(sequence, &page, SECURITY_LOG_TEST_TIMEOUT));
	if ((page.count == 0U) || (page.events[0].sequence != sequence)) {
		return -ENOENT;
	}

	*event = page.events[0];
	return 0;
}

int security_log_test_stored_event(uint32_t sequence, struct security_log_event *event)
{
	if ((security_log_storage_read_slot(security_log_slot(sequence), event) != 0) ||
	    (event->sequence != sequence)) {
		return -ENOENT;
	}

	return 0;
}

void security_log_test_assert_firmware(const struct security_log_firmware *actual,
				       const struct security_log_firmware *expected)
{
	zassert_equal(actual->running_known, expected->running_known);
	zassert_equal(actual->running, expected->running);
	zassert_equal(actual->pending, expected->pending);
	zassert_equal(actual->pending_version, expected->pending_version);
}

/**
 * @brief Give every byte of the settings partition the value 0: the storage does not mount.
 */
static void security_log_test_destroy_storage(void)
{
	const struct flash_area *area;
	size_t flash_size;
	uint8_t *flash;

	zassert_ok(flash_area_open(PARTITION_ID(storage_partition), &area));
	flash = flash_simulator_get_memory(area->fa_dev, &flash_size);
	(void)memset(&flash[area->fa_off], 0, area->fa_size);
	flash_area_close(area);
}

/**
 * @brief Give the storage its content, start the settings service and the log, and publish Init.
 *
 * @return No fixture.
 */
static void *security_log_test_setup(void)
{
	struct security_log_firmware firmware = {0};
	struct security_log_page page;

	if (IS_ENABLED(CONFIG_SECURITY_LOG_TEST_UNREADABLE)) {
		security_log_test_destroy_storage();
	}

	/* Before its start the log takes no request. */
	zassert_equal(security_log_read(1U, &page, K_NO_WAIT), -ENODEV);
	zassert_equal(security_log_firmware_get(&firmware, K_NO_WAIT), -ENODEV);
	zassert_equal(security_log_firmware_set(&firmware, K_NO_WAIT), -ENODEV);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(settings_service)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(settings_service), K_SECONDS(1)));
	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(security_log)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(security_log), K_SECONDS(1)));
	security_log_test_state_at_start = security_log_test_read_state();

	security_log_test_publish_application_state(
		APPLICATION_LIFECYCLE_STATE_INIT,
		IS_ENABLED(CONFIG_SECURITY_LOG_TEST_TEST_MODE) ||
			IS_ENABLED(CONFIG_SECURITY_LOG_TEST_REVERTED));

	return NULL;
}

/**
 * @brief Clear the failures that a test asked for.
 *
 * @param fixture Unused.
 */
static void security_log_test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)atomic_set(&security_log_test_failing_writes, 0);
	(void)atomic_set(&security_log_test_failing_erases, 0);
}

ZTEST_SUITE(security_log, NULL, security_log_test_setup, security_log_test_before, NULL, NULL);
