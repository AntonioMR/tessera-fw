/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the settings service: the module on NVS, on the flash simulator of
 * native_sim. The suite setup gives the storage its content of the scenario
 * (CONFIG_SETTINGS_TEST_STORAGE_*), with the settings storage of Zephyr or by writing the flash
 * directly, then starts the module and, unless the scenario keeps the application in Init,
 * publishes the Run state.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/drivers/flash/flash_simulator.h>
#include <zephyr/kernel.h>
#include <zephyr/kvss/nvs.h>
#include <zephyr/settings/settings.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <settings/settings_nvs.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/settings_service.h>
#include <tessera/test/security_log_reports.h>

#include "settings_test.h"

/** Schema of a later firmware. */
#define SETTINGS_TEST_LATER_SCHEMA 9U

MODULE_RUNTIME_DECLARE(settings_service);

struct settings_state_message settings_test_state_at_start;
atomic_t settings_test_change_count;
atomic_t settings_test_last_change;

atomic_t settings_test_failing_writes;
atomic_t settings_test_failing_deletes;
atomic_t settings_test_failing_erases;
atomic_t settings_test_save_during_next_erase;
atomic_t settings_test_other_save_ended_before_erase;

/**
 * Priority of the other thread that saves during an erase: above the queue of the settings
 * service, so that it runs as soon as the erase wakes it.
 */
#define SETTINGS_TEST_OTHER_SAVE_PRIORITY (CONFIG_TESSERA_SETTINGS_SERVICE_QUEUE_PRIORITY - 2)

/** Stack size of the other thread: a save of the settings storage. */
#define SETTINGS_TEST_OTHER_SAVE_STACK_SIZE 2048

/** Time that the erase leaves the other thread to run before it erases the flash. */
#define SETTINGS_TEST_OTHER_SAVE_TIME K_MSEC(10)

/** Wakes the other thread. */
static K_SEM_DEFINE(settings_test_other_save_start, 0, 1);

/** Given by the other thread at the end of its save. */
static K_SEM_DEFINE(settings_test_other_save_done, 0, 1);

/** Result of the save of the other thread. */
static atomic_t settings_test_other_save_result;

int __real_settings_save_one(const char *name, const void *value, size_t value_length);
int __real_settings_delete(const char *name);
int __real_flash_area_erase(const struct flash_area *area, off_t offset, size_t length);
int __wrap_settings_save_one(const char *name, const void *value, size_t value_length);
int __wrap_settings_delete(const char *name);
int __wrap_flash_area_erase(const struct flash_area *area, off_t offset, size_t length);

/** An entry read by settings_test_read_entry(). */
struct settings_test_entry {
	/** Buffer of the value. */
	void *value;
	/** Size of the buffer. */
	size_t size;
	/** Length of the entry, or -ENOENT. */
	int length;
};

/**
 * @brief Take one of the failures that a test asked for.
 *
 * @param failures Failures left.
 *
 * @retval true  The call fails.
 * @retval false The call runs.
 */
static bool settings_test_take_failure(atomic_t *failures)
{
	atomic_val_t left;

	do {
		left = atomic_get(failures);
		if (left <= 0) {
			return false;
		}
	} while (!atomic_cas(failures, left, left - 1));

	return true;
}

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
	if (settings_test_take_failure(&settings_test_failing_writes)) {
		return -EIO;
	}

	return __real_settings_save_one(name, value, value_length);
}

/**
 * @brief Delete an entry of the storage, or fail if a test asked for it.
 *
 * @param name Key.
 *
 * @retval -EIO A failure asked for by a test.
 * @return Otherwise the result of settings_delete().
 */
int __wrap_settings_delete(const char *name)
{
	if (settings_test_take_failure(&settings_test_failing_deletes)) {
		return -EIO;
	}

	return __real_settings_delete(name);
}

/**
 * @brief Erase flash, or fail if a test asked for it.
 *
 * @param area Flash area.
 * @param offset Offset in the area.
 * @param length Length to erase.
 *
 * @retval -EIO A failure asked for by a test.
 * @return Otherwise the result of flash_area_erase().
 */
int __wrap_flash_area_erase(const struct flash_area *area, off_t offset, size_t length)
{
	if (settings_test_take_failure(&settings_test_failing_erases)) {
		return -EIO;
	}

	if (atomic_cas(&settings_test_save_during_next_erase, 1, 0)) {
		k_sem_reset(&settings_test_other_save_done);
		k_sem_give(&settings_test_other_save_start);
		k_sleep(SETTINGS_TEST_OTHER_SAVE_TIME);
		(void)atomic_set(&settings_test_other_save_ended_before_erase,
				 (k_sem_count_get(&settings_test_other_save_done) != 0U) ? 1 : 0);
	}

	return __real_flash_area_erase(area, offset, length);
}

/**
 * @brief Save a value of another user of the storage each time an erase wakes the thread.
 *
 * @param first Unused.
 * @param second Unused.
 * @param third Unused.
 */
static void settings_test_other_save(void *first, void *second, void *third)
{
	const uint32_t value = SETTINGS_TEST_OTHER_SAVE_VALUE;

	ARG_UNUSED(first);
	ARG_UNUSED(second);
	ARG_UNUSED(third);

	for (;;) {
		(void)k_sem_take(&settings_test_other_save_start, K_FOREVER);
		(void)atomic_set(
			&settings_test_other_save_result,
			settings_save_one(SETTINGS_TEST_OTHER_USER_KEY, &value, sizeof(value)));
		k_sem_give(&settings_test_other_save_done);
	}
}

K_THREAD_DEFINE(settings_test_other_save_thread, SETTINGS_TEST_OTHER_SAVE_STACK_SIZE,
		settings_test_other_save, NULL, NULL, NULL, SETTINGS_TEST_OTHER_SAVE_PRIORITY, 0,
		0);

int settings_test_wait_for_other_save(void)
{
	if (k_sem_take(&settings_test_other_save_done, K_SECONDS(1)) != 0) {
		return -EAGAIN;
	}

	return (int)atomic_get(&settings_test_other_save_result);
}

/**
 * @brief Count the changes of the parameters.
 *
 * @param channel parameter_change_channel.
 */
static void settings_test_on_change(const struct zbus_channel *channel)
{
	const struct parameter_change_message *message = zbus_chan_const_msg(channel);

	(void)atomic_inc(&settings_test_change_count);
	(void)atomic_set(&settings_test_last_change, (atomic_val_t)message->parameter);
}

ZBUS_LISTENER_DEFINE(settings_test_listener, settings_test_on_change);
ZBUS_CHAN_ADD_OBS(parameter_change_channel, settings_test_listener, 3);

void settings_test_publish_application_state(enum application_lifecycle_state lifecycle_state,
					     bool image_in_test_mode)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_BATTERY
					: APPLICATION_RUN_SUBSTATE_NONE,
		.image_in_test_mode = image_in_test_mode,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
	k_sleep(SETTINGS_TEST_HANDLING_TIME);
}

struct settings_state_message settings_test_read_state(void)
{
	struct settings_state_message state = {0};

	zassert_ok(zbus_chan_read(&settings_state_channel, &state, K_MSEC(100)));

	return state;
}

/**
 * @brief Read the entry of a direct load.
 *
 * @param key Rest of the key: NULL for the key itself.
 * @param length Length of the entry.
 * @param read_callback Reads the entry.
 * @param callback_argument Argument of read_callback.
 * @param parameter The struct settings_test_entry to fill.
 *
 * @retval 0 Always.
 */
static int settings_test_on_entry(const char *key, size_t length, settings_read_cb read_callback,
				  void *callback_argument, void *parameter)
{
	struct settings_test_entry *entry = parameter;

	if (key != NULL) {
		return 0;
	}

	entry->length = (int)length;
	if (length <= entry->size) {
		(void)read_callback(callback_argument, entry->value, length);
	}

	return 0;
}

int settings_test_read_entry(const char *key, void *value, size_t size)
{
	struct settings_test_entry entry = {.value = value, .size = size, .length = -ENOENT};

	zassert_ok(settings_load_subtree_direct(key, settings_test_on_entry, &entry));

	return entry.length;
}

uint32_t settings_test_read_value(const char *key)
{
	uint32_t value = 0U;

	zassert_equal(settings_test_read_entry(key, &value, sizeof(value)), sizeof(value),
		      "no 32-bit value at %s", key);

	return value;
}

void settings_test_remount(void)
{
	void *storage = NULL;

	zassert_ok(settings_storage_get(&storage));
	zassert_ok(settings_nvs_backend_init(
		CONTAINER_OF((struct nvs_fs *)storage, struct settings_nvs, cf_nvs)));
}

uint8_t *settings_test_partition(size_t *size)
{
	const struct flash_area *area;
	size_t flash_size;
	uint8_t *flash;

	zassert_ok(flash_area_open(PARTITION_ID(storage_partition), &area));
	flash = flash_simulator_get_memory(area->fa_dev, &flash_size);
	*size = area->fa_size;
	flash += area->fa_off;
	flash_area_close(area);

	return flash;
}

bool settings_test_partition_holds(uint32_t value)
{
	size_t size;
	const uint8_t *partition = settings_test_partition(&size);

	for (size_t offset = 0U; (offset + sizeof(value)) <= size; offset++) {
		if (memcmp(&partition[offset], &value, sizeof(value)) == 0) {
			return true;
		}
	}

	return false;
}

void settings_test_clear_parameters(void)
{
	zassert_ok(settings_service_parameter_reset_all(SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	(void)atomic_set(&settings_test_change_count, 0);
	test_security_log_reports_reset();
}

/**
 * @brief Write a 32-bit entry with the settings storage of Zephyr.
 *
 * @param key Full key.
 * @param value Value.
 */
static void settings_test_save_value(const char *key, uint32_t value)
{
	zassert_ok(settings_save_one(key, &value, sizeof(value)));
}

/**
 * @brief Write a schema version with the settings storage of Zephyr.
 *
 * @param schema Schema version.
 */
static void settings_test_save_schema(uint8_t schema)
{
	zassert_ok(settings_save_one(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)));
}

/**
 * @brief Give the storage the content of the scenario, before the service starts.
 */
static void settings_test_prepare_storage(void)
{
	if (IS_ENABLED(CONFIG_SETTINGS_TEST_STORAGE_UNREADABLE)) {
		size_t size;
		uint8_t *partition = settings_test_partition(&size);

		(void)memset(partition, 0, size);
		return;
	}

	if (IS_ENABLED(CONFIG_SETTINGS_TEST_STORAGE_EMPTY)) {
		return;
	}

	zassert_ok(settings_subsys_init());

	if (IS_ENABLED(CONFIG_SETTINGS_TEST_STORAGE_STORED_VALUES)) {
		const uint16_t narrow_value = 600U;

		settings_test_save_schema(1U);
		settings_test_save_value(SETTINGS_TEST_FAULTS_KEY, 5U);
		settings_test_save_value(SETTINGS_TEST_STABLE_BOOT_KEY, 30U);
		settings_test_save_value(SETTINGS_TEST_QUIESCE_KEY, 20000U);
		zassert_ok(settings_save_one(SETTINGS_TEST_INACTIVITY_KEY, &narrow_value,
					     sizeof(narrow_value)));
		settings_test_save_value(SETTINGS_TEST_FUTURE_KEY, 77U);
		settings_test_save_value(SETTINGS_TEST_EVENT_KEY, 78U);
		settings_test_save_value(SETTINGS_TEST_OTHER_USER_KEY, 79U);
	} else if (IS_ENABLED(CONFIG_SETTINGS_TEST_STORAGE_OLDER_SCHEMA)) {
		settings_test_save_schema(0U);
		settings_test_save_value(SETTINGS_TEST_FAULTS_KEY, 4U);
	} else if (IS_ENABLED(CONFIG_SETTINGS_TEST_STORAGE_NEWER_SCHEMA)) {
		settings_test_save_schema(SETTINGS_TEST_LATER_SCHEMA);
		settings_test_save_value(SETTINGS_TEST_FAULTS_KEY, 4U);
		settings_test_save_value(SETTINGS_TEST_FUTURE_KEY, 77U);
	} else {
		/* Every scenario is handled above. */
	}
}

/**
 * @brief Give the storage its content, start the service and, if the scenario says so, enter
 * Run.
 *
 * @return No fixture.
 */
static void *settings_test_setup(void)
{
	settings_test_prepare_storage();

	/* Before its start the service takes no request. */
	zassert_equal(settings_service_flush(K_NO_WAIT), -ENODEV);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(settings_service)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(settings_service), K_SECONDS(1)));
	settings_test_state_at_start = settings_test_read_state();

	if (IS_ENABLED(CONFIG_SETTINGS_TEST_APPLICATION_RUNS)) {
		settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	}

	return NULL;
}

/**
 * @brief Clear the counters of the changes.
 *
 * @param fixture Unused.
 */
static void settings_test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)atomic_set(&settings_test_failing_writes, 0);
	(void)atomic_set(&settings_test_failing_deletes, 0);
	(void)atomic_set(&settings_test_failing_erases, 0);
	(void)atomic_set(&settings_test_change_count, 0);
	(void)atomic_set(&settings_test_last_change,
			 (atomic_val_t)SETTINGS_SERVICE_PARAMETER_COUNT);
}

ZTEST_SUITE(settings_service, NULL, settings_test_setup, settings_test_before, NULL, NULL);
