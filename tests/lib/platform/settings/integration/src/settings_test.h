/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the settings service: common setup and helpers.
 */

#ifndef SETTINGS_TEST_H_
#define SETTINGS_TEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>

#include <tessera/application.h>
#include <tessera/settings_service.h>

/** Longest wait for a request of the service. */
#define SETTINGS_TEST_TIMEOUT K_SECONDS(1)

/** Time after which a change is written: the write delay and a margin. */
#define SETTINGS_TEST_AFTER_WRITE_DELAY K_MSEC(CONFIG_TESSERA_SETTINGS_SERVICE_WRITE_DELAY_MS + 200)

/** Time for the service to handle an application state, without the write delay. */
#define SETTINGS_TEST_HANDLING_TIME K_MSEC(20)

/** Key of the schema version. */
#define SETTINGS_TEST_SCHEMA_KEY "tessera/schema"

/** Key of the parameter faults_before_quarantine. */
#define SETTINGS_TEST_FAULTS_KEY "tessera/parameter/faults_before_quarantine"

/** Key of the parameter stable_boot_time_s. */
#define SETTINGS_TEST_STABLE_BOOT_KEY "tessera/parameter/stable_boot_time_s"

/** Key of the parameter inactivity_timeout_s. */
#define SETTINGS_TEST_INACTIVITY_KEY "tessera/parameter/inactivity_timeout_s"

/** Key of the parameter quiesce_timeout_ms. */
#define SETTINGS_TEST_QUIESCE_KEY "tessera/parameter/quiesce_timeout_ms"

/** Key of a parameter of a later firmware. */
#define SETTINGS_TEST_FUTURE_KEY "tessera/parameter/future_parameter"

/** Key of another subtree of the service, of a later firmware. */
#define SETTINGS_TEST_EVENT_KEY "tessera/event/1"

/** Key of another user of the storage. */
#define SETTINGS_TEST_OTHER_USER_KEY "bt/test"

/** State of the service right after its start, before the application enters Run. */
extern struct settings_state_message settings_test_state_at_start;

/** Changes published on parameter_change_channel since the last settings_test_before(). */
extern atomic_t settings_test_change_count;

/** Last parameter published on parameter_change_channel. */
extern atomic_t settings_test_last_change;

/** Number of the next writes of the storage (settings_save_one()) that fail with -EIO. */
extern atomic_t settings_test_failing_writes;

/** Number of the next deletes of the storage (settings_delete()) that fail with -EIO. */
extern atomic_t settings_test_failing_deletes;

/** Number of the next erases of the flash (flash_area_erase()) that fail with -EIO. */
extern atomic_t settings_test_failing_erases;

/**
 * @brief Publish an application state.
 *
 * @param lifecycle_state Lifecycle state.
 * @param image_in_test_mode The image is in test mode (Init only).
 */
void settings_test_publish_application_state(enum application_lifecycle_state lifecycle_state,
					     bool image_in_test_mode);

/**
 * @brief Read the state of the service.
 *
 * @return The state on settings_state_channel.
 */
struct settings_state_message settings_test_read_state(void);

/**
 * @brief Read an entry of the storage directly, without the service.
 *
 * @param key Full key.
 * @param[out] value Value of the entry.
 * @param size Size of value.
 *
 * @return Length of the entry, or -ENOENT if the storage holds no such entry.
 */
int settings_test_read_entry(const char *key, void *value, size_t size);

/**
 * @brief Read a 32-bit entry of the storage directly.
 *
 * @param key Full key.
 *
 * @return Its value. The test fails if the entry is missing or of another size.
 */
uint32_t settings_test_read_value(const char *key);

/**
 * @brief Mount the NVS of the storage again, as after a reset: its state is read from the flash.
 */
void settings_test_remount(void);

/**
 * @brief Get the content of the storage partition in the flash simulator.
 *
 * @param[out] size Size of the partition.
 *
 * @return First byte of the partition.
 */
uint8_t *settings_test_partition(size_t *size);

/**
 * @brief Tell whether the 4 bytes of a value appear anywhere in the storage partition.
 *
 * @param value Value.
 *
 * @retval true  The bytes appear.
 * @retval false They do not.
 */
bool settings_test_partition_holds(uint32_t value);

/**
 * @brief Give every parameter its default back and write it, for a test that starts clean.
 */
void settings_test_clear_parameters(void);

#endif /* SETTINGS_TEST_H_ */
