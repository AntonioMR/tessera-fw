/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the settings service with an image in test mode: the application stays
 * in Init, then reverts. The storage, empty at the start, is never written.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/settings_service.h>

#include "settings_test.h"

#if defined(CONFIG_SETTINGS_TEST_STORAGE_EMPTY) && !defined(CONFIG_SETTINGS_TEST_APPLICATION_RUNS)

/** Size of the storage partition of native_sim. */
#define TEST_PARTITION_SIZE_MAX (64U * 1024U)

/** Copy of the storage partition. */
static uint8_t test_partition_copy[TEST_PARTITION_SIZE_MAX];

/** @verifies FW-13 */
ZTEST(settings_service, test_self_test_of_a_readable_storage_passes)
{
	struct settings_state_message state;

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_INIT, true);

	state = settings_test_read_state();
	zassert_true(state.self_test_done);
	zassert_true(state.healthy);
}

ZTEST(settings_service, test_nothing_is_written_before_the_application_runs)
{
	size_t size;
	const uint8_t *partition = settings_test_partition(&size);
	uint32_t value = 0U;
	uint8_t schema = 0U;

	zassert_true(size <= sizeof(test_partition_copy));
	(void)memcpy(test_partition_copy, partition, size);
	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_INIT, true);

	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 6U, SETTINGS_TEST_TIMEOUT));
	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		6U);
	zassert_equal(atomic_get(&settings_test_change_count), 1);
	k_sleep(SETTINGS_TEST_AFTER_WRITE_DELAY);
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_true(settings_test_read_state().writes_pending);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_FAULTS_KEY, &value, sizeof(value)),
		      -ENOENT);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      -ENOENT);
	zassert_mem_equal(partition, test_partition_copy, size);
}

ZTEST(settings_service, test_revert_writes_nothing_and_ends_the_self_test)
{
	size_t size;
	const uint8_t *partition = settings_test_partition(&size);

	zassert_true(size <= sizeof(test_partition_copy));
	(void)memcpy(test_partition_copy, partition, size);
	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_INIT, true);
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 20U,
						  SETTINGS_TEST_TIMEOUT));

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_REVERT, false);
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_false(settings_test_read_state().self_test_done);
	zassert_true(settings_test_read_state().quiesced);
	zassert_mem_equal(partition, test_partition_copy, size);
}

#endif /* CONFIG_SETTINGS_TEST_STORAGE_EMPTY && !CONFIG_SETTINGS_TEST_APPLICATION_RUNS */
