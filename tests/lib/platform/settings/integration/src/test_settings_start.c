/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the settings service started on a storage with content: values of this
 * firmware, values that cannot be used, keys of other firmware, an unreadable storage, and the
 * schemas of an earlier and of a later firmware.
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

#if defined(CONFIG_SETTINGS_TEST_STORAGE_STORED_VALUES)

/** @verifies FW-12 */
ZTEST(settings_service, test_stored_values_override_the_defaults)
{
	zassert_equal(settings_test_state_at_start.storage, SETTINGS_SERVICE_STORAGE_LOADED);
	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		5U);
	zassert_true(settings_service_parameter_is_stored(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE));
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME),
		      30U);
}

/** @verifies FW-12 */
ZTEST(settings_service, test_stored_values_out_of_range_or_of_another_size_are_ignored)
{
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS);
	zassert_false(
		settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT));
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S);
	zassert_false(settings_service_parameter_is_stored(
		SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT));
}

ZTEST(settings_service, test_entries_that_cannot_be_used_and_unknown_keys_are_kept)
{
	uint16_t narrow_value = 0U;

	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 6U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_equal(settings_test_read_value(SETTINGS_TEST_FAULTS_KEY), 6U);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_QUIESCE_KEY), 20000U);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_INACTIVITY_KEY, &narrow_value,
					       sizeof(narrow_value)),
		      sizeof(narrow_value));
	zassert_equal(settings_test_read_value(SETTINGS_TEST_FUTURE_KEY), 77U);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_EVENT_KEY), 78U);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_OTHER_USER_KEY), 79U);

	/* The value of the scenario back, for the other tests. */
	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 5U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
}

#endif /* CONFIG_SETTINGS_TEST_STORAGE_STORED_VALUES */

#if defined(CONFIG_SETTINGS_TEST_STORAGE_UNREADABLE) &&                                            \
	!defined(CONFIG_SETTINGS_TEST_ERASE_AT_START)

/** @verifies FW-13 */
ZTEST(settings_service, test_unreadable_storage_fails_the_self_test_and_is_erased_once_running)
{
	struct settings_state_message state = settings_test_state_at_start;
	size_t size;
	const uint8_t *partition = settings_test_partition(&size);
	uint8_t schema = 0U;

	zassert_equal(state.storage, SETTINGS_SERVICE_STORAGE_UNREADABLE);
	zassert_true(state.healthy);
	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE);

	/* An image in test mode: the self-test fails, and the storage stays as it is. */
	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_INIT, true);
	state = settings_test_read_state();
	zassert_true(state.self_test_done);
	zassert_false(state.healthy);
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	for (size_t offset = 0U; offset < size; offset++) {
		zassert_equal(partition[offset], 0U, "storage changed at offset %zu", offset);
	}

	/* A confirmed image in Run whose erase fails: the storage stays unreadable. */
	(void)atomic_set(&settings_test_failing_erases, 1);
	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	state = settings_test_read_state();
	zassert_false(state.healthy);
	zassert_equal(state.storage, SETTINGS_SERVICE_STORAGE_UNREADABLE);

	/* The next write erases the storage, which takes the values again. */
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	state = settings_test_read_state();
	zassert_true(state.healthy);
	zassert_equal(state.storage, SETTINGS_SERVICE_STORAGE_RECOVERED);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      sizeof(schema));
	zassert_equal(schema, 1U);

	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 7U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	zassert_equal(settings_test_read_value(SETTINGS_TEST_FAULTS_KEY), 7U);
}

#endif /* CONFIG_SETTINGS_TEST_STORAGE_UNREADABLE && !CONFIG_SETTINGS_TEST_ERASE_AT_START */

#if defined(CONFIG_SETTINGS_TEST_STORAGE_OLDER_SCHEMA)

ZTEST(settings_service, test_values_of_an_older_schema_are_kept_and_the_schema_rises)
{
	uint8_t schema = 0U;

	zassert_equal(settings_test_state_at_start.storage, SETTINGS_SERVICE_STORAGE_LOADED);
	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		4U);
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      sizeof(schema));
	zassert_equal(schema, 1U);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_FAULTS_KEY), 4U);
}

#endif /* CONFIG_SETTINGS_TEST_STORAGE_OLDER_SCHEMA */

#if defined(CONFIG_SETTINGS_TEST_STORAGE_NEWER_SCHEMA)

ZTEST(settings_service, test_newer_schema_and_its_keys_are_kept_after_a_rollback)
{
	uint8_t schema = 0U;

	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		4U);

	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 40U,
						  SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_equal(settings_test_read_value(SETTINGS_TEST_STABLE_BOOT_KEY), 40U);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      sizeof(schema));
	zassert_equal(schema, 9U);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_FUTURE_KEY), 77U);
}

#endif /* CONFIG_SETTINGS_TEST_STORAGE_NEWER_SCHEMA */
