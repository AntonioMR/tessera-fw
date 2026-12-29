/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the settings service in Run, started on an empty storage: changes, writes,
 * resets, persistence and erase. Each test starts with every parameter at its default.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>
#include <tessera/test/security_log_reports.h>

#include "settings_test.h"

#if defined(CONFIG_SETTINGS_TEST_STORAGE_EMPTY) && defined(CONFIG_SETTINGS_TEST_APPLICATION_RUNS)

/** Values of the inactivity timeout that appear nowhere else in the storage. */
#define TEST_INACTIVITY_FIRST  86391U
#define TEST_INACTIVITY_SECOND 86392U
#define TEST_INACTIVITY_LAST   86393U

/** Size of the storage partition of native_sim. */
#define TEST_PARTITION_SIZE_MAX (64U * 1024U)

/** Copy of the storage partition. */
static uint8_t test_partition_copy[TEST_PARTITION_SIZE_MAX];

ZTEST(settings_service, test_empty_storage_gets_the_schema_once_the_application_runs)
{
	uint8_t schema = 0U;

	zassert_true(settings_test_state_at_start.healthy);
	zassert_equal(settings_test_state_at_start.storage, SETTINGS_SERVICE_STORAGE_EMPTY);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      sizeof(schema));
	zassert_equal(schema, 1U);
}

/** @verifies FW-12 */
ZTEST(settings_service, test_change_is_published_at_once_and_written_after_the_delay)
{
	uint32_t value = 0U;

	settings_test_clear_parameters();

	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 45U,
						  SETTINGS_TEST_TIMEOUT));

	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME),
		      45U);
	zassert_true(
		settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME));
	zassert_equal(atomic_get(&settings_test_change_count), 1);
	zassert_equal(atomic_get(&settings_test_last_change),
		      SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME);
	zassert_true(settings_test_read_state().writes_pending);
	zassert_equal(
		settings_test_read_entry(SETTINGS_TEST_STABLE_BOOT_KEY, &value, sizeof(value)),
		-ENOENT);

	k_sleep(SETTINGS_TEST_AFTER_WRITE_DELAY);

	zassert_equal(settings_test_read_value(SETTINGS_TEST_STABLE_BOOT_KEY), 45U);
	zassert_false(settings_test_read_state().writes_pending);
}

/** @verifies FW-11 */
ZTEST(settings_service, test_burst_of_changes_writes_the_last_value_only)
{
	settings_test_clear_parameters();

	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						  TEST_INACTIVITY_FIRST, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						  TEST_INACTIVITY_SECOND, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						  TEST_INACTIVITY_LAST, SETTINGS_TEST_TIMEOUT));
	zassert_equal(atomic_get(&settings_test_change_count), 3);

	k_sleep(SETTINGS_TEST_AFTER_WRITE_DELAY);

	zassert_equal(settings_test_read_value(SETTINGS_TEST_INACTIVITY_KEY), TEST_INACTIVITY_LAST);
	zassert_false(settings_test_partition_holds(TEST_INACTIVITY_FIRST));
	zassert_false(settings_test_partition_holds(TEST_INACTIVITY_SECOND));
}

/** @verifies FW-11, FW-12 */
ZTEST(settings_service, test_value_equal_to_the_stored_one_writes_nothing)
{
	size_t size;
	const uint8_t *partition;

	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 6U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	partition = settings_test_partition(&size);
	zassert_true(size <= sizeof(test_partition_copy));
	(void)memcpy(test_partition_copy, partition, size);
	(void)atomic_set(&settings_test_change_count, 0);

	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 6U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_false(settings_test_read_state().writes_pending);
	zassert_equal(atomic_get(&settings_test_change_count), 0);
	zassert_mem_equal(partition, test_partition_copy, size);
}

/** @verifies FW-12 */
ZTEST(settings_service, test_value_out_of_range_or_of_no_parameter_is_refused)
{
	settings_test_clear_parameters();

	zassert_equal(
		settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE,
					       11U, SETTINGS_TEST_TIMEOUT),
		-ERANGE);
	zassert_equal(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
						     499U, SETTINGS_TEST_TIMEOUT),
		      -ERANGE);
	zassert_equal(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_COUNT, 1U,
						     SETTINGS_TEST_TIMEOUT),
		      -EINVAL);
	zassert_equal(settings_service_parameter_reset(SETTINGS_SERVICE_PARAMETER_COUNT,
						       SETTINGS_TEST_TIMEOUT),
		      -EINVAL);

	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE);
	zassert_equal(atomic_get(&settings_test_change_count), 0);
	zassert_false(settings_test_read_state().writes_pending);
}

ZTEST(settings_service, test_reset_gives_the_default_back_and_deletes_the_stored_value)
{
	uint32_t value = 0U;

	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, 3000U,
						  SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	zassert_equal(settings_test_read_value(SETTINGS_TEST_QUIESCE_KEY), 3000U);
	(void)atomic_set(&settings_test_change_count, 0);

	zassert_ok(settings_service_parameter_reset(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
						    SETTINGS_TEST_TIMEOUT));

	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS);
	zassert_false(
		settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT));
	zassert_equal(atomic_get(&settings_test_change_count), 1);

	k_sleep(SETTINGS_TEST_AFTER_WRITE_DELAY);

	zassert_equal(settings_test_read_entry(SETTINGS_TEST_QUIESCE_KEY, &value, sizeof(value)),
		      -ENOENT);
}

ZTEST(settings_service, test_reset_of_a_parameter_at_its_default_changes_nothing)
{
	settings_test_clear_parameters();

	zassert_ok(settings_service_parameter_reset(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME,
						    SETTINGS_TEST_TIMEOUT));

	zassert_equal(atomic_get(&settings_test_change_count), 0);
	zassert_false(settings_test_read_state().writes_pending);
}

ZTEST(settings_service, test_reset_all_gives_every_default_back)
{
	uint32_t value = 0U;

	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 9U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 99U,
						  SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_ok(settings_service_parameter_reset_all(SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	for (size_t index = 0U; index < (size_t)SETTINGS_SERVICE_PARAMETER_COUNT; index++) {
		const enum settings_service_parameter parameter =
			(enum settings_service_parameter)index;

		zassert_equal(settings_service_parameter_get(parameter),
			      settings_service_parameter_information(parameter)->default_value);
		zassert_false(settings_service_parameter_is_stored(parameter));
	}
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_FAULTS_KEY, &value, sizeof(value)),
		      -ENOENT);
	zassert_equal(
		settings_test_read_entry(SETTINGS_TEST_STABLE_BOOT_KEY, &value, sizeof(value)),
		-ENOENT);
}

/**
 * @brief Check the last change of a parameter recorded in the security event log.
 *
 * @param parameter Parameter.
 * @param value Expected new value.
 * @param change Expected change.
 */
static void test_expect_recorded_change(enum settings_service_parameter parameter, uint32_t value,
					enum security_log_parameter_change change)
{
	struct test_security_log_report report;

	zassert_true(test_security_log_reports_last_of(SECURITY_LOG_EVENT_PARAMETER_CHANGED,
						       (uint8_t)parameter, &report),
		     "no change of parameter %d recorded", parameter);
	zassert_equal(report.value, value);
	zassert_equal(report.value2, change);
}

/** @verifies FW-25 */
ZTEST(settings_service, test_every_change_and_only_a_change_is_recorded_in_the_security_log)
{
	settings_test_clear_parameters();

	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, 3000U,
						  SETTINGS_TEST_TIMEOUT));
	zassert_equal(test_security_log_reports_count(), 1U);
	test_expect_recorded_change(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, 3000U,
				    SECURITY_LOG_PARAMETER_CHANGE_SET);

	/* Nothing changes: the same value, a value out of range, a reset at the default. */
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, 3000U,
						  SETTINGS_TEST_TIMEOUT));
	zassert_equal(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
						     499U, SETTINGS_TEST_TIMEOUT),
		      -ERANGE);
	zassert_ok(settings_service_parameter_reset(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME,
						    SETTINGS_TEST_TIMEOUT));
	zassert_equal(test_security_log_reports_count(), 1U);

	zassert_ok(settings_service_parameter_reset(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
						    SETTINGS_TEST_TIMEOUT));
	zassert_equal(test_security_log_reports_count(), 2U);
	test_expect_recorded_change(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
				    CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS,
				    SECURITY_LOG_PARAMETER_CHANGE_DEFAULT);

	/* A reset of every parameter records the parameters that change only. */
	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 9U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 99U,
						  SETTINGS_TEST_TIMEOUT));
	test_security_log_reports_reset();
	zassert_ok(settings_service_parameter_reset_all(SETTINGS_TEST_TIMEOUT));
	zassert_equal(test_security_log_reports_count(), 2U);
	test_expect_recorded_change(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE,
				    CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE,
				    SECURITY_LOG_PARAMETER_CHANGE_DEFAULT);
	test_expect_recorded_change(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME,
				    CONFIG_TESSERA_SETTINGS_SERVICE_STABLE_BOOT_TIME_S,
				    SECURITY_LOG_PARAMETER_CHANGE_DEFAULT);
}

ZTEST(settings_service, test_flush_writes_at_once)
{
	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 77U,
						  SETTINGS_TEST_TIMEOUT));

	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_equal(settings_test_read_value(SETTINGS_TEST_STABLE_BOOT_KEY), 77U);
	zassert_false(settings_test_read_state().writes_pending);
}

/** @verifies FW-12 */
ZTEST(settings_service, test_stored_values_survive_a_remount)
{
	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 7U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT, 0U,
						  SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	settings_test_remount();

	zassert_equal(settings_test_read_value(SETTINGS_TEST_FAULTS_KEY), 7U);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_INACTIVITY_KEY), 0U);
}

ZTEST(settings_service, test_reboot_writes_the_pending_changes_at_once)
{
	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, 9000U,
						  SETTINGS_TEST_TIMEOUT));

	zassert_false(settings_test_read_state().quiesced);

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_REBOOT, false);

	zassert_equal(settings_test_read_value(SETTINGS_TEST_QUIESCE_KEY), 9000U);
	zassert_false(settings_test_read_state().writes_pending);
	zassert_true(settings_test_read_state().quiesced);

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	zassert_false(settings_test_read_state().quiesced);
}

ZTEST(settings_service, test_quiesce_with_nothing_pending_ends_at_once)
{
	settings_test_clear_parameters();

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF, false);
	zassert_true(settings_test_read_state().quiesced);

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	zassert_false(settings_test_read_state().quiesced);
}

ZTEST(settings_service, test_erase_removes_every_value_from_the_flash)
{
	const uint32_t other_user_value = 86397U;
	struct settings_state_message state;
	uint32_t value = 0U;
	uint8_t schema = 0U;

	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						  TEST_INACTIVITY_LAST, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_save_one(SETTINGS_TEST_OTHER_USER_KEY, &other_user_value,
				     sizeof(other_user_value)));
	zassert_true(settings_test_partition_holds(TEST_INACTIVITY_LAST));
	(void)atomic_set(&settings_test_change_count, 0);

	zassert_ok(settings_service_erase(SETTINGS_TEST_TIMEOUT));

	state = settings_test_read_state();
	zassert_true(state.healthy);
	zassert_equal(state.storage, SETTINGS_SERVICE_STORAGE_ERASED);
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S);
	zassert_equal(atomic_get(&settings_test_change_count), 1);
	zassert_false(settings_test_partition_holds(TEST_INACTIVITY_LAST));
	zassert_false(settings_test_partition_holds(other_user_value));
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_OTHER_USER_KEY, &value, sizeof(value)),
		      -ENOENT);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      sizeof(schema));
	zassert_equal(schema, 1U);

	/* The erased storage takes new values. */
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 33U,
						  SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	zassert_equal(settings_test_read_value(SETTINGS_TEST_STABLE_BOOT_KEY), 33U);
}

ZTEST(settings_service, test_each_erase_is_counted_and_published)
{
	const uint32_t before = settings_test_read_state().erase_count;

	for (uint32_t erase = 1U; erase <= 2U; erase++) {
		zassert_ok(settings_service_erase(SETTINGS_TEST_TIMEOUT));
		zassert_equal(settings_test_read_state().erase_count, before + erase);
	}
}

ZTEST(settings_service, test_save_of_another_user_during_an_erase_waits_for_its_end)
{
	settings_test_clear_parameters();
	(void)atomic_set(&settings_test_other_save_ended_before_erase, 0);
	(void)atomic_set(&settings_test_save_during_next_erase, 1);

	zassert_ok(settings_service_erase(SETTINGS_TEST_TIMEOUT));

	zassert_ok(settings_test_wait_for_other_save());
	zassert_equal(atomic_get(&settings_test_other_save_ended_before_erase), 0,
		      "the save ran while the storage was erased");
	zassert_equal(settings_test_read_value(SETTINGS_TEST_OTHER_USER_KEY),
		      SETTINGS_TEST_OTHER_SAVE_VALUE);
}

#endif /* CONFIG_SETTINGS_TEST_STORAGE_EMPTY && CONFIG_SETTINGS_TEST_APPLICATION_RUNS */
