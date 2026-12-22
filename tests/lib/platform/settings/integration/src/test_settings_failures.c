/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the settings service in Run when the storage fails: a write, a delete or
 * an erase that fails leaves the change pending and the service unhealthy until it succeeds. Also
 * a request whose caller does not wait, and a load of the whole storage by another user.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/settings_service.h>

#include "settings_test.h"

#if defined(CONFIG_SETTINGS_TEST_STORAGE_EMPTY) && defined(CONFIG_SETTINGS_TEST_APPLICATION_RUNS)

ZTEST(settings_service, test_failed_write_stays_pending_until_the_next_flush)
{
	struct settings_state_message state;
	uint32_t value = 0U;

	settings_test_clear_parameters();
	(void)atomic_set(&settings_test_failing_writes, 1);

	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 8U, SETTINGS_TEST_TIMEOUT));
	zassert_equal(settings_service_flush(SETTINGS_TEST_TIMEOUT), -EIO);

	state = settings_test_read_state();
	zassert_false(state.healthy);
	zassert_true(state.writes_pending);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_FAULTS_KEY, &value, sizeof(value)),
		      -ENOENT);

	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	state = settings_test_read_state();
	zassert_true(state.healthy);
	zassert_false(state.writes_pending);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_FAULTS_KEY), 8U);
}

ZTEST(settings_service, test_quiesce_ends_after_a_failed_write)
{
	struct settings_state_message state;

	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, 4000U,
						  SETTINGS_TEST_TIMEOUT));
	(void)atomic_set(&settings_test_failing_writes, 1);

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF, false);

	state = settings_test_read_state();
	zassert_true(state.quiesced);
	zassert_false(state.healthy);
	zassert_true(state.writes_pending);

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	zassert_equal(settings_test_read_value(SETTINGS_TEST_QUIESCE_KEY), 4000U);
}

ZTEST(settings_service, test_failed_delete_stays_pending_until_the_next_flush)
{
	uint32_t value = 0U;

	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 50U,
						  SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	(void)atomic_set(&settings_test_failing_deletes, 1);

	zassert_ok(settings_service_parameter_reset(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME,
						    SETTINGS_TEST_TIMEOUT));
	zassert_equal(settings_service_flush(SETTINGS_TEST_TIMEOUT), -EIO);

	zassert_false(settings_test_read_state().healthy);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_STABLE_BOOT_KEY), 50U);

	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_true(settings_test_read_state().healthy);
	zassert_equal(
		settings_test_read_entry(SETTINGS_TEST_STABLE_BOOT_KEY, &value, sizeof(value)),
		-ENOENT);
}

ZTEST(settings_service, test_failed_erase_keeps_the_values_and_marks_the_service_unhealthy)
{
	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						  600U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	(void)atomic_set(&settings_test_failing_erases, 1);

	zassert_equal(settings_service_erase(SETTINGS_TEST_TIMEOUT), -EIO);

	zassert_false(settings_test_read_state().healthy);
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT),
		      600U);
	zassert_equal(settings_test_read_value(SETTINGS_TEST_INACTIVITY_KEY), 600U);

	zassert_ok(settings_service_erase(SETTINGS_TEST_TIMEOUT));

	zassert_true(settings_test_read_state().healthy);
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S);
}

ZTEST(settings_service, test_failed_schema_write_after_an_erase_stays_pending)
{
	struct settings_state_message state;
	uint8_t schema = 0U;

	settings_test_clear_parameters();
	(void)atomic_set(&settings_test_failing_writes, 1);

	zassert_equal(settings_service_erase(SETTINGS_TEST_TIMEOUT), -EIO);

	state = settings_test_read_state();
	zassert_false(state.healthy);
	zassert_true(state.writes_pending);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      -ENOENT);

	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));

	zassert_true(settings_test_read_state().healthy);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      sizeof(schema));
	zassert_equal(schema, 1U);
}

ZTEST(settings_service, test_request_whose_caller_does_not_wait_still_runs)
{
	settings_test_clear_parameters();

	zassert_equal(settings_service_parameter_set(
			      SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 9U, K_NO_WAIT),
		      -EAGAIN);

	k_sleep(SETTINGS_TEST_HANDLING_TIME);
	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		9U);
}

ZTEST(settings_service, test_load_of_the_whole_storage_by_another_user_changes_no_value)
{
	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 4U, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	(void)atomic_set(&settings_test_change_count, 0);

	zassert_ok(settings_load());

	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		4U);
	zassert_equal(atomic_get(&settings_test_change_count), 0);
}

#endif /* CONFIG_SETTINGS_TEST_STORAGE_EMPTY && CONFIG_SETTINGS_TEST_APPLICATION_RUNS */
