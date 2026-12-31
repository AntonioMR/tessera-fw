/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the settings service in the erase of the user data: the storage is erased
 * in its step, in Run and before the application has ever entered Run.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/settings_service.h>
#include <tessera/user_data_erase.h>

#include "settings_test.h"

#if defined(CONFIG_SETTINGS_TEST_STORAGE_EMPTY) && defined(CONFIG_SETTINGS_TEST_APPLICATION_RUNS)
/** The erase that the host asks for: the application runs, and the storage works. */
#define TEST_ERASE_IN_RUN
#endif

#if defined(TEST_ERASE_IN_RUN) || defined(CONFIG_SETTINGS_TEST_ERASE_AT_START)

/**
 * @brief Publish a step of the erase of the user data, as the application does, and leave the
 * service the time to handle it.
 *
 * @param step Step.
 */
static void test_publish_erase(enum user_data_erase_step step)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.user_data_erase_step = (uint8_t)step,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
	k_sleep(SETTINGS_TEST_HANDLING_TIME);
}

#endif

#if defined(TEST_ERASE_IN_RUN)

/** Value of a parameter that no other test stores. */
#define TEST_INACTIVITY 4321U

/** Value of another user of the storage, as a BLE bond. */
#define TEST_OTHER_USER_VALUE 75319U

/**
 * @brief Store a parameter and a value of another user, and leave a change pending.
 */
static void test_fill_storage(void)
{
	const uint32_t other_user_value = TEST_OTHER_USER_VALUE;

	settings_test_clear_parameters();
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						  TEST_INACTIVITY, SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	zassert_ok(settings_save_one(SETTINGS_TEST_OTHER_USER_KEY, &other_user_value,
				     sizeof(other_user_value)));
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 44U,
						  SETTINGS_TEST_TIMEOUT));
}

/** @verifies REG-08, FW-26 */
ZTEST(settings_service, test_storage_step_erases_every_value)
{
	const uint32_t erase_count = settings_test_read_state().erase_count;
	struct settings_state_message state;
	uint32_t value = 0U;

	test_fill_storage();

	test_publish_erase(USER_DATA_ERASE_STEP_BEGIN);
	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(settings_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);
	zassert_true(settings_test_partition_holds(TEST_INACTIVITY), "nothing erased yet");

	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);

	state = settings_test_read_state();
	zassert_equal(state.erase_result, USER_DATA_ERASE_RESULT_DONE);
	zassert_equal(state.storage, SETTINGS_SERVICE_STORAGE_ERASED);
	zassert_equal(state.erase_count, erase_count + 1U);
	zassert_true(state.healthy);
	zassert_false(settings_test_partition_holds(TEST_INACTIVITY));
	zassert_false(settings_test_partition_holds(TEST_OTHER_USER_VALUE));
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S);

	/* The change that waited is not written after the erase. */
	k_sleep(SETTINGS_TEST_AFTER_WRITE_DELAY);
	zassert_equal(
		settings_test_read_entry(SETTINGS_TEST_STABLE_BOOT_KEY, &value, sizeof(value)),
		-ENOENT);

	test_publish_erase(USER_DATA_ERASE_STEP_END);
	zassert_equal(settings_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
}

/** @verifies REG-08, FW-26 */
ZTEST(settings_service, test_no_parameter_changes_until_the_erase_ends)
{
	settings_test_clear_parameters();
	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);
	test_publish_erase(USER_DATA_ERASE_STEP_END);

	zassert_equal(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						     TEST_INACTIVITY, SETTINGS_TEST_TIMEOUT),
		      -ESHUTDOWN);
	zassert_equal(settings_service_parameter_reset(
			      SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT, SETTINGS_TEST_TIMEOUT),
		      -ESHUTDOWN);
	zassert_equal(settings_service_parameter_reset_all(SETTINGS_TEST_TIMEOUT), -ESHUTDOWN);
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
	zassert_false(settings_test_partition_holds(TEST_INACTIVITY));

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	zassert_ok(settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						  TEST_INACTIVITY, SETTINGS_TEST_TIMEOUT));
}

/** @verifies REG-08, FW-26 */
ZTEST(settings_service, test_failed_erase_of_the_user_data_is_reported)
{
	const uint32_t erase_count = settings_test_read_state().erase_count;

	test_fill_storage();
	(void)atomic_set(&settings_test_failing_erases, 1);

	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);

	zassert_equal(settings_test_read_state().erase_result, USER_DATA_ERASE_RESULT_FAILED);
	zassert_equal(settings_test_read_state().erase_count, erase_count);
	zassert_false(settings_test_read_state().healthy);

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	zassert_equal(settings_test_read_state().erase_result, USER_DATA_ERASE_RESULT_NONE);
	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);
	zassert_equal(settings_test_read_state().erase_result, USER_DATA_ERASE_RESULT_DONE);
	zassert_false(settings_test_partition_holds(TEST_INACTIVITY));
	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
}

/** @verifies REG-08, FW-26 */
ZTEST(settings_service, test_schema_that_is_not_written_does_not_fail_the_erase)
{
	test_fill_storage();
	(void)atomic_set(&settings_test_failing_writes, 1);

	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);

	zassert_equal(settings_test_read_state().erase_result, USER_DATA_ERASE_RESULT_DONE);
	zassert_true(settings_test_read_state().writes_pending);
	zassert_false(settings_test_partition_holds(TEST_INACTIVITY));

	settings_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	zassert_ok(settings_service_flush(SETTINGS_TEST_TIMEOUT));
}

#endif /* TEST_ERASE_IN_RUN */

#if defined(CONFIG_SETTINGS_TEST_ERASE_AT_START)

/**
 * The erase of a start-up that found its marker: the application never entered Run, and the
 * storage was half erased.
 *
 * @verifies REG-08, FW-26
 */
ZTEST(settings_service, test_erase_before_run_erases_an_unreadable_storage)
{
	uint8_t schema = 0U;

	zassert_equal(settings_test_state_at_start.storage, SETTINGS_SERVICE_STORAGE_UNREADABLE);

	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);

	zassert_equal(settings_test_read_state().erase_result, USER_DATA_ERASE_RESULT_DONE);
	zassert_equal(settings_test_read_state().storage, SETTINGS_SERVICE_STORAGE_ERASED);
	zassert_equal(settings_test_read_entry(SETTINGS_TEST_SCHEMA_KEY, &schema, sizeof(schema)),
		      sizeof(schema), "the storage is ready for the next start-up");
}

#endif /* CONFIG_SETTINGS_TEST_ERASE_AT_START */
