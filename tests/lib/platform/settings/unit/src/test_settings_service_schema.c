/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the schema of the settings storage: the decision at start-up and the migration of
 * the values, with migration steps that exist in the tests only (schema 1 has none).
 */

#include <stdint.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/settings_service.h>

#include "settings_service_internal.h"

/** Schema version of a later firmware, for the tests. */
#define TEST_LATER_SCHEMA 3U

/** Order in which the steps of the tests ran: one decimal digit per step. */
static unsigned int test_step_trace;

/**
 * @brief Migration step 1 to 2 of the tests: the stable-boot time becomes minutes from seconds,
 * and stays stored.
 *
 * @param values Values.
 */
static void test_migrate_from_1(struct settings_service_values *values)
{
	test_step_trace = (test_step_trace * 10U) + 1U;
	values->values[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME] /= 60U;
}

/**
 * @brief Migration step 2 to 3 of the tests: the quiesce timeout gets a stored value.
 *
 * @param values Values.
 */
static void test_migrate_from_2(struct settings_service_values *values)
{
	test_step_trace = (test_step_trace * 10U) + 2U;
	values->values[SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT] = 3000U;
	values->stored |= BIT(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT);
}

/** Migration steps of the tests, given out of order: each step names its version. */
static const struct settings_service_migration_step test_steps[] = {
	{.from_schema = 2U, .migrate = test_migrate_from_2},
	{.from_schema = 1U, .migrate = test_migrate_from_1},
};

/** Values of the tests. */
static struct settings_service_values test_values;

/**
 * @brief Values of a firmware of schema 1: a stored stable-boot time of 120 s.
 *
 * @param fixture Unused.
 */
static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	test_step_trace = 0U;
	settings_service_values_set_defaults(&test_values);
	test_values.values[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME] = 120U;
	test_values.stored = BIT(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME);
}

ZTEST_SUITE(settings_service_schema, NULL, NULL, test_before, NULL, NULL);

ZTEST(settings_service_schema, test_storage_without_schema_is_created)
{
	zassert_equal(settings_service_schema_action(false, 0U, SETTINGS_SERVICE_SCHEMA_VERSION),
		      SETTINGS_SERVICE_SCHEMA_ACTION_CREATE);
}

ZTEST(settings_service_schema, test_schema_of_this_firmware_is_kept)
{
	zassert_equal(settings_service_schema_action(true, SETTINGS_SERVICE_SCHEMA_VERSION,
						     SETTINGS_SERVICE_SCHEMA_VERSION),
		      SETTINGS_SERVICE_SCHEMA_ACTION_KEEP);
}

ZTEST(settings_service_schema, test_older_schema_is_migrated)
{
	zassert_equal(settings_service_schema_action(true, 1U, TEST_LATER_SCHEMA),
		      SETTINGS_SERVICE_SCHEMA_ACTION_MIGRATE);
	zassert_equal(settings_service_schema_action(true, 0U, SETTINGS_SERVICE_SCHEMA_VERSION),
		      SETTINGS_SERVICE_SCHEMA_ACTION_MIGRATE);
}

ZTEST(settings_service_schema, test_newer_schema_after_a_rollback_is_left_as_it_is)
{
	zassert_equal(settings_service_schema_action(true, TEST_LATER_SCHEMA,
						     SETTINGS_SERVICE_SCHEMA_VERSION),
		      SETTINGS_SERVICE_SCHEMA_ACTION_NEWER);
}

ZTEST(settings_service_schema, test_migration_runs_every_step_in_order)
{
	settings_service_schema_migrate(&test_values, 1U, TEST_LATER_SCHEMA, test_steps,
					ARRAY_SIZE(test_steps));

	zassert_equal(test_step_trace, 12U);
	zassert_equal(test_values.values[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME], 2U);
	zassert_equal(test_values.values[SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT], 3000U);
	zassert_equal(test_values.stored, BIT(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME) |
						  BIT(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT));
}

ZTEST(settings_service_schema, test_migration_starts_at_the_stored_schema)
{
	settings_service_schema_migrate(&test_values, 2U, TEST_LATER_SCHEMA, test_steps,
					ARRAY_SIZE(test_steps));

	zassert_equal(test_step_trace, 2U);
	zassert_equal(test_values.values[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME], 120U);
}

ZTEST(settings_service_schema, test_version_without_a_step_keeps_the_values)
{
	struct settings_service_values before = test_values;

	settings_service_schema_migrate(&test_values, 0U, 1U, test_steps, ARRAY_SIZE(test_steps));
	zassert_mem_equal(&test_values, &before, sizeof(before));

	settings_service_schema_migrate(&test_values, 0U, SETTINGS_SERVICE_SCHEMA_VERSION, NULL,
					0U);
	zassert_mem_equal(&test_values, &before, sizeof(before));
	zassert_equal(test_step_trace, 0U);
}

ZTEST(settings_service_schema, test_changes_are_the_values_and_the_stored_bits_that_differ)
{
	struct settings_service_values after = test_values;

	zassert_equal(settings_service_schema_changed(&test_values, &after), 0U);

	after.values[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME] = 2U;
	after.stored |= BIT(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT);
	zassert_equal(settings_service_schema_changed(&test_values, &after),
		      BIT(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME) |
			      BIT(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT));

	after = test_values;
	after.stored = 0U;
	zassert_equal(settings_service_schema_changed(&test_values, &after),
		      BIT(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME));
}
