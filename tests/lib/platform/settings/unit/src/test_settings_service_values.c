/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the parameters of the settings service: the table of the released parameters,
 * which a later firmware may only extend, the values in use, the keys and the entries of the
 * storage.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/settings_service.h>

#include "settings_service_internal.h"

/** A parameter as released: its identifier, name and range never change, the range only widens. */
struct test_released_parameter {
	/** Identifier. */
	enum settings_service_parameter parameter;
	/** Identifier as a number, fixed for good. */
	unsigned int identifier;
	/** Name: the last element of its key. */
	const char *name;
	/** Smallest value that the release accepts. */
	uint32_t minimum;
	/** Largest value that the release accepts. */
	uint32_t maximum;
};

/**
 * The released parameters. A new parameter is appended here; an entry is never changed, so a
 * firmware that reorders, renames or narrows a parameter fails this test.
 */
static const struct test_released_parameter test_released_parameters[] = {
	{SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 0U, "faults_before_quarantine", 2U,
	 10U},
	{SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 1U, "stable_boot_time_s", 10U, 600U},
	{SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT, 2U, "inactivity_timeout_s", 0U, 86400U},
	{SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, 3U, "quiesce_timeout_ms", 500U, 10000U},
};

/** A valid value of each parameter, other than its default. */
static const uint32_t test_other_values[SETTINGS_SERVICE_PARAMETER_COUNT] = {
	[SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE] = 5U,
	[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME] = 30U,
	[SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT] = 0U,
	[SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT] = 750U,
};

/** Loaded content of the tests. */
static struct settings_service_loaded test_loaded;

/**
 * @brief Give every parameter its default back in use, and clear the loaded content.
 *
 * @param fixture Unused.
 */
static void test_before(void *fixture)
{
	struct settings_service_values defaults;

	ARG_UNUSED(fixture);

	settings_service_values_set_defaults(&defaults);
	settings_service_values_apply(&defaults);

	settings_service_values_set_defaults(&test_loaded.values);
	test_loaded.ignored = 0U;
	test_loaded.schema_found = false;
	test_loaded.schema = 0U;
}

ZTEST_SUITE(settings_service_values, NULL, NULL, test_before, NULL, NULL);

/**
 * @brief Take a parameter entry of a 32-bit value.
 *
 * @param name Name of the parameter.
 * @param value Value of the entry.
 *
 * @return Kind of the entry.
 */
static enum settings_service_entry test_accept_value(const char *name, uint32_t value)
{
	char entry_name[SETTINGS_SERVICE_KEY_SIZE];
	uint8_t data[sizeof(value)];

	(void)snprintf(entry_name, sizeof(entry_name), "%s/%s", SETTINGS_SERVICE_PARAMETER_TREE,
		       name);
	(void)memcpy(data, &value, sizeof(value));

	return settings_service_values_accept(&test_loaded, entry_name, sizeof(value),
					      (int)sizeof(value), data);
}

/** @verifies FW-12 */
ZTEST(settings_service_values, test_released_parameters_keep_identifier_name_and_range)
{
	zassert_true(SETTINGS_SERVICE_PARAMETER_COUNT >= ARRAY_SIZE(test_released_parameters));

	for (size_t index = 0U; index < ARRAY_SIZE(test_released_parameters); index++) {
		const struct test_released_parameter *released = &test_released_parameters[index];
		const struct settings_service_parameter_information *information =
			settings_service_parameter_information(released->parameter);

		zassert_equal((unsigned int)released->parameter, released->identifier,
			      "identifier of %s", released->name);
		zassert_not_null(information);
		zassert_str_equal(information->name, released->name);
		zassert_true(information->minimum <= released->minimum, "range of %s narrowed",
			     released->name);
		zassert_true(information->maximum >= released->maximum, "range of %s narrowed",
			     released->name);
	}
}

/** @verifies FW-12 */
ZTEST(settings_service_values, test_every_default_is_in_its_range)
{
	for (size_t index = 0U; index < (size_t)SETTINGS_SERVICE_PARAMETER_COUNT; index++) {
		const enum settings_service_parameter parameter =
			(enum settings_service_parameter)index;
		const struct settings_service_parameter_information *information =
			settings_service_parameter_information(parameter);

		zassert_not_null(information);
		zassert_true(
			settings_service_values_is_valid(parameter, information->default_value),
			"default of %s", information->name);
	}
}

ZTEST(settings_service_values, test_defaults_come_from_kconfig)
{
	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE);
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME),
		      CONFIG_TESSERA_SETTINGS_SERVICE_STABLE_BOOT_TIME_S);
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S);
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS);
	zassert_false(settings_service_parameter_is_stored(
		SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE));
}

/** @verifies FW-12 */
ZTEST(settings_service_values, test_range_limits_are_valid_and_values_beyond_are_not)
{
	const struct settings_service_parameter_information *information =
		settings_service_parameter_information(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT);

	zassert_true(settings_service_values_is_valid(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
						      information->minimum));
	zassert_true(settings_service_values_is_valid(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
						      information->maximum));
	zassert_false(settings_service_values_is_valid(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
						       information->minimum - 1U));
	zassert_false(settings_service_values_is_valid(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
						       information->maximum + 1U));
	zassert_false(settings_service_values_is_valid(SETTINGS_SERVICE_PARAMETER_COUNT, 1U));
}

ZTEST(settings_service_values, test_unknown_parameter_has_no_information_and_no_value)
{
	zassert_is_null(settings_service_parameter_information(SETTINGS_SERVICE_PARAMETER_COUNT));
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_COUNT), 0U);
	zassert_false(settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_COUNT));
}

ZTEST(settings_service_values, test_parameters_are_found_by_their_whole_name)
{
	enum settings_service_parameter parameter = SETTINGS_SERVICE_PARAMETER_COUNT;
	static const char name[] = "stable_boot_time_s and more";

	zassert_ok(settings_service_parameter_find(name, strlen("stable_boot_time_s"), &parameter));
	zassert_equal(parameter, SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME);

	zassert_equal(settings_service_parameter_find(name, strlen("stable_boot"), &parameter),
		      -ENOENT);
	zassert_equal(settings_service_parameter_find(name, strlen(name), &parameter), -ENOENT);
	zassert_equal(settings_service_parameter_find("", 0U, &parameter), -ENOENT);
}

ZTEST(settings_service_values, test_applied_values_are_the_ones_in_use)
{
	struct settings_service_values values;
	struct settings_service_values read_back;

	settings_service_values_set_defaults(&values);
	(void)memcpy(values.values, test_other_values, sizeof(values.values));
	values.stored = BIT(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME);
	settings_service_values_apply(&values);

	for (size_t index = 0U; index < (size_t)SETTINGS_SERVICE_PARAMETER_COUNT; index++) {
		zassert_equal(
			settings_service_parameter_get((enum settings_service_parameter)index),
			test_other_values[index]);
	}
	zassert_true(
		settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME));
	zassert_false(
		settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT));

	settings_service_values_read(&read_back);
	zassert_mem_equal(&read_back, &values, sizeof(values));
}

ZTEST(settings_service_values, test_key_is_the_tree_the_subtree_and_the_name)
{
	char key[SETTINGS_SERVICE_KEY_SIZE];

	zassert_ok(settings_service_values_key(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE,
					       key, sizeof(key)));
	zassert_str_equal(key, "tessera/parameter/faults_before_quarantine");

	zassert_equal(settings_service_values_key(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, key,
						  strlen("tessera/parameter/quiesce_timeout_ms")),
		      -ENOBUFS);
	zassert_equal(
		settings_service_values_key(SETTINGS_SERVICE_PARAMETER_COUNT, key, sizeof(key)),
		-EINVAL);
}

ZTEST(settings_service_values, test_every_key_fits_the_key_buffer)
{
	char key[SETTINGS_SERVICE_KEY_SIZE];

	for (size_t index = 0U; index < (size_t)SETTINGS_SERVICE_PARAMETER_COUNT; index++) {
		zassert_ok(settings_service_values_key((enum settings_service_parameter)index, key,
						       sizeof(key)));
	}
}

/** @verifies FW-12 */
ZTEST(settings_service_values, test_valid_stored_value_overrides_the_default)
{
	zassert_equal(test_accept_value("stable_boot_time_s", 30U),
		      SETTINGS_SERVICE_ENTRY_PARAMETER);

	zassert_equal(test_loaded.values.values[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME], 30U);
	zassert_equal(test_loaded.values.stored, BIT(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME));
	zassert_equal(test_loaded.ignored, 0U);
}

/** @verifies FW-12 */
ZTEST(settings_service_values, test_stored_value_out_of_range_is_ignored)
{
	zassert_equal(test_accept_value("quiesce_timeout_ms", 10001U),
		      SETTINGS_SERVICE_ENTRY_PARAMETER_IGNORED);

	zassert_equal(test_loaded.values.values[SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT],
		      CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS);
	zassert_equal(test_loaded.values.stored, 0U);
	zassert_equal(test_loaded.ignored, BIT(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT));
}

ZTEST(settings_service_values, test_stored_value_of_another_size_is_ignored)
{
	const uint8_t data[2] = {0x05U, 0x00U};

	zassert_equal(settings_service_values_accept(&test_loaded,
						     "parameter/faults_before_quarantine",
						     sizeof(data), (int)sizeof(data), data),
		      SETTINGS_SERVICE_ENTRY_PARAMETER_IGNORED);
	zassert_equal(test_loaded.values.stored, 0U);
	zassert_equal(test_loaded.ignored,
		      BIT(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE));
}

ZTEST(settings_service_values, test_stored_value_that_cannot_be_read_is_ignored)
{
	const uint8_t data[sizeof(uint32_t)] = {0x05U};

	zassert_equal(settings_service_values_accept(&test_loaded,
						     "parameter/faults_before_quarantine",
						     sizeof(data), -EIO, data),
		      SETTINGS_SERVICE_ENTRY_PARAMETER_IGNORED);
	zassert_equal(
		test_loaded.values.values[SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE],
		CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE);
	zassert_equal(test_loaded.values.stored, 0U);
}

ZTEST(settings_service_values, test_keys_of_another_firmware_are_unknown)
{
	const uint8_t data[sizeof(uint32_t)] = {0x01U};

	zassert_equal(test_accept_value("future_parameter", 1U), SETTINGS_SERVICE_ENTRY_UNKNOWN);
	zassert_equal(settings_service_values_accept(&test_loaded, "event/1", sizeof(data),
						     (int)sizeof(data), data),
		      SETTINGS_SERVICE_ENTRY_UNKNOWN);
	zassert_equal(settings_service_values_accept(&test_loaded, "parameter", sizeof(data),
						     (int)sizeof(data), data),
		      SETTINGS_SERVICE_ENTRY_UNKNOWN);

	zassert_equal(test_loaded.values.stored, 0U);
	zassert_equal(test_loaded.ignored, 0U);
	zassert_false(test_loaded.schema_found);
}

ZTEST(settings_service_values, test_schema_version_is_one_byte)
{
	const uint8_t schema = 7U;
	const uint8_t wide_schema[2] = {7U, 0U};

	zassert_equal(settings_service_values_accept(&test_loaded, "schema", sizeof(wide_schema),
						     (int)sizeof(wide_schema), wide_schema),
		      SETTINGS_SERVICE_ENTRY_UNKNOWN);
	zassert_false(test_loaded.schema_found);

	zassert_equal(settings_service_values_accept(&test_loaded, "schema", sizeof(schema), -EIO,
						     &schema),
		      SETTINGS_SERVICE_ENTRY_UNKNOWN);
	zassert_false(test_loaded.schema_found);

	zassert_equal(settings_service_values_accept(&test_loaded, "schema", sizeof(schema),
						     (int)sizeof(schema), &schema),
		      SETTINGS_SERVICE_ENTRY_SCHEMA);
	zassert_true(test_loaded.schema_found);
	zassert_equal(test_loaded.schema, schema);
}
