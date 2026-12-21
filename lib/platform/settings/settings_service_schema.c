/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup settings_service
 * @brief Settings service: schema version of the storage and migration of the values.
 *
 * A new parameter does not change the schema: an older firmware ignores its key. The schema
 * rises only when values must change, and each rise has a migration step. The migration runs on
 * the values in RAM; the module writes its result once the application runs, so that an image in
 * test mode never changes the storage.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include "settings_service_internal.h"

/**
 * @brief Decide what to do with the schema of the storage.
 *
 * @param found A schema version was read.
 * @param stored_schema Schema version read, if found.
 * @param current_schema Schema version of this firmware.
 *
 * @return The action.
 */
enum settings_service_schema_action
settings_service_schema_action(bool found, uint8_t stored_schema, uint8_t current_schema)
{
	if (!found) {
		return SETTINGS_SERVICE_SCHEMA_ACTION_CREATE;
	}
	if (stored_schema < current_schema) {
		return SETTINGS_SERVICE_SCHEMA_ACTION_MIGRATE;
	}
	if (stored_schema > current_schema) {
		return SETTINGS_SERVICE_SCHEMA_ACTION_NEWER;
	}

	return SETTINGS_SERVICE_SCHEMA_ACTION_KEEP;
}

/**
 * @brief Find the migration step of a schema version.
 *
 * @param schema Schema version to migrate from.
 * @param steps Migration steps.
 * @param step_count Number of steps.
 *
 * @return The step, or NULL if the version needs no change of the values.
 */
static const struct settings_service_migration_step *settings_service_schema_find_step(
	uint8_t schema, const struct settings_service_migration_step *steps, size_t step_count)
{
	for (size_t index = 0U; index < step_count; index++) {
		if (steps[index].from_schema == schema) {
			return &steps[index];
		}
	}

	return NULL;
}

/**
 * @brief Migrate values from an older schema version to the current one.
 *
 * Runs, in order, the step of each version from stored_schema up to current_schema. A version
 * without a step needs no change of the values.
 *
 * @param[in,out] values Values.
 * @param stored_schema Schema version of the values.
 * @param current_schema Schema version of this firmware, above stored_schema.
 * @param steps Migration steps, or NULL when step_count is 0.
 * @param step_count Number of steps.
 */
void settings_service_schema_migrate(struct settings_service_values *values, uint8_t stored_schema,
				     uint8_t current_schema,
				     const struct settings_service_migration_step *steps,
				     size_t step_count)
{
	for (uint8_t schema = stored_schema; schema < current_schema; schema++) {
		const struct settings_service_migration_step *step =
			settings_service_schema_find_step(schema, steps, step_count);

		if (step != NULL) {
			step->migrate(values);
		}
	}
}

/**
 * @brief Tell which parameters changed between two sets of values.
 *
 * @param before Values before, for example before a migration.
 * @param after Values after.
 *
 * @return The parameters whose value or stored bit differs, one bit per parameter.
 */
uint32_t settings_service_schema_changed(const struct settings_service_values *before,
					 const struct settings_service_values *after)
{
	uint32_t changed = (before->stored ^ after->stored);

	for (size_t index = 0U; index < ARRAY_SIZE(before->values); index++) {
		if (before->values[index] != after->values[index]) {
			changed |= BIT(index);
		}
	}

	return changed;
}
