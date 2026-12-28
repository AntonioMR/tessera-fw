/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup settings_service
 * @brief Settings service: interface between the files of the module, and with its tests.
 */

#ifndef TESSERA_SETTINGS_SERVICE_INTERNAL_H_
#define TESSERA_SETTINGS_SERVICE_INTERNAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/settings_service.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Version of the schema of the values in the storage. It rises only with a migration step
 * (struct settings_service_migration_step): a new parameter keeps it.
 */
#define SETTINGS_SERVICE_SCHEMA_VERSION 1U

/** Root of the keys of the service in the settings storage. */
#define SETTINGS_SERVICE_TREE "tessera"

/** Name of the schema version, under SETTINGS_SERVICE_TREE: a byte. */
#define SETTINGS_SERVICE_SCHEMA_NAME "schema"

/** Subtree of the parameters, under SETTINGS_SERVICE_TREE: a 32-bit value per parameter. */
#define SETTINGS_SERVICE_PARAMETER_TREE "parameter"

/** Size of a stored parameter value, in bytes. */
#define SETTINGS_SERVICE_PARAMETER_VALUE_SIZE sizeof(uint32_t)

/** Size of the stored schema version, in bytes. */
#define SETTINGS_SERVICE_SCHEMA_SIZE sizeof(uint8_t)

/** Size of a buffer that holds the full key of every parameter, with its terminator. */
#define SETTINGS_SERVICE_KEY_SIZE 64U

/** Values of the parameters: in the storage, or in use by the service. */
struct settings_service_values {
	/** Value of each parameter. */
	uint32_t values[SETTINGS_SERVICE_PARAMETER_COUNT];
	/** Parameters with a stored value, one bit per parameter: the others have their default. */
	uint32_t stored;
};

BUILD_ASSERT(SETTINGS_SERVICE_PARAMETER_COUNT <= 32U,
	     "one bit per parameter in struct settings_service_values");

/** Content of the storage, read at start-up. */
struct settings_service_loaded {
	/** Values: a valid stored value, otherwise the default. */
	struct settings_service_values values;
	/** Parameters whose stored value was ignored: wrong size, unreadable or out of range. */
	uint32_t ignored;
	/** A schema version was read. */
	bool schema_found;
	/** Schema version read, if schema_found. */
	uint8_t schema;
};

/** Kind of an entry of the storage, under SETTINGS_SERVICE_TREE. */
enum settings_service_entry {
	/** The schema version. */
	SETTINGS_SERVICE_ENTRY_SCHEMA,
	/** A valid value of a parameter. */
	SETTINGS_SERVICE_ENTRY_PARAMETER,
	/** A value of a parameter that is ignored: wrong size, unreadable or out of range. */
	SETTINGS_SERVICE_ENTRY_PARAMETER_IGNORED,
	/** A key that this firmware does not know, written by another one: kept as it is. */
	SETTINGS_SERVICE_ENTRY_UNKNOWN,
};

/** What to do with the schema of the storage. */
enum settings_service_schema_action {
	/** The storage has the schema of this firmware. */
	SETTINGS_SERVICE_SCHEMA_ACTION_KEEP,
	/** No schema: a new or erased storage. The schema is written. */
	SETTINGS_SERVICE_SCHEMA_ACTION_CREATE,
	/** An older schema: the migration steps run, then the schema is written. */
	SETTINGS_SERVICE_SCHEMA_ACTION_MIGRATE,
	/**
	 * A newer schema, of a later firmware, as after a rollback: the known values are used, and
	 * the schema and the unknown keys are left as they are.
	 */
	SETTINGS_SERVICE_SCHEMA_ACTION_NEWER,
};

/** Migration step from a schema version to the next one. */
struct settings_service_migration_step {
	/** Schema version that the step migrates from. */
	uint8_t from_schema;
	/**
	 * Change the values from the layout of from_schema to the next one.
	 *
	 * @param values Values, changed in place: the step sets the value and the stored bit of
	 *               each parameter it changes.
	 */
	void (*migrate)(struct settings_service_values *values);
};

/**
 * @brief Tell whether a value is in the range of a parameter.
 *
 * @param parameter Parameter.
 * @param value Value.
 *
 * @retval true  The parameter exists and the value is in its range.
 * @retval false Otherwise.
 */
bool settings_service_values_is_valid(enum settings_service_parameter parameter, uint32_t value);

/**
 * @brief Give every parameter its default, without a stored value.
 *
 * @param[out] values Values.
 */
void settings_service_values_set_defaults(struct settings_service_values *values);

/**
 * @brief Make values the ones in use: settings_service_parameter_get() returns them.
 *
 * Called on the queue of the module only.
 *
 * @param values Values.
 */
void settings_service_values_apply(const struct settings_service_values *values);

/**
 * @brief Read the values in use.
 *
 * @param[out] values Values.
 */
void settings_service_values_read(struct settings_service_values *values);

/**
 * @brief Write the key of a parameter: tessera/parameter/\<name\>.
 *
 * @param parameter Parameter.
 * @param[out] key Key, terminated.
 * @param size Size of the key buffer. SETTINGS_SERVICE_KEY_SIZE holds every key.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such parameter.
 * @retval -ENOBUFS The buffer is too small.
 */
int settings_service_values_key(enum settings_service_parameter parameter, char *key, size_t size);

/**
 * @brief Take an entry of the storage into the loaded content.
 *
 * @param[in,out] loaded Loaded content.
 * @param name Name of the entry under SETTINGS_SERVICE_TREE, terminated.
 * @param stored_length Length of the entry in the storage.
 * @param read_result Bytes read from the entry into data, or a negative error of the read.
 * @param data Bytes read.
 *
 * @return Kind of the entry.
 */
enum settings_service_entry settings_service_values_accept(struct settings_service_loaded *loaded,
							   const char *name, size_t stored_length,
							   int read_result, const uint8_t *data);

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
settings_service_schema_action(bool found, uint8_t stored_schema, uint8_t current_schema);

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
				     size_t step_count);

/**
 * @brief Tell which parameters changed between two sets of values.
 *
 * @param before Values before, for example before a migration.
 * @param after Values after.
 *
 * @return The parameters whose value or stored bit differs, one bit per parameter.
 */
uint32_t settings_service_schema_changed(const struct settings_service_values *before,
					 const struct settings_service_values *after);

/**
 * @brief Mount the settings storage.
 *
 * @retval 0  The storage is mounted.
 * @retval <0 The storage cannot be mounted, for example because its content is corrupted.
 */
int settings_service_storage_mount(void);

/**
 * @brief Read the entries of the service from the mounted storage.
 *
 * @param[out] loaded Loaded content. The parameters without a valid stored value have their
 *                    default.
 *
 * @retval 0  Success.
 * @retval <0 The storage cannot be read.
 */
int settings_service_storage_load(struct settings_service_loaded *loaded);

/**
 * @brief Write the schema version to the storage.
 *
 * @param schema Schema version.
 *
 * @retval 0  Success.
 * @retval <0 Error of the settings storage.
 */
int settings_service_storage_write_schema(uint8_t schema);

/**
 * @brief Write the value of a parameter to the storage.
 *
 * @param parameter Parameter.
 * @param value Value.
 *
 * @retval 0  Success, also when the storage already holds the value.
 * @retval <0 Error of the settings storage.
 */
int settings_service_storage_write_parameter(enum settings_service_parameter parameter,
					     uint32_t value);

/**
 * @brief Delete the stored value of a parameter.
 *
 * @param parameter Parameter.
 *
 * @retval 0  Success, also when no value is stored.
 * @retval <0 Error of the settings storage.
 */
int settings_service_storage_delete_parameter(enum settings_service_parameter parameter);

/**
 * @brief Erase every page of the storage partition and mount the empty storage.
 *
 * Works whether the storage is mounted or not. The other users of the storage wait for the end of
 * the erase before they save, delete or load.
 *
 * @retval 0  Success.
 * @retval <0 The erase or the mount failed.
 */
int settings_service_storage_erase(void);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_SETTINGS_SERVICE_INTERNAL_H_ */
