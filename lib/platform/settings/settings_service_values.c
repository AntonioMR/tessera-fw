/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup settings_service
 * @brief Settings service: the parameters, their values in use and the entries of the storage.
 *
 * See <tessera/settings_service.h>. Nothing here uses the settings storage, so the functions
 * are tested on their own.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>

#include <tessera/settings_service.h>

#include "settings_service_internal.h"

/** Smallest number of faults before quarantine: one fault may be chance. */
#define SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE_MINIMUM 2U

/** Largest number of faults before quarantine. */
#define SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE_MAXIMUM 10U

/** Shortest stable-boot time, in seconds. */
#define SETTINGS_SERVICE_STABLE_BOOT_TIME_MINIMUM 10U

/** Longest stable-boot time, in seconds. */
#define SETTINGS_SERVICE_STABLE_BOOT_TIME_MAXIMUM 600U

/** Shortest inactivity timeout, in seconds: 0 disables deep sleep. */
#define SETTINGS_SERVICE_INACTIVITY_TIMEOUT_MINIMUM 0U

/** Longest inactivity timeout, in seconds: 24 h. */
#define SETTINGS_SERVICE_INACTIVITY_TIMEOUT_MAXIMUM 86400U

/** Shortest quiesce timeout, in milliseconds. */
#define SETTINGS_SERVICE_QUIESCE_TIMEOUT_MINIMUM 500U

/** Longest quiesce timeout, in milliseconds. */
#define SETTINGS_SERVICE_QUIESCE_TIMEOUT_MAXIMUM 10000U

/** Name of a parameter entry under SETTINGS_SERVICE_TREE, before the name of the parameter. */
#define SETTINGS_SERVICE_PARAMETER_PREFIX SETTINGS_SERVICE_PARAMETER_TREE "/"

/** Length of SETTINGS_SERVICE_PARAMETER_PREFIX. */
#define SETTINGS_SERVICE_PARAMETER_PREFIX_LENGTH (sizeof(SETTINGS_SERVICE_PARAMETER_PREFIX) - 1U)

/**
 * @brief Description of a parameter, an entry of settings_service_values_parameters.
 *
 * @param _name Name of the parameter.
 * @param _default Default value.
 * @param _minimum Smallest valid value.
 * @param _maximum Largest valid value.
 */
#define SETTINGS_SERVICE_VALUES_PARAMETER(_name, _default, _minimum, _maximum)                     \
	{.name = (_name), .default_value = (_default), .minimum = (_minimum), .maximum = (_maximum)}

/**
 * Description of each parameter. An entry, once released, keeps its name and its type, and its
 * range may only widen (<tessera/settings_service.h>).
 */
static const struct settings_service_parameter_information
	settings_service_values_parameters[SETTINGS_SERVICE_PARAMETER_COUNT] = {
		[SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE] =
			SETTINGS_SERVICE_VALUES_PARAMETER(
				"faults_before_quarantine",
				CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE,
				SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE_MINIMUM,
				SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE_MAXIMUM),
		[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME] = SETTINGS_SERVICE_VALUES_PARAMETER(
			"stable_boot_time_s", CONFIG_TESSERA_SETTINGS_SERVICE_STABLE_BOOT_TIME_S,
			SETTINGS_SERVICE_STABLE_BOOT_TIME_MINIMUM,
			SETTINGS_SERVICE_STABLE_BOOT_TIME_MAXIMUM),
		[SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT] = SETTINGS_SERVICE_VALUES_PARAMETER(
			"inactivity_timeout_s",
			CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S,
			SETTINGS_SERVICE_INACTIVITY_TIMEOUT_MINIMUM,
			SETTINGS_SERVICE_INACTIVITY_TIMEOUT_MAXIMUM),
		[SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT] = SETTINGS_SERVICE_VALUES_PARAMETER(
			"quiesce_timeout_ms", CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS,
			SETTINGS_SERVICE_QUIESCE_TIMEOUT_MINIMUM,
			SETTINGS_SERVICE_QUIESCE_TIMEOUT_MAXIMUM),
};

BUILD_ASSERT((CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE >=
	      SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE_MINIMUM) &&
		     (CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE <=
		      SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE_MAXIMUM),
	     "default of faults_before_quarantine outside its range");
BUILD_ASSERT((CONFIG_TESSERA_SETTINGS_SERVICE_STABLE_BOOT_TIME_S >=
	      SETTINGS_SERVICE_STABLE_BOOT_TIME_MINIMUM) &&
		     (CONFIG_TESSERA_SETTINGS_SERVICE_STABLE_BOOT_TIME_S <=
		      SETTINGS_SERVICE_STABLE_BOOT_TIME_MAXIMUM),
	     "default of stable_boot_time_s outside its range");
BUILD_ASSERT(CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S <=
		     SETTINGS_SERVICE_INACTIVITY_TIMEOUT_MAXIMUM,
	     "default of inactivity_timeout_s outside its range");
BUILD_ASSERT((CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS >=
	      SETTINGS_SERVICE_QUIESCE_TIMEOUT_MINIMUM) &&
		     (CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS <=
		      SETTINGS_SERVICE_QUIESCE_TIMEOUT_MAXIMUM),
	     "default of quiesce_timeout_ms outside its range");

/** Value in use of each parameter: the default until the module applies other values. */
static atomic_t settings_service_values_current[SETTINGS_SERVICE_PARAMETER_COUNT] = {
	[SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE] =
		ATOMIC_INIT(CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE),
	[SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME] =
		ATOMIC_INIT(CONFIG_TESSERA_SETTINGS_SERVICE_STABLE_BOOT_TIME_S),
	[SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT] =
		ATOMIC_INIT(CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S),
	[SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT] =
		ATOMIC_INIT(CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS),
};

/** Parameters with a stored value in use, one bit per parameter. */
static atomic_t settings_service_values_stored = ATOMIC_INIT(0);

/**
 * @brief Tell whether a parameter exists.
 *
 * @param parameter Parameter.
 *
 * @retval true  It exists.
 * @retval false It does not.
 */
static bool settings_service_values_exists(enum settings_service_parameter parameter)
{
	return ((unsigned int)parameter < (unsigned int)SETTINGS_SERVICE_PARAMETER_COUNT);
}

/**
 * @brief Get the description of a parameter.
 *
 * @param parameter Parameter.
 *
 * @return Its description, or NULL if there is no such parameter.
 */
const struct settings_service_parameter_information *
settings_service_parameter_information(enum settings_service_parameter parameter)
{
	if (!settings_service_values_exists(parameter)) {
		return NULL;
	}

	return &settings_service_values_parameters[parameter];
}

/**
 * @brief Find a parameter by its name.
 *
 * @param name Name of the parameter, not terminated.
 * @param length Length of the name.
 * @param[out] parameter The parameter.
 *
 * @retval 0       Found.
 * @retval -ENOENT No parameter has this name.
 */
int settings_service_parameter_find(const char *name, size_t length,
				    enum settings_service_parameter *parameter)
{
	for (size_t index = 0U; index < ARRAY_SIZE(settings_service_values_parameters); index++) {
		const char *candidate = settings_service_values_parameters[index].name;

		if ((strlen(candidate) == length) && (strncmp(candidate, name, length) == 0)) {
			*parameter = (enum settings_service_parameter)index;
			return 0;
		}
	}

	return -ENOENT;
}

/**
 * @brief Get the value of a parameter.
 *
 * Reads the value in the context of the caller. Before the service starts, or when it does not
 * run, the value is the default.
 *
 * @param parameter Parameter.
 *
 * @return Its value, or 0 if there is no such parameter.
 */
uint32_t settings_service_parameter_get(enum settings_service_parameter parameter)
{
	if (!settings_service_values_exists(parameter)) {
		return 0U;
	}

	return (uint32_t)atomic_get(&settings_service_values_current[parameter]);
}

/**
 * @brief Tell whether a parameter has a stored value, which overrides its default.
 *
 * @param parameter Parameter.
 *
 * @retval true  The value was set and not reset, or read from the storage.
 * @retval false The parameter has its default, or there is no such parameter.
 */
bool settings_service_parameter_is_stored(enum settings_service_parameter parameter)
{
	if (!settings_service_values_exists(parameter)) {
		return false;
	}

	return atomic_test_bit(&settings_service_values_stored, (int)parameter);
}

/**
 * @brief Tell whether a value is in the range of a parameter.
 *
 * @param parameter Parameter.
 * @param value Value.
 *
 * @retval true  The parameter exists and the value is in its range.
 * @retval false Otherwise.
 */
bool settings_service_values_is_valid(enum settings_service_parameter parameter, uint32_t value)
{
	const struct settings_service_parameter_information *information =
		settings_service_parameter_information(parameter);

	return (information != NULL) && (value >= information->minimum) &&
	       (value <= information->maximum);
}

/**
 * @brief Give every parameter its default, without a stored value.
 *
 * @param[out] values Values.
 */
void settings_service_values_set_defaults(struct settings_service_values *values)
{
	for (size_t index = 0U; index < ARRAY_SIZE(settings_service_values_parameters); index++) {
		values->values[index] = settings_service_values_parameters[index].default_value;
	}
	values->stored = 0U;
}

/**
 * @brief Make values the ones in use: settings_service_parameter_get() returns them.
 *
 * Called on the queue of the module only.
 *
 * @param values Values.
 */
void settings_service_values_apply(const struct settings_service_values *values)
{
	for (size_t index = 0U; index < ARRAY_SIZE(settings_service_values_current); index++) {
		(void)atomic_set(&settings_service_values_current[index],
				 (atomic_val_t)values->values[index]);
	}
	(void)atomic_set(&settings_service_values_stored, (atomic_val_t)values->stored);
}

/**
 * @brief Read the values in use.
 *
 * @param[out] values Values.
 */
void settings_service_values_read(struct settings_service_values *values)
{
	for (size_t index = 0U; index < ARRAY_SIZE(settings_service_values_current); index++) {
		values->values[index] =
			(uint32_t)atomic_get(&settings_service_values_current[index]);
	}
	values->stored = (uint32_t)atomic_get(&settings_service_values_stored);
}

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
int settings_service_values_key(enum settings_service_parameter parameter, char *key, size_t size)
{
	const struct settings_service_parameter_information *information =
		settings_service_parameter_information(parameter);
	int length;

	if (information == NULL) {
		return -EINVAL;
	}

	length = snprintf(key, size, "%s/%s%s", SETTINGS_SERVICE_TREE,
			  SETTINGS_SERVICE_PARAMETER_PREFIX, information->name);
	if ((length < 0) || ((size_t)length >= size)) {
		return -ENOBUFS;
	}

	return 0;
}

/**
 * @brief Take a parameter entry of the storage into the loaded content.
 *
 * @param[in,out] loaded Loaded content.
 * @param parameter_name Name of the parameter, terminated.
 * @param stored_length Length of the entry in the storage.
 * @param read_result Bytes read from the entry into data, or a negative error of the read.
 * @param data Bytes read.
 *
 * @return Kind of the entry: a valid or an ignored parameter value, or an unknown key.
 */
static enum settings_service_entry
settings_service_values_accept_parameter(struct settings_service_loaded *loaded,
					 const char *parameter_name, size_t stored_length,
					 int read_result, const uint8_t *data)
{
	enum settings_service_parameter parameter;
	uint32_t value;

	if (settings_service_parameter_find(parameter_name, strlen(parameter_name), &parameter) !=
	    0) {
		return SETTINGS_SERVICE_ENTRY_UNKNOWN;
	}

	if ((stored_length != SETTINGS_SERVICE_PARAMETER_VALUE_SIZE) ||
	    (read_result != (int)SETTINGS_SERVICE_PARAMETER_VALUE_SIZE)) {
		loaded->ignored |= BIT(parameter);
		return SETTINGS_SERVICE_ENTRY_PARAMETER_IGNORED;
	}

	(void)memcpy(&value, data, sizeof(value));
	if (!settings_service_values_is_valid(parameter, value)) {
		loaded->ignored |= BIT(parameter);
		return SETTINGS_SERVICE_ENTRY_PARAMETER_IGNORED;
	}

	loaded->values.values[parameter] = value;
	loaded->values.stored |= BIT(parameter);
	loaded->ignored &= ~BIT(parameter);

	return SETTINGS_SERVICE_ENTRY_PARAMETER;
}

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
							   int read_result, const uint8_t *data)
{
	if (strcmp(name, SETTINGS_SERVICE_SCHEMA_NAME) == 0) {
		if ((stored_length != SETTINGS_SERVICE_SCHEMA_SIZE) ||
		    (read_result != (int)SETTINGS_SERVICE_SCHEMA_SIZE)) {
			return SETTINGS_SERVICE_ENTRY_UNKNOWN;
		}
		loaded->schema_found = true;
		loaded->schema = data[0];
		return SETTINGS_SERVICE_ENTRY_SCHEMA;
	}

	if (strncmp(name, SETTINGS_SERVICE_PARAMETER_PREFIX,
		    SETTINGS_SERVICE_PARAMETER_PREFIX_LENGTH) == 0) {
		return settings_service_values_accept_parameter(
			loaded, &name[SETTINGS_SERVICE_PARAMETER_PREFIX_LENGTH], stored_length,
			read_result, data);
	}

	return SETTINGS_SERVICE_ENTRY_UNKNOWN;
}
