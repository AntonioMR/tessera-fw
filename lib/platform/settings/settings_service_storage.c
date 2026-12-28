/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup settings_service
 * @brief Settings service: the entries of the service in the settings storage of Zephyr.
 *
 * The settings storage is NVS on the storage partition of the devicetree: a log of entries in
 * the 4 KB pages of the partition, written in turn, where the garbage collector erases the oldest
 * page once its entries are copied. The erase of the whole storage needs the NVS backend of the
 * settings storage, the only backend of the service.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/devicetree.h>
#include <zephyr/kvss/nvs.h>
#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/util.h>

#include <settings/settings_nvs.h>

#include <tessera/settings_service.h>

#include "settings_service_internal.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(settings_service, CONFIG_TESSERA_SETTINGS_SERVICE_LOG_LEVEL);

/** Partition of the settings storage: the one that the settings storage of Zephyr uses. */
#if DT_HAS_CHOSEN(zephyr_settings_partition)
#define SETTINGS_SERVICE_STORAGE_PARTITION DT_PARTITION_ID(DT_CHOSEN(zephyr_settings_partition))
#else
#define SETTINGS_SERVICE_STORAGE_PARTITION PARTITION_ID(storage_partition)
#endif

/** Full key of the schema version. */
#define SETTINGS_SERVICE_STORAGE_SCHEMA_KEY SETTINGS_SERVICE_TREE "/" SETTINGS_SERVICE_SCHEMA_NAME

/**
 * @brief Take the lock of the settings storage of Zephyr, which every save, delete and load holds.
 *
 * Declared in the private header of the settings storage (subsys/settings/src/settings_priv.h).
 */
void settings_lock_take(void);

/**
 * @brief Release the lock of the settings storage of Zephyr.
 *
 * Declared in the private header of the settings storage (subsys/settings/src/settings_priv.h).
 */
void settings_lock_release(void);

/**
 * Loaded content that the handler of the service fills, during settings_service_storage_load()
 * only: a load of the whole storage by another user leaves it NULL.
 */
static struct settings_service_loaded *settings_service_storage_target;

/**
 * @brief Take an entry of the service from the storage. Set handler of the settings tree.
 *
 * @param name Name of the entry under the tree of the service, or NULL for the tree itself.
 * @param length Length of the entry in the storage.
 * @param read_callback Reads the entry.
 * @param callback_argument Argument of read_callback.
 *
 * @retval 0 Always: an entry that the service cannot use is ignored and kept.
 */
static int settings_service_storage_set(const char *name, size_t length,
					settings_read_cb read_callback, void *callback_argument)
{
	uint8_t data[SETTINGS_SERVICE_PARAMETER_VALUE_SIZE] = {0};
	int read_result = -EMSGSIZE;
	enum settings_service_entry entry;

	if ((settings_service_storage_target == NULL) || (name == NULL)) {
		return 0;
	}

	if (length <= sizeof(data)) {
		read_result = (int)read_callback(callback_argument, data, length);
	}

	entry = settings_service_values_accept(settings_service_storage_target, name, length,
					       read_result, data);
	switch (entry) {
	case SETTINGS_SERVICE_ENTRY_PARAMETER_IGNORED:
		LOG_WRN("Stored value of %s ignored (%zu bytes, read %d): default used", name,
			length, read_result);
		break;
	case SETTINGS_SERVICE_ENTRY_UNKNOWN:
		LOG_INF("Entry %s of another firmware kept", name);
		break;
	default:
		break;
	}

	return 0;
}

/** Handler of the tree of the service in the settings storage. */
SETTINGS_STATIC_HANDLER_DEFINE(settings_service, SETTINGS_SERVICE_TREE, NULL,
			       settings_service_storage_set, NULL, NULL);

/**
 * @brief Mount the settings storage.
 *
 * @retval 0  The storage is mounted.
 * @retval <0 The storage cannot be mounted, for example because its content is corrupted.
 */
int settings_service_storage_mount(void)
{
	return settings_subsys_init();
}

/**
 * @brief Read the entries of the service from the mounted storage.
 *
 * @param[out] loaded Loaded content. The parameters without a valid stored value have their
 *                    default.
 *
 * @retval 0  Success.
 * @retval <0 The storage cannot be read.
 */
int settings_service_storage_load(struct settings_service_loaded *loaded)
{
	int result;

	settings_service_values_set_defaults(&loaded->values);
	loaded->ignored = 0U;
	loaded->schema_found = false;
	loaded->schema = 0U;

	settings_service_storage_target = loaded;
	result = settings_load_subtree(SETTINGS_SERVICE_TREE);
	settings_service_storage_target = NULL;

	return result;
}

/**
 * @brief Write the schema version to the storage.
 *
 * @param schema Schema version.
 *
 * @retval 0  Success.
 * @retval <0 Error of the settings storage.
 */
int settings_service_storage_write_schema(uint8_t schema)
{
	return settings_save_one(SETTINGS_SERVICE_STORAGE_SCHEMA_KEY, &schema, sizeof(schema));
}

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
					     uint32_t value)
{
	char key[SETTINGS_SERVICE_KEY_SIZE];
	int result = settings_service_values_key(parameter, key, sizeof(key));

	if (result != 0) {
		return result;
	}

	return settings_save_one(key, &value, sizeof(value));
}

/**
 * @brief Delete the stored value of a parameter.
 *
 * @param parameter Parameter.
 *
 * @retval 0  Success, also when no value is stored.
 * @retval <0 Error of the settings storage.
 */
int settings_service_storage_delete_parameter(enum settings_service_parameter parameter)
{
	char key[SETTINGS_SERVICE_KEY_SIZE];
	int result = settings_service_values_key(parameter, key, sizeof(key));

	if (result != 0) {
		return result;
	}

	return settings_delete(key);
}

/**
 * @brief Erase every page of the storage partition and mount the empty storage.
 *
 * Works whether the storage is mounted or not. The other users of the storage wait for the end of
 * the erase before they save, delete or load.
 *
 * @retval 0  Success.
 * @retval <0 The erase or the mount failed.
 *
 * @internal
 * Once mounted, the settings storage keeps the state of its NVS in RAM (the write positions, the
 * last name identifier): after the erase the NVS of its backend is mounted again in place. If the
 * storage never mounted, the settings storage is initialised again. The lock of the settings
 * storage is held from the erase to the end of the mount: a save of another thread in between
 * would write to the pages being erased, or to an NVS whose state no longer matches the flash.
 * @endinternal
 */
int settings_service_storage_erase(void)
{
	const struct flash_area *area;
	void *storage = NULL;
	int result;

	settings_lock_take();

	result = flash_area_open(SETTINGS_SERVICE_STORAGE_PARTITION, &area);
	if (result == 0) {
		result = flash_area_erase(area, 0, area->fa_size);
		flash_area_close(area);
	}

	if (result == 0) {
		if ((settings_storage_get(&storage) == 0) && (storage != NULL)) {
			struct settings_nvs *backend =
				CONTAINER_OF((struct nvs_fs *)storage, struct settings_nvs, cf_nvs);

			result = settings_nvs_backend_init(backend);
		} else {
			result = settings_subsys_init();
		}
	}

	settings_lock_release();

	return result;
}
