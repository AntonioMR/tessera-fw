/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup settings_service
 * @brief Settings service: public interface.
 */

#ifndef TESSERA_SETTINGS_SERVICE_H_
#define TESSERA_SETTINGS_SERVICE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/user_data_erase.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup settings_service Settings service
 * @ingroup platform_layer
 * @brief Persistent storage and runtime parameters.
 *
 * The service keeps the runtime parameters in the settings storage of Zephyr, on NVS in the
 * storage partition of the devicetree (zephyr,settings-partition). Each parameter has a default,
 * a valid range and a key, tessera/parameter/\<name\>, that holds a 32-bit value. A stored value
 * overrides the default; a value of the storage outside the range, of another size or with a
 * broken CRC is ignored and the default is used.
 *
 * Compatibility between firmware versions: a firmware finds its values by key and ignores the
 * keys that it does not know, so an older firmware reads the values of a newer one after a
 * rollback. The identifiers of enum settings_service_parameter are therefore fixed: a new
 * parameter is added at the end, an identifier is never reordered or reused, and the key, the
 * type and the unit of a parameter never change. The range of a parameter may only widen.
 *
 * A change is applied at once, published on parameter_change_channel, and written to the storage
 * after CONFIG_TESSERA_SETTINGS_SERVICE_WRITE_DELAY_MS, so that a burst of changes makes one
 * write. Only a value that differs from the stored one is written. Nothing is written to the
 * storage before the application has entered Run, where the image is confirmed: an image in test
 * mode never changes the storage, which stays as the previous image left it if the update is
 * reverted. A storage that cannot be read is erased once the application runs.
 *
 * In the storage step of the erase of the user data (<tessera/user_data_erase.h>) the service
 * erases the whole storage, as settings_service_erase() does. No parameter changes until the erase
 * ends.
 *
 * The state of the service is published on settings_state_channel.
 * @{
 */

/**
 * Runtime parameter.
 *
 * The values are fixed: a new parameter goes at the end, before SETTINGS_SERVICE_PARAMETER_COUNT,
 * and a value is never reordered or reused.
 */
enum settings_service_parameter {
	/** Faults of a module before it is quarantined (K). */
	SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE = 0,
	/** Time in Run without a fault that makes a boot stable (T), in seconds. */
	SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME = 1,
	/** Inactivity on battery before deep sleep, in seconds. 0 disables deep sleep. */
	SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT = 2,
	/** Time limit of the quiesce sequence, in milliseconds. */
	SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT = 3,
	/** Number of parameters. */
	SETTINGS_SERVICE_PARAMETER_COUNT,
};

/** Constant description of a runtime parameter. */
struct settings_service_parameter_information {
	/**
	 * Name of the parameter: the last element of its key and its name on the management
	 * interface. It carries the unit of the value.
	 */
	const char *name;
	/** Default value, from Kconfig. */
	uint32_t default_value;
	/** Smallest valid value. */
	uint32_t minimum;
	/** Largest valid value. */
	uint32_t maximum;
};

/** Origin of the values of the service, read from the settings storage at start-up. */
enum settings_service_storage {
	/** The values were read from the storage. */
	SETTINGS_SERVICE_STORAGE_LOADED,
	/**
	 * The storage holds no value of the service, as a new or erased storage: the defaults are
	 * used, and the storage is prepared once the application runs.
	 */
	SETTINGS_SERVICE_STORAGE_EMPTY,
	/**
	 * The storage cannot be read: the defaults are used, and the storage is erased once the
	 * application runs.
	 */
	SETTINGS_SERVICE_STORAGE_UNREADABLE,
	/** The storage could not be read and was erased: the defaults are used. */
	SETTINGS_SERVICE_STORAGE_RECOVERED,
	/** The storage was erased by settings_service_erase() or with the user data. */
	SETTINGS_SERVICE_STORAGE_ERASED,
};

/** Message of settings_state_channel. */
struct settings_state_message {
	/**
	 * false when the storage cannot keep the values: a failed write or erase, or, in the
	 * self-test of an image in test mode, a storage that cannot be read.
	 */
	bool healthy;
	/** Origin of the values. */
	enum settings_service_storage storage;
	/**
	 * Erases of the storage by settings_service_erase() or with the user data, since the
	 * start-up: a user of the storage tells by it a new erase from the state of an earlier one.
	 */
	uint32_t erase_count;
	/** Changes wait to be written to the storage. */
	bool writes_pending;
	/**
	 * In a reboot, a bootloader request, System OFF or a revert of the application: nothing
	 * that may be written waits. The changes are written, or the image may not write yet
	 * (test mode), or their write failed.
	 */
	bool quiesced;
	/**
	 * In Init, the self-test of an image in test mode has run: the storage was read if healthy
	 * is true. false outside Init.
	 */
	bool self_test_done;
	/**
	 * In the storage step of the erase of the user data: whether the storage is erased.
	 * USER_DATA_ERASE_RESULT_NONE before the end, and outside that step.
	 */
	enum user_data_erase_result erase_result;
};

/** State of the settings service. Published by the settings service only. */
ZBUS_CHAN_DECLARE(settings_state_channel);

/** Message of parameter_change_channel. */
struct parameter_change_message {
	/** Changed parameter. Its new value is read from the settings service. */
	enum settings_service_parameter parameter;
};

/** Changes of the runtime parameters. Published by the settings service only. */
ZBUS_CHAN_DECLARE(parameter_change_channel);

/**
 * @brief Get the description of a parameter.
 *
 * @param parameter Parameter.
 *
 * @return Its description, or NULL if there is no such parameter.
 */
const struct settings_service_parameter_information *
settings_service_parameter_information(enum settings_service_parameter parameter);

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
				    enum settings_service_parameter *parameter);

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
uint32_t settings_service_parameter_get(enum settings_service_parameter parameter);

/**
 * @brief Tell whether a parameter has a stored value, which overrides its default.
 *
 * @param parameter Parameter.
 *
 * @retval true  The value was set and not reset, or read from the storage.
 * @retval false The parameter has its default, or there is no such parameter.
 */
bool settings_service_parameter_is_stored(enum settings_service_parameter parameter);

/**
 * @brief Set the value of a parameter.
 *
 * The value is applied at once and published on parameter_change_channel if it changed, then
 * written to the storage after the write delay. A value equal to the stored one changes nothing.
 * A change is recorded in the security event log.
 *
 * @param parameter Parameter.
 * @param value New value.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such parameter.
 * @retval -ERANGE The value is outside the range of the parameter.
 * @retval -ESHUTDOWN The user data are being erased.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_parameter_set(enum settings_service_parameter parameter, uint32_t value,
				   k_timeout_t timeout);

/**
 * @brief Give a parameter its default back.
 *
 * The stored value is deleted after the write delay, so that the parameter follows its default,
 * also when a later firmware changes it. A change is recorded in the security event log.
 *
 * @param parameter Parameter.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such parameter.
 * @retval -ESHUTDOWN The user data are being erased.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_parameter_reset(enum settings_service_parameter parameter,
				     k_timeout_t timeout);

/**
 * @brief Give every parameter its default back.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -ESHUTDOWN The user data are being erased.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_parameter_reset_all(k_timeout_t timeout);

/**
 * @brief Write the pending changes to the storage now.
 *
 * Before the application has entered Run, nothing is written and the changes stay pending.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Nothing waits to be written, or nothing may be written yet.
 * @retval -EIO    A write failed: the changes stay pending.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_flush(k_timeout_t timeout);

/**
 * @brief Erase the settings storage: every value that it holds, of every user.
 *
 * Erases every page of the storage partition, so that no copy of an earlier value remains, and
 * gives every parameter its default back. The other users of the storage (the BLE bonds) lose
 * their values: the caller stops them first. A save, delete or load of another user during the
 * erase waits for its end.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -EIO    The erase failed.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_erase(k_timeout_t timeout);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_SETTINGS_SERVICE_H_ */
