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

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup settings_service Settings service
 * @ingroup platform_layer
 * @brief Persistent storage and runtime parameters.
 *
 * A change of a runtime parameter is published on parameter_change_channel.
 * @{
 */

/** Runtime parameter. */
enum settings_service_parameter {
	/** Faults of a module before it is quarantined (K). */
	SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE,
	/** Time in Run without a fault that makes a boot stable (T). */
	SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME,
	/** Inactivity before deep sleep. */
	SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
	/** Time limit of the quiesce sequence. */
	SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
};

/** Message of parameter_change_channel. */
struct parameter_change_message {
	/** Changed parameter. Its new value is read from the settings service. */
	enum settings_service_parameter parameter;
};

/** Changes of the runtime parameters. Published by the settings service only. */
ZBUS_CHAN_DECLARE(parameter_change_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_SETTINGS_SERVICE_H_ */
