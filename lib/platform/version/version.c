/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup version
 * @brief Version module: log of the version information of the application at start-up.
 *
 * See <tessera/version.h>.
 */

#include <zephyr/init.h>
#include <zephyr/logging/log.h>

#include <tessera/version.h>

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(version, CONFIG_TESSERA_VERSION_LOG_LEVEL);

/**
 * @brief Log the version information of the application, once, at start-up.
 *
 * @retval 0 Always: a description that does not fit is logged cut.
 */
static int version_log_at_startup(void)
{
	char description[VERSION_DESCRIPTION_SIZE];

	(void)version_describe(version_firmware(), description, sizeof(description));
	LOG_INF("Firmware: %s", description);

	return 0;
}

SYS_INIT(version_log_at_startup, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);
