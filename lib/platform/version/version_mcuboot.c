/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Version module: log of the version information of MCUboot at start-up.
 *
 * The status hook of MCUboot (lib/bootloader/status) passes each step of MCUboot to
 * version_handle_status(). A build without logging, as the release build, logs nothing and keeps
 * no code for it.
 */

#include <zephyr/sys/util.h>

#include <bootutil/bootutil_log.h>
#include <bootutil/mcuboot_status.h>

#include <tessera/version.h>

#include "bootloader_status.h"

BOOT_LOG_MODULE_DECLARE(mcuboot);

/**
 * @brief Step of MCUboot for the version: log the version information of MCUboot at start-up.
 *
 * @param status Step that MCUboot has reached.
 */
void version_handle_status(mcuboot_status_type_t status)
{
	char description[VERSION_DESCRIPTION_SIZE];

	if (!IS_ENABLED(CONFIG_LOG) || (status != MCUBOOT_STATUS_STARTUP)) {
		return;
	}

	(void)version_describe(version_firmware(), description, sizeof(description));
	BOOT_LOG_INF("Tessera %s", description);
}
