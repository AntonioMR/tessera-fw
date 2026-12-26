/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Status hook of MCUboot: passes each step to the bootloader hooks that are enabled.
 *
 * MCUboot has a single status hook (CONFIG_MCUBOOT_ACTION_HOOKS). The version comes first, so that
 * the log of MCUboot starts with its version information. The security counter and the key
 * revocation come next: each write-protects its flash page when MCUboot is about to start the
 * application or to serve serial recovery, before the recovery hook acts. The update report and
 * the indication hook (LED-2) come before the recovery hook too, which may not return: LED-2 is off
 * before the recovery hook turns a device without a valid application off.
 */

#include <zephyr/sys/util.h>

#include <bootutil/mcuboot_status.h>

#include "bootloader_status.h"

/**
 * @brief Status hook of MCUboot, called at each of its steps (CONFIG_MCUBOOT_ACTION_HOOKS).
 *
 * @param status Step that MCUboot has reached.
 */
void mcuboot_status_change(mcuboot_status_type_t status)
{
	if (IS_ENABLED(CONFIG_TESSERA_VERSION_INFO)) {
		version_handle_status(status);
	}
	if (IS_ENABLED(CONFIG_TESSERA_BOOTLOADER_SECURITY_COUNTER)) {
		security_counter_handle_status(status);
	}
	if (IS_ENABLED(CONFIG_TESSERA_BOOTLOADER_KEY_REVOCATION)) {
		key_revocation_handle_status(status);
	}
	if (IS_ENABLED(CONFIG_TESSERA_BOOTLOADER_UPDATE_REPORT)) {
		update_report_handle_status(status);
	}
	if (IS_ENABLED(CONFIG_TESSERA_BOOTLOADER_INDICATION)) {
		bootloader_indication_handle_status(status);
	}
	if (IS_ENABLED(CONFIG_TESSERA_BOOTLOADER_RECOVERY)) {
		recovery_handle_status(status);
	}
}
