/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Update report for MCUboot: record a revert of the application.
 *
 * MCUboot reaches MCUBOOT_STATUS_UPGRADING once it knows the swap type of each image, before it
 * swaps the slots. A swap of type revert means that the application on trial was not confirmed:
 * the hook records it for the application (update_report). The report informs only: it changes
 * no decision of MCUboot.
 *
 * A revert that MCUboot resumes after a reset during the swap is not reported: MCUboot finishes
 * it before this step.
 */

#include <bootutil/bootutil_log.h>
#include <bootutil/bootutil_public.h>
#include <bootutil/mcuboot_status.h>

#include <tessera/update_report.h>

#include "bootloader_status.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
BOOT_LOG_MODULE_DECLARE(mcuboot);

/** Index of the application in MCUboot. */
#define UPDATE_REPORT_APPLICATION_IMAGE 0

/**
 * @brief Step of MCUboot for the update report: record a revert of the application, before
 * MCUboot swaps the slots back.
 *
 * @param status Step that MCUboot has reached.
 */
void update_report_handle_status(mcuboot_status_type_t status)
{
	int result;

	if ((status != MCUBOOT_STATUS_UPGRADING) ||
	    (boot_swap_type_multi(UPDATE_REPORT_APPLICATION_IMAGE) != BOOT_SWAP_TYPE_REVERT)) {
		return;
	}

	result = update_report_record_revert();
	if (result < 0) {
		BOOT_LOG_ERR("Revert not reported to the application (%d)", result);
		return;
	}

	BOOT_LOG_INF("Revert reported to the application");
}
