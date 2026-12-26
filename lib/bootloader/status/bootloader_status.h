/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Status hook of MCUboot: the bootloader hooks that it passes each step to.
 */

#ifndef TESSERA_BOOTLOADER_STATUS_H_
#define TESSERA_BOOTLOADER_STATUS_H_

#include <bootutil/mcuboot_status.h>

/**
 * @brief Step of MCUboot for the version: log the version information of MCUboot at start-up.
 *
 * @param status Step that MCUboot has reached.
 */
void version_handle_status(mcuboot_status_type_t status);

/**
 * @brief Step of MCUboot for the security counter: write-protect the counter page when MCUboot
 * starts the application or serves serial recovery, after its last write of the counter.
 *
 * Without the protection the application could lower the counter: MCUboot does not start it, as
 * it does not start without the protection of its own slots.
 *
 * @param status Step that MCUboot has reached.
 */
void security_counter_handle_status(mcuboot_status_type_t status);

/**
 * @brief Step of MCUboot for the key revocation: write-protect the page of the first valid key
 * when MCUboot starts the application or serves serial recovery, after its last write of the page.
 * Without the protection the application could make a revoked key valid again: MCUboot does not
 * start it, as it does not start without the protection of its own slots.
 *
 * @param status Step that MCUboot has reached.
 */
void key_revocation_handle_status(mcuboot_status_type_t status);

/**
 * @brief Step of MCUboot for the update report: record a revert of the application, before
 * MCUboot swaps the slots back.
 *
 * @param status Step that MCUboot has reached.
 */
void update_report_handle_status(mcuboot_status_type_t status);

/**
 * @brief Step of MCUboot for the indication hook: start the bootloader pattern of LED-2 at the
 * start of a swap and at the entry into recovery mode, stop it when MCUboot starts the application
 * or finds no valid application. Called by the status hook of MCUboot (lib/bootloader/status).
 *
 * @param status Step that MCUboot has reached.
 */
void bootloader_indication_handle_status(mcuboot_status_type_t status);

/**
 * @brief Step of MCUboot for the recovery hook: recovery requests, missing application, serial
 * recovery. Called by the status hook of MCUboot (lib/bootloader/status).
 *
 * @param status Step that MCUboot has reached.
 */
void recovery_handle_status(mcuboot_status_type_t status);

#endif /* TESSERA_BOOTLOADER_STATUS_H_ */
