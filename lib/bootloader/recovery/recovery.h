/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Recovery hook of MCUboot: functions shared by its source files.
 */

#ifndef TESSERA_BOOTLOADER_RECOVERY_H_
#define TESSERA_BOOTLOADER_RECOVERY_H_

#include <stdbool.h>

/**
 * @brief Whether the device is powered from USB: VBUS present. A detector that cannot be read
 * counts as no USB power, so that it never leads to recovery mode. Callable from an interrupt.
 *
 * @retval true  VBUS present.
 * @retval false No VBUS, or the detector cannot be read: the device runs on its battery.
 */
bool recovery_usb_power_present(void);

/**
 * @brief Start the supervision of recovery mode: a reset when USB power goes away and, when
 * enabled, after the idle timeout (CONFIG_TESSERA_BOOTLOADER_RECOVERY_IDLE_TIMEOUT_S).
 *
 * @param idle_timeout Whether recovery mode ends after the idle timeout. Without a valid
 *                     application it does not: the device waits for a new image.
 */
void recovery_supervision_start(bool idle_timeout);

#endif /* TESSERA_BOOTLOADER_RECOVERY_H_ */
