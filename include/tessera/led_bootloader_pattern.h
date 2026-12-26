/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief Bootloader / DFU pattern of LED-2: its timing, shared by the application and MCUboot.
 *
 * The LED service shows the pattern while the firmware upload window of the application is open.
 * The indication hook of MCUboot (lib/bootloader/indication) shows it in recovery mode and while
 * MCUboot installs or reverts an update. Both read the durations from here, so that the two
 * images show the same pattern (docs/led_indication_scheme.md).
 *
 * The header has no dependency: MCUboot includes it without the LED service.
 */

#ifndef TESSERA_LED_BOOTLOADER_PATTERN_H_
#define TESSERA_LED_BOOTLOADER_PATTERN_H_

/** Bootloader / DFU: time on, in milliseconds. */
#define LED_PATTERN_BOOTLOADER_ON_MS  500U
/** Bootloader / DFU: time off, in milliseconds. */
#define LED_PATTERN_BOOTLOADER_OFF_MS 1500U

#endif /* TESSERA_LED_BOOTLOADER_PATTERN_H_ */
