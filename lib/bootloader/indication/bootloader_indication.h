/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Indication hook of MCUboot: start and stop of the bootloader pattern of LED-2, for the
 * other bootloader hooks.
 */

#ifndef TESSERA_BOOTLOADER_INDICATION_H_
#define TESSERA_BOOTLOADER_INDICATION_H_

/**
 * @brief Start the bootloader pattern of LED-2 from its first step: LED-2 on now, then off and on
 * again at the durations of <tessera/led_bootloader_pattern.h>. A pattern already running starts
 * again. Without a ready LED, nothing is shown.
 */
void bootloader_indication_start(void);

/**
 * @brief Stop the bootloader pattern and turn LED-2 off. Callable from an interrupt, and when the
 * pattern is not running.
 */
void bootloader_indication_stop(void);

#endif /* TESSERA_BOOTLOADER_INDICATION_H_ */
