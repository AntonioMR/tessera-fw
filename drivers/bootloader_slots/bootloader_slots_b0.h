/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_slots
 * @brief Bootloader slots driver: the rule of b0 that chooses the slot it starts.
 */

#ifndef TESSERA_DRIVERS_BOOTLOADER_SLOTS_B0_H_
#define TESSERA_DRIVERS_BOOTLOADER_SLOTS_B0_H_

#include <tessera/drivers/bootloader_slots.h>

/**
 * @brief Choose the slot that b0 starts: the valid slot with the higher firmware version, S0 when
 * both versions are equal.
 *
 * b0 tries the slot with the higher version first (S0 on equal versions), then the other one. It
 * invalidates a slot that fails its checks, a version lower than its counter included, before it
 * tries the other one: the slot that runs is the valid one with the higher version.
 *
 * @param slots State of S0 and S1; the result is not read from it.
 *
 * @return BOOTLOADER_SLOTS_S0, BOOTLOADER_SLOTS_S1, or BOOTLOADER_SLOTS_NONE when no slot is valid.
 */
int bootloader_slots_b0_choose(const struct bootloader_slot_state slots[BOOTLOADER_SLOTS_COUNT]);

#endif /* TESSERA_DRIVERS_BOOTLOADER_SLOTS_B0_H_ */
