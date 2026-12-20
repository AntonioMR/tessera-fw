/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_slots
 * @brief Bootloader slots driver: the rule of b0 that chooses the slot it starts.
 *
 * The rule of the main() of b0 (nrf/samples/bootloader/src/main.c of the nRF Connect SDK), which
 * validates the slots in order and invalidates for good one that fails (fw_info_invalidate()).
 */

#include <stdbool.h>

#include <zephyr/sys/__assert.h>

#include <tessera/drivers/bootloader_slots.h>

#include "bootloader_slots_b0.h"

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
int bootloader_slots_b0_choose(const struct bootloader_slot_state slots[BOOTLOADER_SLOTS_COUNT])
{
	bool s0_valid;
	bool s1_valid;

	__ASSERT_NO_MSG(slots != NULL);

	s0_valid = slots[BOOTLOADER_SLOTS_S0].present && slots[BOOTLOADER_SLOTS_S0].valid;
	s1_valid = slots[BOOTLOADER_SLOTS_S1].present && slots[BOOTLOADER_SLOTS_S1].valid;

	if (s0_valid && s1_valid) {
		return (slots[BOOTLOADER_SLOTS_S1].firmware_version >
			slots[BOOTLOADER_SLOTS_S0].firmware_version)
			       ? BOOTLOADER_SLOTS_S1
			       : BOOTLOADER_SLOTS_S0;
	}
	if (s0_valid) {
		return BOOTLOADER_SLOTS_S0;
	}
	if (s1_valid) {
		return BOOTLOADER_SLOTS_S1;
	}

	return BOOTLOADER_SLOTS_NONE;
}
