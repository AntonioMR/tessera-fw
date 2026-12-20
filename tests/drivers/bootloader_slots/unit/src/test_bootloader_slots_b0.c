/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the bootloader slots driver: the rule of b0 that chooses the slot it starts.
 */

#include <zephyr/ztest.h>

#include <tessera/drivers/bootloader_slots.h>

#include "bootloader_slots_b0.h"

/** A slot with a valid bootloader of a firmware version. */
#define VALID_SLOT(version) {.present = true, .valid = true, .firmware_version = (version)}

/** A slot whose bootloader b0 has invalidated. */
#define INVALIDATED_SLOT(version) {.present = true, .valid = false, .firmware_version = (version)}

/** A slot without a bootloader. */
#define EMPTY_SLOT {.present = false, .valid = false, .firmware_version = 0U}

/**
 * @brief Choose the slot of b0 for S0 and S1.
 *
 * @param s0 State of S0.
 * @param s1 State of S1.
 *
 * @return The slot that b0 starts.
 */
static int choose(struct bootloader_slot_state s0, struct bootloader_slot_state s1)
{
	const struct bootloader_slot_state slots[BOOTLOADER_SLOTS_COUNT] = {s0, s1};

	return bootloader_slots_b0_choose(slots);
}

/** @verifies MU-04 */
ZTEST(bootloader_slots_b0, test_equal_versions_start_s0)
{
	zassert_equal(choose((struct bootloader_slot_state)VALID_SLOT(1U),
			     (struct bootloader_slot_state)VALID_SLOT(1U)),
		      BOOTLOADER_SLOTS_S0);
}

/** @verifies MU-04 */
ZTEST(bootloader_slots_b0, test_higher_version_in_s1_starts_s1)
{
	zassert_equal(choose((struct bootloader_slot_state)VALID_SLOT(1U),
			     (struct bootloader_slot_state)VALID_SLOT(2U)),
		      BOOTLOADER_SLOTS_S1);
}

ZTEST(bootloader_slots_b0, test_higher_version_in_s0_starts_s0)
{
	zassert_equal(choose((struct bootloader_slot_state)VALID_SLOT(3U),
			     (struct bootloader_slot_state)VALID_SLOT(2U)),
		      BOOTLOADER_SLOTS_S0);
}

ZTEST(bootloader_slots_b0, test_invalidated_higher_version_is_skipped)
{
	zassert_equal(choose((struct bootloader_slot_state)VALID_SLOT(1U),
			     (struct bootloader_slot_state)INVALIDATED_SLOT(2U)),
		      BOOTLOADER_SLOTS_S0);
	zassert_equal(choose((struct bootloader_slot_state)INVALIDATED_SLOT(2U),
			     (struct bootloader_slot_state)VALID_SLOT(1U)),
		      BOOTLOADER_SLOTS_S1);
}

ZTEST(bootloader_slots_b0, test_single_bootloader_starts)
{
	zassert_equal(choose((struct bootloader_slot_state)VALID_SLOT(1U),
			     (struct bootloader_slot_state)EMPTY_SLOT),
		      BOOTLOADER_SLOTS_S0);
	zassert_equal(choose((struct bootloader_slot_state)EMPTY_SLOT,
			     (struct bootloader_slot_state)VALID_SLOT(1U)),
		      BOOTLOADER_SLOTS_S1);
}

ZTEST(bootloader_slots_b0, test_no_valid_bootloader_starts_none)
{
	zassert_equal(choose((struct bootloader_slot_state)EMPTY_SLOT,
			     (struct bootloader_slot_state)EMPTY_SLOT),
		      BOOTLOADER_SLOTS_NONE);
	zassert_equal(choose((struct bootloader_slot_state)INVALIDATED_SLOT(1U),
			     (struct bootloader_slot_state)INVALIDATED_SLOT(2U)),
		      BOOTLOADER_SLOTS_NONE);
}

ZTEST(bootloader_slots_b0, test_flag_valid_without_presence_is_not_valid)
{
	const struct bootloader_slot_state ghost = {
		.present = false, .valid = true, .firmware_version = 9U};

	zassert_equal(choose(ghost, (struct bootloader_slot_state)VALID_SLOT(1U)),
		      BOOTLOADER_SLOTS_S1);
}

ZTEST_SUITE(bootloader_slots_b0, NULL, NULL, NULL, NULL, NULL);
