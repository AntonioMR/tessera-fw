/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Store of a value that only rises, in a flash area: slots written once, never erased.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zephyr/storage/flash_map.h>

#include "monotonic_store.h"

/** Content of an erased 4-byte word of the flash. */
#define MONOTONIC_STORE_ERASED_WORD 0xFFFFFFFFU

/** A slot as stored: the value and its bitwise complement. */
struct monotonic_store_slot {
	/** Value. */
	uint32_t value;
	/** Bitwise complement of the value. */
	uint32_t complement;
};

BUILD_ASSERT(sizeof(struct monotonic_store_slot) == MONOTONIC_STORE_SLOT_SIZE,
	     "a slot is the value and its complement, without padding");

/**
 * @brief Offset of a slot in the flash area.
 *
 * @param slot Index of the slot.
 *
 * @return Offset of the first byte of the slot.
 */
static off_t monotonic_store_slot_offset(uint32_t slot)
{
	return (off_t)slot * (off_t)MONOTONIC_STORE_SLOT_SIZE;
}

/**
 * @brief Whether a slot was never written: both words erased.
 *
 * @param slot Slot as read from the flash.
 *
 * @retval true  The slot is erased.
 * @retval false The slot was written, completely or not.
 */
static bool monotonic_store_slot_erased(const struct monotonic_store_slot *slot)
{
	return (slot->value == MONOTONIC_STORE_ERASED_WORD) &&
	       (slot->complement == MONOTONIC_STORE_ERASED_WORD);
}

/**
 * @brief Whether a slot holds a value: the second word is the complement of the first.
 *
 * @param slot Slot as read from the flash.
 *
 * @retval true  The slot holds a value.
 * @retval false The slot is erased or its write was cut.
 */
static bool monotonic_store_slot_valid(const struct monotonic_store_slot *slot)
{
	return slot->complement == ~slot->value;
}

/**
 * @brief Scan the store: the stored value and the first erased slot.
 *
 * The scan ends at the first erased slot: slots are written in order. A slot whose two words are
 * not each other's complement was cut by a power loss: it is used, but its value is ignored.
 *
 * @param area Flash area of the store, open.
 * @param state Set to what the scan found.
 *
 * @retval 0 Success.
 * @retval -errno The flash could not be read.
 */
int monotonic_store_read(const struct flash_area *area, struct monotonic_store_state *state)
{
	struct monotonic_store_slot slot;
	int result;

	state->value = 0U;
	state->slot_count = (uint32_t)(area->fa_size / MONOTONIC_STORE_SLOT_SIZE);
	state->free_slot = state->slot_count;

	for (uint32_t index = 0U; index < state->slot_count; index++) {
		result = flash_area_read(area, monotonic_store_slot_offset(index), &slot,
					 sizeof(slot));
		if (result < 0) {
			return result;
		}
		if (monotonic_store_slot_erased(&slot)) {
			state->free_slot = index;
			break;
		}
		if (monotonic_store_slot_valid(&slot) && (slot.value > state->value)) {
			state->value = slot.value;
		}
	}

	return 0;
}

/**
 * @brief Whether the store can take a value: the value is not higher, or a slot is erased.
 *
 * @param state State from monotonic_store_read().
 * @param value Value to store.
 *
 * @retval true  monotonic_store_raise() can store the value.
 * @retval false The value is higher and every slot is used.
 */
bool monotonic_store_can_take(const struct monotonic_store_state *state, uint32_t value)
{
	return (value <= state->value) || (state->free_slot < state->slot_count);
}

/**
 * @brief Raise the stored value: write the next erased slot when the value is higher.
 *
 * A value that is not higher than the stored value writes nothing and succeeds. The written slot
 * is read back.
 *
 * @param area Flash area of the store, open.
 * @param value Value to store.
 * @param raised Set to true when a slot was written, false otherwise.
 *
 * @retval 0 Success: the stored value is at least the value.
 * @retval -ENOSPC The value is higher and every slot is used.
 * @retval -EIO The slot read back differs from the value written.
 * @retval -errno The flash could not be read or written.
 */
int monotonic_store_raise(const struct flash_area *area, uint32_t value, bool *raised)
{
	struct monotonic_store_state state;
	struct monotonic_store_slot slot = {.value = value, .complement = ~value};
	struct monotonic_store_slot written;
	off_t offset;
	int result;

	*raised = false;

	result = monotonic_store_read(area, &state);
	if (result < 0) {
		return result;
	}
	if (value <= state.value) {
		return 0;
	}
	if (state.free_slot >= state.slot_count) {
		return -ENOSPC;
	}

	offset = monotonic_store_slot_offset(state.free_slot);
	result = flash_area_write(area, offset, &slot, sizeof(slot));
	if (result < 0) {
		return result;
	}
	result = flash_area_read(area, offset, &written, sizeof(written));
	if (result < 0) {
		return result;
	}
	if ((written.value != slot.value) || (written.complement != slot.complement)) {
		return -EIO;
	}

	*raised = true;

	return 0;
}
