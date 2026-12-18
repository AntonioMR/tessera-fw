/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Store of a value that only rises, in a flash area: slots written once, never erased.
 *
 * MCUboot keeps the security counter of the application (lib/bootloader/security_counter) and the
 * first valid key of its verification keys (lib/bootloader/key_revocation) in such a store, each
 * in a flash page of its own.
 *
 * The area is a sequence of slots of 8 bytes, written in order. A slot holds a value and its
 * bitwise complement, so that a write cut by a power loss is seen and ignored. The stored value is
 * the highest value of the valid slots, 0 in an erased area. Raising the value writes the next
 * erased slot; a value that is not higher writes nothing, so a boot that changes nothing leaves the
 * flash untouched.
 */

#ifndef TESSERA_BOOTLOADER_MONOTONIC_STORE_H_
#define TESSERA_BOOTLOADER_MONOTONIC_STORE_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/storage/flash_map.h>

/** Bytes of a slot: the value, then its bitwise complement, each in 4 bytes. */
#define MONOTONIC_STORE_SLOT_SIZE 8U

/** What a scan of the store found. */
struct monotonic_store_state {
	/** Highest value of the valid slots, 0 when no slot is valid. */
	uint32_t value;
	/** Index of the first erased slot, equal to slot_count when no slot is erased. */
	uint32_t free_slot;
	/** Number of slots in the area. */
	uint32_t slot_count;
};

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
int monotonic_store_read(const struct flash_area *area, struct monotonic_store_state *state);

/**
 * @brief Whether the store can take a value: the value is not higher, or a slot is erased.
 *
 * @param state State from monotonic_store_read().
 * @param value Value to store.
 *
 * @retval true  monotonic_store_raise() can store the value.
 * @retval false The value is higher and every slot is used.
 */
bool monotonic_store_can_take(const struct monotonic_store_state *state, uint32_t value);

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
int monotonic_store_raise(const struct flash_area *area, uint32_t value, bool *raised);

#endif /* TESSERA_BOOTLOADER_MONOTONIC_STORE_H_ */
