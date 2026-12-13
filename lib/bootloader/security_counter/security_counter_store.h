/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Store of the security counter in a flash area: slots written once, never erased.
 *
 * The area is a sequence of slots of 8 bytes, written in order. A slot holds a counter value and
 * its bitwise complement, so that a write cut by a power loss is seen and ignored. The counter is
 * the highest value of the valid slots, 0 in an erased area. Raising the counter writes the next
 * erased slot; a value that is not higher writes nothing, so a boot without an update leaves the
 * flash untouched.
 */

#ifndef TESSERA_BOOTLOADER_SECURITY_COUNTER_STORE_H_
#define TESSERA_BOOTLOADER_SECURITY_COUNTER_STORE_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/storage/flash_map.h>

/** Bytes of a slot: the counter value, then its bitwise complement, each in 4 bytes. */
#define SECURITY_COUNTER_STORE_SLOT_SIZE 8U

/** What a scan of the store found. */
struct security_counter_store_state {
	/** Highest value of the valid slots, 0 when no slot is valid. */
	uint32_t value;
	/** Index of the first erased slot, equal to slot_count when no slot is erased. */
	uint32_t free_slot;
	/** Number of slots in the area. */
	uint32_t slot_count;
};

/**
 * @brief Scan the store: the counter value and the first erased slot.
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
int security_counter_store_read(const struct flash_area *area,
				struct security_counter_store_state *state);

/**
 * @brief Whether the counter can take a value: the value is not higher, or a slot is erased.
 *
 * @param state State from security_counter_store_read().
 * @param value Counter value to store.
 *
 * @retval true  security_counter_store_raise() can store the value.
 * @retval false The value is higher and every slot is used.
 */
bool security_counter_store_can_take(const struct security_counter_store_state *state,
				     uint32_t value);

/**
 * @brief Raise the counter to a value: write the next erased slot when the value is higher.
 *
 * A value that is not higher than the counter writes nothing and succeeds. The written slot is
 * read back.
 *
 * @param area Flash area of the store, open.
 * @param value Counter value to store.
 * @param raised Set to true when a slot was written, false otherwise.
 *
 * @retval 0 Success: the counter is at least the value.
 * @retval -ENOSPC The value is higher and every slot is used.
 * @retval -EIO The slot read back differs from the value written.
 * @retval -errno The flash could not be read or written.
 */
int security_counter_store_raise(const struct flash_area *area, uint32_t value, bool *raised);

#endif /* TESSERA_BOOTLOADER_SECURITY_COUNTER_STORE_H_ */
