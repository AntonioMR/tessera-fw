/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief First valid verification key of MCUboot, kept in a monotonic store.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zephyr/storage/flash_map.h>

#include "key_revocation_store.h"
#include "monotonic_store.h"

/**
 * @brief Read the index of the first valid key.
 *
 * @param area Flash area of the store, open.
 * @param first_valid_key Set to the index of the first valid key: 0 in an erased area.
 *
 * @retval 0 Success.
 * @retval -errno The flash could not be read.
 */
int key_revocation_read_first_valid_key(const struct flash_area *area, uint32_t *first_valid_key)
{
	struct monotonic_store_state state;
	int result = monotonic_store_read(area, &state);

	if (result < 0) {
		return result;
	}
	*first_valid_key = state.value;

	return 0;
}

/**
 * @brief Whether a key is valid: it is not before the first valid key.
 *
 * @param first_valid_key Index of the first valid key.
 * @param key_index Index of the key among the verification keys of MCUboot.
 *
 * @retval true  The key may verify images.
 * @retval false The key is revoked.
 */
bool key_revocation_key_is_valid(uint32_t first_valid_key, uint32_t key_index)
{
	return key_index >= first_valid_key;
}

/**
 * @brief Revoke the keys before a key: make it the first valid key, if it is after it.
 *
 * A key that is not after the first valid key revokes nothing and writes nothing. The key must be
 * one of the keys of MCUboot: a first valid key past the last key would revoke them all, and no
 * image would boot again.
 *
 * @param area Flash area of the store, open.
 * @param key_index Index of the key that verified the application.
 * @param key_count Number of verification keys of MCUboot.
 * @param revoked Set to true when keys were revoked, false otherwise.
 *
 * @retval 0 Success: every key before the key is revoked.
 * @retval -EINVAL The key is not one of the keys of MCUboot: nothing was written.
 * @retval -ENOSPC Every slot of the store is used: nothing was written.
 * @retval -EIO The slot read back differs from the value written.
 * @retval -errno The flash could not be read or written.
 */
int key_revocation_revoke_keys_before(const struct flash_area *area, uint32_t key_index,
				      uint32_t key_count, bool *revoked)
{
	*revoked = false;

	if (key_index >= key_count) {
		return -EINVAL;
	}

	return monotonic_store_raise(area, key_index, revoked);
}
