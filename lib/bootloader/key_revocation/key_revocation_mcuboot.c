/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Revocation of the verification keys of MCUboot, on a flash page of its own.
 *
 * MCUboot builds in its verification keys in a fixed order: the signing key, then the reserve
 * keys (SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES). An image carries the hash of the key
 * it was signed with. With CONFIG_BOOT_KEYS_REVOCATION and the patch of bootutil_find_key()
 * (zephyr/patches.yml), MCUboot asks boot_key_is_valid() before it verifies an image with a key,
 * and calls exec_revoke() at the end of a boot without an update operation on any image: the
 * application in the primary slot is then confirmed, or was written by serial recovery.
 * exec_revoke() finds the key that verified the application from its key hash, and revokes every
 * key before it: an application signed with a reserve key replaces a compromised signing key. An
 * update on trial revokes nothing until it is confirmed, and an update that is reverted nothing.
 *
 * The index of the first valid key is stored in the flash page of the devicetree node
 * key_revocation_partition (key_revocation_store.c). MCUboot writes it only: the status hook
 * write-protects the page with the flash write protection device of the board (node label
 * flash_write_protect, the ACL on the nRF52840) when MCUboot starts the application or serves
 * serial recovery, until the next reset.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/storage/flash_map.h>

#include <bootutil/bootutil_log.h>
#include <bootutil/fault_injection_hardening.h>
#include <bootutil/image.h>
#include <bootutil/key_revocation.h>
#include <bootutil/mcuboot_status.h>
#include <bootutil/sign_key.h>

#include <tessera/drivers/flash_write_protect.h>

#include "bootloader_status.h"
#include "key_revocation_store.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
BOOT_LOG_MODULE_DECLARE(mcuboot);

/** Flash area of the first valid key. */
#define KEY_REVOCATION_AREA_ID PARTITION_ID(key_revocation_partition)

/** Start of the flash page of the first valid key, for its write protection. */
#define KEY_REVOCATION_AREA_OFFSET PARTITION_OFFSET(key_revocation_partition)

/** Size of the flash page of the first valid key, for its write protection. */
#define KEY_REVOCATION_AREA_SIZE PARTITION_SIZE(key_revocation_partition)

/** Flash area of the application that MCUboot starts: the primary slot of image 0. */
#define KEY_REVOCATION_APPLICATION_AREA_ID PARTITION_ID(slot0_partition)

/** Bytes of the key hash that a signed image carries: the SHA-256 of its public key. */
#define KEY_REVOCATION_KEY_HASH_SIZE 32U

/** Flash write protection device of the board. */
static const struct device *const key_revocation_write_protect =
	DEVICE_DT_GET(DT_NODELABEL(flash_write_protect));

/**
 * @brief Read the index of the first valid key: open the flash area, read the store, close it.
 *
 * @param first_valid_key Set to the index of the first valid key.
 *
 * @retval 0 Success.
 * @retval -errno The flash area could not be opened or read.
 */
static int key_revocation_read_state(uint32_t *first_valid_key)
{
	const struct flash_area *area;
	int result = flash_area_open(KEY_REVOCATION_AREA_ID, &area);

	if (result < 0) {
		BOOT_LOG_ERR("Key revocation not opened (%d)", result);
		return result;
	}

	result = key_revocation_read_first_valid_key(area, first_valid_key);
	flash_area_close(area);
	if (result < 0) {
		BOOT_LOG_ERR("Key revocation not read (%d)", result);
	}

	return result;
}

/**
 * @brief Check that a key built into MCUboot is not revoked: bootutil_find_key() refuses a
 * revoked key.
 *
 * @param key_index Index of the key among the verification keys of MCUboot.
 *
 * @retval FIH_SUCCESS The key may verify images.
 * @retval FIH_FAILURE The key is revoked, or the store could not be read.
 */
fih_ret boot_key_is_valid(int key_index)
{
	FIH_DECLARE(fih_rc, FIH_FAILURE);
	uint32_t first_valid_key;

	if ((key_index < 0) || (key_revocation_read_state(&first_valid_key) < 0)) {
		FIH_RET(FIH_FAILURE);
	}
	if (key_revocation_key_is_valid(first_valid_key, (uint32_t)key_index)) {
		FIH_SET(fih_rc, FIH_SUCCESS);
	}

	FIH_RET(fih_rc);
}

/**
 * @brief Read the key hash that the application in the primary slot carries.
 *
 * @param key_hash Set to the key hash: KEY_REVOCATION_KEY_HASH_SIZE bytes.
 *
 * @retval 0 Success.
 * @retval -ENOENT No image header or no key hash in the primary slot.
 * @retval -EINVAL The key hash does not have the size of a SHA-256.
 * @retval -errno The flash area could not be opened or read.
 */
static int key_revocation_read_application_key_hash(uint8_t *key_hash)
{
	const struct flash_area *area;
	struct image_header header;
	struct image_tlv_iter iterator;
	uint32_t offset;
	uint16_t length;
	int result = flash_area_open(KEY_REVOCATION_APPLICATION_AREA_ID, &area);

	if (result < 0) {
		return result;
	}

	result = flash_area_read(area, 0, &header, sizeof(header));
	if ((result == 0) && (header.ih_magic != IMAGE_MAGIC)) {
		result = -ENOENT;
	}
	if ((result == 0) &&
	    (bootutil_tlv_iter_begin(&iterator, &header, area, IMAGE_TLV_KEYHASH, false) != 0)) {
		result = -ENOENT;
	}
	if ((result == 0) && (bootutil_tlv_iter_next(&iterator, &offset, &length, NULL) != 0)) {
		result = -ENOENT;
	}
	if ((result == 0) && (length != KEY_REVOCATION_KEY_HASH_SIZE)) {
		result = -EINVAL;
	}
	if (result == 0) {
		result = flash_area_read(area, offset, key_hash, KEY_REVOCATION_KEY_HASH_SIZE);
	}
	flash_area_close(area);

	return result;
}

/**
 * @brief Revoke the keys before the key that verified the application in the primary slot.
 *
 * MCUboot calls it at the end of a boot without an update operation, after it has verified the
 * application (revoke()).
 *
 * @retval BOOT_KEY_REVOKE_OK The keys before the key of the application are revoked.
 * @retval BOOT_KEY_REVOKE_FAILED The key of the application was not found, or the store could not
 *                                be written: MCUboot does not start the application.
 */
int exec_revoke(void)
{
	uint8_t key_hash[KEY_REVOCATION_KEY_HASH_SIZE];
	const struct flash_area *area;
	bool revoked = false;
	int key_index;
	int result = key_revocation_read_application_key_hash(key_hash);

	if (result < 0) {
		BOOT_LOG_ERR("Key hash of the application not read (%d)", result);
		return BOOT_KEY_REVOKE_FAILED;
	}

	key_index = bootutil_find_key(key_hash, (uint8_t)KEY_REVOCATION_KEY_HASH_SIZE);
	if (key_index < 0) {
		BOOT_LOG_ERR("Key of the application not found");
		return BOOT_KEY_REVOKE_FAILED;
	}

	result = flash_area_open(KEY_REVOCATION_AREA_ID, &area);
	if (result < 0) {
		BOOT_LOG_ERR("Key revocation not opened (%d)", result);
		return BOOT_KEY_REVOKE_FAILED;
	}
	result = key_revocation_revoke_keys_before(area, (uint32_t)key_index,
						   (uint32_t)bootutil_key_cnt, &revoked);
	flash_area_close(area);
	if (result < 0) {
		BOOT_LOG_ERR("Keys before key %d not revoked (%d)", key_index, result);
		return BOOT_KEY_REVOKE_FAILED;
	}
	if (revoked) {
		BOOT_LOG_INF("Keys before key %d revoked", key_index);
	}

	return BOOT_KEY_REVOKE_OK;
}

/**
 * @brief Step of MCUboot for the key revocation: write-protect the page of the first valid key
 * when MCUboot starts the application or serves serial recovery, after its last write of the page.
 * Without the protection the application could make a revoked key valid again: MCUboot does not
 * start it, as it does not start without the protection of its own slots.
 *
 * @param status Step that MCUboot has reached.
 */
void key_revocation_handle_status(mcuboot_status_type_t status)
{
	int result;

	if ((status != MCUBOOT_STATUS_BOOTABLE_IMAGE_FOUND) &&
	    (status != MCUBOOT_STATUS_SERIAL_DFU_ENTERED)) {
		return;
	}

	if (!device_is_ready(key_revocation_write_protect)) {
		BOOT_LOG_ERR("Flash write protection not ready");
		FIH_PANIC;
	}

	result = flash_write_protect_region(key_revocation_write_protect,
					    KEY_REVOCATION_AREA_OFFSET, KEY_REVOCATION_AREA_SIZE);
	if (result != 0) {
		BOOT_LOG_ERR("Key revocation not write-protected (%d)", result);
		FIH_PANIC;
	}
}
