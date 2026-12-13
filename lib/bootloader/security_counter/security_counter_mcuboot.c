/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Security counter of the application for MCUboot, on a flash page of its own.
 *
 * With CONFIG_MCUBOOT_HW_DOWNGRADE_PREVENTION, MCUboot refuses an application whose security
 * counter, a signed TLV of the image (imgtool --security-counter), is lower than the stored
 * counter: before it installs an update, and on every boot, so an image written by serial
 * recovery too. It raises the stored counter when an image with a higher counter is confirmed or
 * installed permanently, or boots without a swap (serial recovery).
 *
 * The nRF52840 has no hardware counters for MCUboot: the counter is stored in the flash page of
 * the devicetree node security_counter_partition (security_counter_store.c). MCUboot writes it
 * only: the status hook write-protects the page with the flash write protection device of the board
 * (node label flash_write_protect, the ACL on the nRF52840) when MCUboot starts the application or
 * serves serial recovery, until the next reset.
 *
 * Only the application, image 0, has a counter: b0 checks the version of MCUboot (image 1).
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/storage/flash_map.h>

#include <bootutil/bootutil_log.h>
#include <bootutil/fault_injection_hardening.h>
#include <bootutil/mcuboot_status.h>
#include <bootutil/security_cnt.h>

#include <tessera/drivers/flash_write_protect.h>

#include "bootloader_status.h"
#include "security_counter_store.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
BOOT_LOG_MODULE_DECLARE(mcuboot);

/** Flash area of the security counter. */
#define SECURITY_COUNTER_AREA_ID PARTITION_ID(security_counter_partition)

/** Start of the flash page of the security counter, for its write protection. */
#define SECURITY_COUNTER_AREA_OFFSET PARTITION_OFFSET(security_counter_partition)

/** Size of the flash page of the security counter, for its write protection. */
#define SECURITY_COUNTER_AREA_SIZE PARTITION_SIZE(security_counter_partition)

/** Index of the application in MCUboot: the only image with a security counter. */
#define SECURITY_COUNTER_APPLICATION_IMAGE 0U

/** Flash write protection device of the board. */
static const struct device *const security_counter_write_protect =
	DEVICE_DT_GET(DT_NODELABEL(flash_write_protect));

/**
 * @brief Read the stored security counter: open the flash area, scan the store, close it.
 *
 * @param state Set to what the scan found.
 *
 * @retval 0 Success.
 * @retval -errno The flash area could not be opened or read.
 */
static int security_counter_read_state(struct security_counter_store_state *state)
{
	const struct flash_area *area;
	int result = flash_area_open(SECURITY_COUNTER_AREA_ID, &area);

	if (result < 0) {
		BOOT_LOG_ERR("Security counter not opened (%d)", result);
		return result;
	}

	result = security_counter_store_read(area, state);
	flash_area_close(area);
	if (result < 0) {
		BOOT_LOG_ERR("Security counter not read (%d)", result);
	}

	return result;
}

/**
 * @brief Initialise the security counters: nothing to do, the store is read on each request.
 *
 * @return FIH_SUCCESS.
 */
fih_ret boot_nv_security_counter_init(void)
{
	FIH_RET(FIH_SUCCESS);
}

/**
 * @brief Read the stored security counter of an image.
 *
 * @param image_index Index of the image in MCUboot.
 * @param security_counter Set to the stored counter, encoded for fault injection hardening. A
 *                         counter above INT_MAX is stored in the int of the encoding with the same
 *                         bits: MCUboot decodes it back to an unsigned value.
 *
 * @retval FIH_SUCCESS The counter was read.
 * @retval FIH_FAILURE Not the application, or the store could not be read.
 */
fih_ret boot_nv_security_counter_get(uint32_t image_index, fih_int *security_counter)
{
	struct security_counter_store_state state;

	if ((image_index != SECURITY_COUNTER_APPLICATION_IMAGE) || (security_counter == NULL)) {
		FIH_RET(FIH_FAILURE);
	}
	if (security_counter_read_state(&state) < 0) {
		FIH_RET(FIH_FAILURE);
	}

	*security_counter = fih_int_encode((int)state.value);

	FIH_RET(FIH_SUCCESS);
}

/**
 * @brief Raise the stored security counter of an image to the counter of the image that MCUboot
 * installed or validated. A counter that is not higher writes nothing.
 *
 * @param image_index Index of the image in MCUboot.
 * @param image_counter Security counter of the image.
 *
 * @retval 0 The stored counter is at least the counter of the image.
 * @retval -EINVAL Not the application.
 * @retval -errno The store could not be opened, read or written, or it is full.
 */
int32_t boot_nv_security_counter_update(uint32_t image_index, uint32_t image_counter)
{
	const struct flash_area *area;
	bool raised = false;
	int result;

	if (image_index != SECURITY_COUNTER_APPLICATION_IMAGE) {
		return -EINVAL;
	}

	result = flash_area_open(SECURITY_COUNTER_AREA_ID, &area);
	if (result < 0) {
		BOOT_LOG_ERR("Security counter not opened (%d)", result);
		return result;
	}

	result = security_counter_store_raise(area, image_counter, &raised);
	flash_area_close(area);
	if (result < 0) {
		BOOT_LOG_ERR("Security counter not raised to %u (%d)", image_counter, result);
		return result;
	}
	if (raised) {
		BOOT_LOG_INF("Security counter raised to %u", image_counter);
	}

	return 0;
}

/**
 * @brief Whether the stored security counter of an image can take the counter of a new image:
 * the counter is not higher, or the store has an erased slot.
 *
 * @param image_index Index of the image in MCUboot.
 * @param image_counter Security counter of the new image.
 *
 * @retval FIH_SUCCESS The counter can be stored.
 * @retval FIH_FAILURE Not the application, the store could not be read, or it is full.
 */
fih_ret boot_nv_security_counter_is_update_possible(uint32_t image_index, uint32_t image_counter)
{
	struct security_counter_store_state state;

	if (image_index != SECURITY_COUNTER_APPLICATION_IMAGE) {
		FIH_RET(FIH_FAILURE);
	}
	if (security_counter_read_state(&state) < 0) {
		FIH_RET(FIH_FAILURE);
	}
	if (!security_counter_store_can_take(&state, image_counter)) {
		FIH_RET(FIH_FAILURE);
	}

	FIH_RET(FIH_SUCCESS);
}

/**
 * @brief Step of MCUboot for the security counter: write-protect the counter page when MCUboot
 * starts the application or serves serial recovery, after its last write of the counter.
 *
 * Without the protection the application could lower the counter: MCUboot does not start it, as
 * it does not start without the protection of its own slots.
 *
 * @param status Step that MCUboot has reached.
 */
void security_counter_handle_status(mcuboot_status_type_t status)
{
	int result;

	if ((status != MCUBOOT_STATUS_BOOTABLE_IMAGE_FOUND) &&
	    (status != MCUBOOT_STATUS_SERIAL_DFU_ENTERED)) {
		return;
	}

	if (!device_is_ready(security_counter_write_protect)) {
		BOOT_LOG_ERR("Flash write protection not ready");
		FIH_PANIC;
	}

	result = flash_write_protect_region(security_counter_write_protect,
					    SECURITY_COUNTER_AREA_OFFSET,
					    SECURITY_COUNTER_AREA_SIZE);
	if (result != 0) {
		BOOT_LOG_ERR("Security counter not write-protected (%d)", result);
		FIH_PANIC;
	}
}
