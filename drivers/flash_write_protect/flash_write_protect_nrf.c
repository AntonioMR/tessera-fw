/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup flash_write_protect
 * @brief Flash write protection driver: the flash protection library of the nRF Connect SDK.
 *
 * See <tessera/drivers/flash_write_protect.h>. On the nRF52840 the library takes the next free
 * region of the ACL peripheral and checks that the peripheral took it. The device has no init: the
 * ACL peripheral needs none.
 */

/** Devicetree compatible of the nRF flash write protection. */
#define DT_DRV_COMPAT tessera_nrf_flash_write_protect

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/sys/util.h>

#include <fprotect.h>

#include <tessera/drivers/flash_write_protect.h>

/**
 * @brief Write-protect a region of the internal flash with the flash protection library.
 *
 * @param dev Flash write protection device.
 * @param offset Start of the region in the internal flash.
 * @param size Size of the region.
 *
 * @retval 0 Success.
 * @retval -EINVAL The region is not aligned to a flash page, or is empty.
 * @retval -ENOSPC Every region of the ACL peripheral is in use.
 * @retval -EFAULT The ACL peripheral did not take the region.
 */
static int flash_write_protect_nrf_protect_region(const struct device *dev, uint32_t offset,
						  size_t size)
{
	ARG_UNUSED(dev);

	return fprotect_area(offset, size);
}

/** Driver API of the nRF flash write protection. */
static DEVICE_API(flash_write_protect, flash_write_protect_nrf_api) = {
	.protect_region = flash_write_protect_nrf_protect_region,
};

/**
 * @brief Define the device of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define FLASH_WRITE_PROTECT_NRF_DEFINE(inst)                                                       \
	DEVICE_DT_INST_DEFINE(inst, NULL, NULL, NULL, NULL, POST_KERNEL,                           \
			      CONFIG_KERNEL_INIT_PRIORITY_DEVICE, &flash_write_protect_nrf_api);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(FLASH_WRITE_PROTECT_NRF_DEFINE)
