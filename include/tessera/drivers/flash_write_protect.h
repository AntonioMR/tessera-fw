/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup flash_write_protect
 * @brief Flash write protection driver: public interface.
 */

#ifndef TESSERA_DRIVERS_FLASH_WRITE_PROTECT_H_
#define TESSERA_DRIVERS_FLASH_WRITE_PROTECT_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup flash_write_protect Flash write protection driver
 * @ingroup drivers_layer
 * @brief Write protection of a region of the internal flash, until the next reset.
 *
 * The bootloader protects the flash that later code must not change before it starts that code:
 * the protection holds until the next reset, and no code can lift it before then. Each
 * microcontroller family has its own backend; the users reach it through this interface only. On
 * the nRF52840: a region of the ACL peripheral, through the flash protection library of the nRF
 * Connect SDK (devicetree compatible "tessera,nrf-flash-write-protect").
 * @{
 */

/**
 * @brief Write-protect a region of the internal flash: implementation of
 * flash_write_protect_region().
 *
 * @param dev Flash write protection device.
 * @param offset Start of the region in the internal flash.
 * @param size Size of the region.
 *
 * @return See flash_write_protect_region().
 */
typedef int (*flash_write_protect_region_t)(const struct device *dev, uint32_t offset, size_t size);

/** Driver API of the flash write protection. */
__subsystem struct flash_write_protect_driver_api {
	/** Write-protect a region of the internal flash. */
	flash_write_protect_region_t protect_region;
};

/**
 * @brief Write-protect a region of the internal flash until the next reset.
 *
 * @param dev Flash write protection device.
 * @param offset Start of the region in the internal flash: a multiple of the protection block of
 *               the chip (a flash page on the nRF52840).
 * @param size Size of the region: a multiple of the protection block, not zero.
 *
 * @retval 0 Success: writes to the region fail until the next reset.
 * @retval -EINVAL The region is not aligned to the protection block, or is empty.
 * @retval -ENOSPC Every protection region of the chip is in use.
 * @retval -EFAULT The chip did not take the protection.
 */
static inline int flash_write_protect_region(const struct device *dev, uint32_t offset, size_t size)
{
	return DEVICE_API_GET(flash_write_protect, dev)->protect_region(dev, offset, size);
}

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_FLASH_WRITE_PROTECT_H_ */
