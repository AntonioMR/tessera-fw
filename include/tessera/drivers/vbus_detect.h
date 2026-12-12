/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup vbus_detect
 * @brief VBUS detection driver: public interface.
 */

#ifndef TESSERA_DRIVERS_VBUS_DETECT_H_
#define TESSERA_DRIVERS_VBUS_DETECT_H_

#include <stdbool.h>

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup vbus_detect VBUS detection driver
 * @ingroup drivers_layer
 * @brief Whether the device is powered from USB: VBUS present on the USB connector.
 *
 * The check needs no USB device stack, so that the bootloader can make it at start-up. Each
 * microcontroller family has its own backend, which reads the VBUS detector of the chip; the users
 * reach it through this interface only. On the nRF52840: the USBREGSTATUS register of the POWER
 * peripheral (devicetree compatible "tessera,nrf-vbus-detect").
 * @{
 */

/**
 * @brief Read whether VBUS is present: implementation of vbus_detect_present(). It must not
 * block: callers may run in an interrupt.
 *
 * @param dev VBUS detection device.
 * @param[out] present Whether VBUS is present.
 *
 * @return See vbus_detect_present().
 */
typedef int (*vbus_detect_present_t)(const struct device *dev, bool *present);

/** Driver API of the VBUS detection. */
__subsystem struct vbus_detect_driver_api {
	/** Read whether VBUS is present. */
	vbus_detect_present_t present;
};

/**
 * @brief Read whether VBUS is present: the device is powered from USB.
 *
 * Callable from an interrupt: the backends read their detector without blocking.
 *
 * @param dev VBUS detection device.
 * @param[out] present Whether VBUS is present. Unchanged on an error.
 *
 * @retval 0 Success.
 * @retval -errno The detector cannot be read.
 */
static inline int vbus_detect_present(const struct device *dev, bool *present)
{
	return DEVICE_API_GET(vbus_detect, dev)->present(dev, present);
}

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_VBUS_DETECT_H_ */
