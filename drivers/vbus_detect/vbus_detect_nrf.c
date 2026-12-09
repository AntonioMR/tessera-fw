/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup vbus_detect
 * @brief VBUS detection driver: the VBUS detector of the nRF POWER peripheral.
 *
 * See <tessera/drivers/vbus_detect.h>. The detector runs whenever the chip is powered: the device
 * has no init, and reading the USBREGSTATUS register cannot fail.
 */

/** Devicetree compatible of the nRF VBUS detector. */
#define DT_DRV_COMPAT tessera_nrf_vbus_detect

#include <stdbool.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/sys/util.h>

#include <hal/nrf_power.h>

#include <tessera/drivers/vbus_detect.h>

/**
 * @brief Read whether VBUS is present: the VBUSDETECT field of USBREGSTATUS.
 *
 * @param dev VBUS detection device.
 * @param[out] present Whether VBUS is present.
 *
 * @retval 0 Always.
 */
static int vbus_detect_nrf_present(const struct device *dev, bool *present)
{
	ARG_UNUSED(dev);

	*present = nrf_power_usbregstatus_vbusdet_get(NRF_POWER);

	return 0;
}

/** Driver API of the nRF VBUS detector. */
static DEVICE_API(vbus_detect, vbus_detect_nrf_api) = {
	.present = vbus_detect_nrf_present,
};

/**
 * @brief Define the device of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define VBUS_DETECT_NRF_DEFINE(inst)                                                               \
	DEVICE_DT_INST_DEFINE(inst, NULL, NULL, NULL, NULL, POST_KERNEL,                           \
			      CONFIG_KERNEL_INIT_PRIORITY_DEVICE, &vbus_detect_nrf_api);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(VBUS_DETECT_NRF_DEFINE)
