/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup system_off_wake_up
 * @brief System OFF wake-up driver: public interface.
 */

#ifndef TESSERA_DRIVERS_SYSTEM_OFF_WAKE_UP_H_
#define TESSERA_DRIVERS_SYSTEM_OFF_WAKE_UP_H_

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup system_off_wake_up System OFF wake-up driver
 * @ingroup drivers_layer
 * @brief The lines that wake the system from System OFF (devicetree compatible
 * "tessera,system-off-wake-up").
 *
 * The lines belong to other devices while the system runs (a button, the interrupt output of an
 * NFC tag). The driver leaves them alone until system_off_wake_up_arm(), which the caller runs
 * right before System OFF, once the owners of the lines are quiesced.
 * @{
 */

/**
 * @brief Arm the wake-up lines: implementation of system_off_wake_up_arm().
 *
 * @param dev Wake-up device.
 *
 * @return See system_off_wake_up_arm().
 */
typedef int (*system_off_wake_up_arm_t)(const struct device *dev);

/** Driver API of the System OFF wake-up lines. */
__subsystem struct system_off_wake_up_driver_api {
	/** Arm the wake-up lines. */
	system_off_wake_up_arm_t arm;
};

/**
 * @brief Arm the wake-up lines for System OFF.
 *
 * Each line becomes an input with a level interrupt at its active level: on the nRF52840 the
 * sense mechanism of the GPIO port, whose DETECT signal wakes the chip from System OFF. A line
 * that is active when System OFF is entered wakes the system at once, so nothing is armed while
 * a line is active: the caller tries again later, or gives up System OFF.
 *
 * @param dev Wake-up device.
 *
 * @retval 0 Every line is armed.
 * @retval -EBUSY A line is active: no line is armed.
 * @retval -ENODEV A GPIO controller is not ready.
 * @retval -errno A line cannot be configured or read.
 */
static inline int system_off_wake_up_arm(const struct device *dev)
{
	return DEVICE_API_GET(system_off_wake_up, dev)->arm(dev);
}

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_SYSTEM_OFF_WAKE_UP_H_ */
