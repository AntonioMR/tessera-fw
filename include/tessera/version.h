/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup version
 * @brief Version module: public interface.
 */

#ifndef TESSERA_VERSION_H_
#define TESSERA_VERSION_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup version Version
 * @ingroup platform_layer
 * @brief Version information of the firmware and the hardware.
 *
 * Hardware revision: the board carries three revision straps, HW_VER[2:0], read through the
 * "hw-ver-gpios" property of the devicetree "zephyr,user" node. The image is built for one
 * revision, CONFIG_TESSERA_HARDWARE_REVISION.
 * @{
 */

/** Number of hardware-revision straps (HW_VER[2:0]). */
#define VERSION_HARDWARE_REVISION_STRAP_COUNT 3

/**
 * @brief Read the hardware revision from the HW_VER[2:0] straps.
 *
 * The straps are inputs only during the read: they are disconnected afterwards, also on error,
 * so that their input buffers stay off.
 *
 * @param[out] revision Strap value, HW_VER_0 in bit 0.
 *
 * @retval 0       Success.
 * @retval -ENODEV A strap GPIO controller is not ready.
 * @retval <0      Error from the GPIO driver.
 */
int version_hardware_revision_read(uint8_t *revision);

/**
 * @brief Check that the board matches the hardware revision the image was built for.
 *
 * Compares the straps with CONFIG_TESSERA_HARDWARE_REVISION. A failed check is a
 * self-test failure.
 *
 * @retval 0        The board revision matches.
 * @retval -ENOTSUP The board revision differs from the image revision.
 * @retval <0       The straps cannot be read (see version_hardware_revision_read()).
 */
int version_hardware_revision_check(void);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_VERSION_H_ */
