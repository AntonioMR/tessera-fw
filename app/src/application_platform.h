/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: platform hooks of the state machine.
 *
 * The state machine reaches the boot chain, the fault records and the system power through these
 * functions only. application_platform.c gives their default implementation. The services that
 * own each function replace it, and the unit tests replace all of them with fakes.
 */

#ifndef TESSERA_APPLICATION_PLATFORM_H_
#define TESSERA_APPLICATION_PLATFORM_H_

#include <stdbool.h>
#include <stdint.h>

/** Target of a reboot. */
enum application_platform_reboot_target {
	/** Boot the application again. */
	APPLICATION_PLATFORM_REBOOT_TARGET_APPLICATION,
	/** Stay in the bootloader, in recovery mode. */
	APPLICATION_PLATFORM_REBOOT_TARGET_BOOTLOADER,
};

/**
 * @brief Run the self-test of Init.
 *
 * @retval 0  The self-test passed.
 * @retval <0 The self-test failed.
 */
int application_platform_self_test(void);

/**
 * @brief Tell whether the running image is confirmed.
 *
 * @retval true  The image is confirmed.
 * @retval false The image is in test mode: the bootloader reverts it if it is not confirmed.
 */
bool application_platform_image_is_confirmed(void);

/**
 * @brief Confirm the running image.
 *
 * @retval 0  The image is confirmed.
 * @retval <0 The image could not be confirmed.
 */
int application_platform_image_confirm(void);

/**
 * @brief Get the quarantined modules.
 *
 * @return Mask of the quarantined modules, one bit per module_runtime_index().
 */
uint32_t application_platform_quarantined_modules(void);

/**
 * @brief Reboot the device.
 *
 * Does not return on a real target.
 *
 * @param target Image to boot.
 */
void application_platform_reboot(enum application_platform_reboot_target target);

/**
 * @brief Prepare System OFF: arm the wake-up sources, once they are inactive.
 *
 * @retval 0  System OFF can be entered.
 * @retval <0 A wake-up source stayed active, or could not be armed: System OFF must not be
 *            entered, it would end at once or never.
 */
int application_platform_prepare_power_off(void);

/**
 * @brief Enter System OFF.
 *
 * Does not return on a real target.
 */
void application_platform_power_off(void);

/**
 * @brief Record that the services did not quiesce before System OFF, which was aborted.
 */
void application_platform_quiesce_failed(void);

#endif /* TESSERA_APPLICATION_PLATFORM_H_ */
