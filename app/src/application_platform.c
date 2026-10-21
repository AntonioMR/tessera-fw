/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Application: default implementation of the platform hooks. See application_platform.h.
 *
 * The image is always reported as confirmed and no module is quarantined until the boot chain
 * and the fault records provide that information. A bootloader request reboots the application
 * until the boot mode for the bootloader is available.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/sys/poweroff.h>
#include <zephyr/sys/reboot.h>

#include <tessera/version.h>

#include "application_platform.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(application, CONFIG_TESSERA_APPLICATION_LOG_LEVEL);

/**
 * @brief Run the self-test of Init: the hardware-revision straps match the image.
 *
 * @retval 0  The self-test passed.
 * @retval <0 Error from version_hardware_revision_check().
 */
int application_platform_self_test(void)
{
	if (IS_ENABLED(CONFIG_TESSERA_VERSION)) {
		return version_hardware_revision_check();
	}

	return 0;
}

/**
 * @brief Tell whether the running image is confirmed.
 *
 * @retval true Always: the image state is not available yet.
 */
bool application_platform_image_is_confirmed(void)
{
	return true;
}

/**
 * @brief Confirm the running image.
 *
 * @retval 0 Always: the image is already confirmed.
 */
int application_platform_image_confirm(void)
{
	return 0;
}

/**
 * @brief Get the quarantined modules.
 *
 * @return 0: no fault records yet.
 */
uint32_t application_platform_quarantined_modules(void)
{
	return 0;
}

/**
 * @brief Reboot the device.
 *
 * @param target Image to boot. The bootloader target reboots the application for now.
 */
void application_platform_reboot(enum application_platform_reboot_target target)
{
	if (target == APPLICATION_PLATFORM_REBOOT_TARGET_BOOTLOADER) {
		LOG_WRN("Recovery mode not available: rebooting the application");
	}

	LOG_PANIC();
	sys_reboot(SYS_REBOOT_COLD);
}

/**
 * @brief Enter System OFF. A target without System OFF reboots instead: native_sim ends.
 */
void application_platform_power_off(void)
{
	LOG_PANIC();

	if (IS_ENABLED(CONFIG_POWEROFF)) {
		sys_poweroff();
	} else {
		LOG_WRN("System OFF not available: rebooting");
		sys_reboot(SYS_REBOOT_COLD);
	}
}

/**
 * @brief Record that the services did not quiesce before System OFF.
 */
void application_platform_quiesce_failed(void)
{
	LOG_ERR("Services did not quiesce: System OFF aborted");
}
