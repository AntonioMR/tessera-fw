/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: default implementation of the platform hooks.
 *
 * See application_platform.h.
 *
 * The image is always reported as confirmed and no module is quarantined until the boot chain
 * and the fault records provide that information. A bootloader request sets the boot mode that
 * MCUboot reads at the next boot; a target without a boot mode (native_sim) reboots the
 * application.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/retention/bootmode.h>
#include <zephyr/sys/poweroff.h>
#include <zephyr/sys/reboot.h>

#include <tessera/power.h>
#include <tessera/version.h>

#include "application_platform.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(application, CONFIG_TESSERA_APPLICATION_LOG_LEVEL);

/**
 * @brief Run the self-test of Init.
 *
 * @retval 0  The self-test passed.
 * @retval <0 The self-test failed.
 *
 * @internal
 * The self-test checks that the hardware-revision straps match the image. A failure is the error
 * of version_hardware_revision_check().
 * @endinternal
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
 * @retval true  The image is confirmed.
 * @retval false The image is in test mode: the bootloader reverts it if it is not confirmed.
 *
 * @internal
 * Always true: the image state is not available yet.
 * @endinternal
 */
bool application_platform_image_is_confirmed(void)
{
	return true;
}

/**
 * @brief Confirm the running image.
 *
 * @retval 0  The image is confirmed.
 * @retval <0 The image could not be confirmed.
 *
 * @internal
 * Always 0: the image is already reported as confirmed.
 * @endinternal
 */
int application_platform_image_confirm(void)
{
	return 0;
}

/**
 * @brief Get the quarantined modules.
 *
 * @return Mask of the quarantined modules, one bit per module_runtime_index().
 *
 * @internal
 * Always 0: there are no fault records yet.
 * @endinternal
 */
uint32_t application_platform_quarantined_modules(void)
{
	return 0;
}

/* Two definitions, not IS_ENABLED(): bootmode_set() is not built without the boot mode, and the
 * coverage builds (-O0) would still link the call.
 */
#ifdef CONFIG_RETENTION_BOOT_MODE
/**
 * @brief Set the boot mode for the bootloader: MCUboot enters recovery mode at the next boot.
 *
 * When the boot mode cannot be written, the application boots again.
 */
static void application_platform_request_bootloader(void)
{
	int result = bootmode_set(BOOT_MODE_TYPE_BOOTLOADER);

	if (result < 0) {
		LOG_ERR("Boot mode not set (%d): rebooting the application", result);
		return;
	}

	LOG_INF("Rebooting into the bootloader");
}
#else
/**
 * @brief Request the bootloader on a target without a boot mode (native_sim, no bootloader): the
 * application boots again.
 */
static void application_platform_request_bootloader(void)
{
	LOG_WRN("Recovery mode not available: rebooting the application");
}
#endif

/**
 * @brief Reboot the device.
 *
 * Does not return on a real target.
 *
 * @param target Image to boot.
 *
 * @internal
 * The bootloader target sets the boot mode first.
 * @endinternal
 */
void application_platform_reboot(enum application_platform_reboot_target target)
{
	if (target == APPLICATION_PLATFORM_REBOOT_TARGET_BOOTLOADER) {
		application_platform_request_bootloader();
	}

	LOG_PANIC();
	sys_reboot(SYS_REBOOT_COLD);
}

/**
 * @brief Prepare System OFF: arm the wake-up sources, once they are inactive.
 *
 * @retval 0  System OFF can be entered.
 * @retval <0 A wake-up source stayed active, or could not be armed: System OFF must not be
 *            entered, it would end at once or never.
 */
int application_platform_prepare_power_off(void)
{
	return power_prepare_system_off();
}

/**
 * @brief Enter System OFF.
 *
 * Does not return on a real target.
 *
 * @internal
 * A target without System OFF reboots instead: native_sim ends.
 * @endinternal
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
 * @brief Record that the services did not quiesce before System OFF, which was aborted.
 */
void application_platform_quiesce_failed(void)
{
	LOG_ERR("Services did not quiesce: System OFF aborted");
}
