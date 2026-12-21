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

#include <tessera/application.h>

/** Report of the bootloader on the last update. */
struct application_platform_update_report {
	/** The bootloader reverted an update before this start-up. */
	bool reverted;
	/** version holds the version of the reverted image. */
	bool version_known;
	/** Version of the reverted image, when version_known. */
	struct application_image_version version;
};

/** Target of a reboot. */
enum application_platform_reboot_target {
	/** Boot the application again. */
	APPLICATION_PLATFORM_REBOOT_TARGET_APPLICATION,
	/** Stay in the bootloader, in recovery mode. */
	APPLICATION_PLATFORM_REBOOT_TARGET_BOOTLOADER,
};

/**
 * @brief Read the report of the bootloader on the last update, and clear it.
 *
 * @param[out] report Report: nothing reverted when the bootloader gives no report.
 */
void application_platform_take_update_report(struct application_platform_update_report *report);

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
 * @brief Tell whether the faults that no module caused reached the quarantine limit.
 *
 * @retval true  The application stays in Error, with the error code of a fault that no module
 *               caused.
 * @retval false Fewer faults.
 */
bool application_platform_unattributable_faults_exceeded(void);

/**
 * @brief Tell the fault records whether the application is in Run, for the stable boot.
 *
 * @param running true on entry into Run, false when the application leaves Run.
 */
void application_platform_run_state_set(bool running);

/**
 * @brief Give the fault records the faults before quarantine (K) and the stable-boot time (T).
 *
 * @param quarantine_faults K, from the settings service.
 * @param stable_boot_time_s T in seconds, from the settings service.
 */
void application_platform_fault_parameters_set(uint32_t quarantine_faults,
					       uint32_t stable_boot_time_s);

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
