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
 * With MCUboot, the image state and its confirmation come from MCUboot, and the update report
 * from the byte that MCUboot writes (update_report). A target without MCUboot (native_sim, a build
 * without sysbuild) reports a confirmed image and no update. The quarantine and the stable boot
 * come from the fault service; without it no module is quarantined. A bootloader request sets the
 * boot mode that MCUboot reads at the next boot; a target without a boot mode (native_sim) reboots
 * the application. The security event log takes the events and keeps the firmware record; without
 * its module there is no record.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/retention/bootmode.h>
#include <zephyr/sys/poweroff.h>
#include <zephyr/sys/reboot.h>

#include <tessera/power.h>
#include <tessera/security_log.h>
#include <tessera/version.h>

#ifdef CONFIG_BOOTLOADER_MCUBOOT
#include <zephyr/dfu/mcuboot.h>
#include <zephyr/storage/flash_map.h>
#endif

#ifdef CONFIG_TESSERA_UPDATE_REPORT
#include <tessera/update_report.h>
#endif

#ifdef CONFIG_TESSERA_FAULT
#include <tessera/fault.h>
#endif

#include "application_platform.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(application, CONFIG_TESSERA_APPLICATION_LOG_LEVEL);

/* Two definitions of the MCUboot functions, not IS_ENABLED(): the MCUboot API is not built without
 * MCUboot, and the coverage builds (-O0) would still link the calls.
 */
#if defined(CONFIG_BOOTLOADER_MCUBOOT) && defined(CONFIG_TESSERA_UPDATE_REPORT)
/** Flash area of the secondary slot: the reverted image is there after a revert. */
#define APPLICATION_PLATFORM_SECONDARY_SLOT_ID PARTITION_ID(slot1_partition)

/**
 * @brief Read the report of the bootloader on the last update, and clear it.
 *
 * @param[out] report Report: nothing reverted when the bootloader gives no report.
 *
 * @internal
 * The report of MCUboot (update_report_take()), and the version from the header of the secondary
 * slot: after a revert the swap has put the reverted image there.
 * @endinternal
 */
void application_platform_take_update_report(struct application_platform_update_report *report)
{
	struct mcuboot_img_header header;
	int result;

	(void)memset(report, 0, sizeof(*report));

	result = update_report_take(&report->reverted);
	if (result < 0) {
		LOG_ERR("Cannot read the update report (%d)", result);
		return;
	}

	if (!report->reverted) {
		return;
	}

	result = boot_read_bank_header(APPLICATION_PLATFORM_SECONDARY_SLOT_ID, &header,
				       sizeof(header));
	if (result < 0) {
		LOG_WRN("Cannot read the header of the reverted image (%d)", result);
		return;
	}

	report->version = (struct application_image_version){
		.major = header.h.v1.sem_ver.major,
		.minor = header.h.v1.sem_ver.minor,
		.revision = header.h.v1.sem_ver.revision,
		.build_number = header.h.v1.sem_ver.build_num,
	};
	report->version_known = true;
}
#else
/**
 * @brief Read the report of the bootloader on the last update, and clear it.
 *
 * @param[out] report Report: nothing reverted when the bootloader gives no report.
 *
 * @internal
 * Without MCUboot or without the update report: nothing reverted.
 * @endinternal
 */
void application_platform_take_update_report(struct application_platform_update_report *report)
{
	(void)memset(report, 0, sizeof(*report));
}
#endif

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

#ifdef CONFIG_BOOTLOADER_MCUBOOT
/**
 * @brief Tell whether the running image is confirmed.
 *
 * @retval true  The image is confirmed.
 * @retval false The image is in test mode: the bootloader reverts it if it is not confirmed.
 *
 * @internal
 * From the trailer of the primary slot: an image programmed without a trailer counts as
 * confirmed, as MCUboot does not revert it.
 * @endinternal
 */
bool application_platform_image_is_confirmed(void)
{
	return boot_is_img_confirmed();
}

/**
 * @brief Confirm the running image.
 *
 * @retval 0  The image is confirmed.
 * @retval <0 The image could not be confirmed.
 *
 * @internal
 * Writes the image_ok flag in the trailer of the primary slot.
 * @endinternal
 */
int application_platform_image_confirm(void)
{
	return boot_write_img_confirmed();
}
#else
/**
 * @brief Tell whether the running image is confirmed.
 *
 * @retval true  The image is confirmed.
 * @retval false The image is in test mode: the bootloader reverts it if it is not confirmed.
 *
 * @internal
 * Without MCUboot: always true.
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
 * Without MCUboot: always 0, the image is reported as confirmed.
 * @endinternal
 */
int application_platform_image_confirm(void)
{
	return 0;
}
#endif

/* Two definitions of the fault functions, not IS_ENABLED(): the fault service is not built
 * without CONFIG_TESSERA_FAULT, and the coverage builds (-O0) would still link the calls.
 */
#ifdef CONFIG_TESSERA_FAULT
/**
 * @brief Get the quarantined modules.
 *
 * @return Mask of the quarantined modules, one bit per module_runtime_index().
 *
 * @internal
 * From the fault records: the modules that caused the quarantine limit of faults in consecutive
 * unstable boots.
 * @endinternal
 */
uint32_t application_platform_quarantined_modules(void)
{
	return fault_quarantined_modules();
}

/**
 * @brief Tell whether the faults that no module caused reached the quarantine limit.
 *
 * @retval true  The application stays in Error, with the error code of a fault that no module
 *               caused.
 * @retval false Fewer faults.
 */
bool application_platform_unattributable_faults_exceeded(void)
{
	return fault_unattributable_limit_reached();
}

/**
 * @brief Tell the fault records whether the application is in Run, for the stable boot.
 *
 * @param running true on entry into Run, false when the application leaves Run.
 */
void application_platform_run_state_set(bool running)
{
	fault_run_state_set(running);
}

/**
 * @brief Give the fault records the faults before quarantine (K) and the stable-boot time (T).
 *
 * @param quarantine_faults K, from the settings service.
 * @param stable_boot_time_s T in seconds, from the settings service.
 *
 * @internal
 * The fault service accepts every value of the settings service: the ranges are the same, which
 * the unit tests of the application check.
 * @endinternal
 */
void application_platform_fault_parameters_set(uint32_t quarantine_faults,
					       uint32_t stable_boot_time_s)
{
	(void)fault_quarantine_faults_set(quarantine_faults);
	(void)fault_stable_boot_time_set(stable_boot_time_s);
}

/**
 * @brief Erase the fault records, as part of the erase of the user data.
 */
void application_platform_fault_erase(void)
{
	fault_erase();
}
#else
/**
 * @brief Get the quarantined modules.
 *
 * @return Mask of the quarantined modules, one bit per module_runtime_index().
 *
 * @internal
 * Without the fault service: always 0.
 * @endinternal
 */
uint32_t application_platform_quarantined_modules(void)
{
	return 0;
}

/**
 * @brief Tell whether the faults that no module caused reached the quarantine limit.
 *
 * @retval true  The application stays in Error, with the error code of a fault that no module
 *               caused.
 * @retval false Fewer faults.
 *
 * @internal
 * Without the fault service: always false.
 * @endinternal
 */
bool application_platform_unattributable_faults_exceeded(void)
{
	return false;
}

/**
 * @brief Tell the fault records whether the application is in Run, for the stable boot.
 *
 * @param running true on entry into Run, false when the application leaves Run.
 *
 * @internal
 * Without the fault service: nothing to tell.
 * @endinternal
 */
void application_platform_run_state_set(bool running)
{
	ARG_UNUSED(running);
}

/**
 * @brief Give the fault records the faults before quarantine (K) and the stable-boot time (T).
 *
 * @param quarantine_faults K, from the settings service.
 * @param stable_boot_time_s T in seconds, from the settings service.
 *
 * @internal
 * Without the fault service: no fault records.
 * @endinternal
 */
void application_platform_fault_parameters_set(uint32_t quarantine_faults,
					       uint32_t stable_boot_time_s)
{
	ARG_UNUSED(quarantine_faults);
	ARG_UNUSED(stable_boot_time_s);
}

/**
 * @brief Erase the fault records, as part of the erase of the user data.
 *
 * @internal
 * Without the fault service: no fault records.
 * @endinternal
 */
void application_platform_fault_erase(void)
{
}
#endif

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

/** Longest wait for a request of the security event log, in Init. */
#define APPLICATION_PLATFORM_SECURITY_LOG_TIMEOUT K_MSEC(500)

#ifdef CONFIG_TESSERA_VERSION_INFO
/**
 * @brief Get the version of the running image.
 *
 * @return major.minor.revision (SECURITY_LOG_VERSION()).
 *
 * @internal
 * From the version information of the image.
 * @endinternal
 */
uint32_t application_platform_running_version(void)
{
	const struct version_info *info = version_firmware();

	return SECURITY_LOG_VERSION(info->version, info->subversion, info->revision);
}
#else
/**
 * @brief Get the version of the running image.
 *
 * @return major.minor.revision (SECURITY_LOG_VERSION()).
 *
 * @internal
 * Without version information: 0.0.0.
 * @endinternal
 */
uint32_t application_platform_running_version(void)
{
	return 0U;
}
#endif

#ifdef CONFIG_BOOTLOADER_MCUBOOT
/**
 * @brief Read the version of the image in the secondary slot.
 *
 * @param[out] version Version of the image.
 *
 * @retval 0       The secondary slot holds an image.
 * @retval -ENOENT It holds none, or the target has no secondary slot.
 *
 * @internal
 * From the header of the secondary slot: an erased slot has no header magic.
 * @endinternal
 */
int application_platform_secondary_image_version(struct application_image_version *version)
{
	struct mcuboot_img_header header;

	if (boot_read_bank_header(PARTITION_ID(slot1_partition), &header, sizeof(header)) != 0) {
		return -ENOENT;
	}

	*version = (struct application_image_version){
		.major = header.h.v1.sem_ver.major,
		.minor = header.h.v1.sem_ver.minor,
		.revision = header.h.v1.sem_ver.revision,
		.build_number = header.h.v1.sem_ver.build_num,
	};

	return 0;
}
#else
/**
 * @brief Read the version of the image in the secondary slot.
 *
 * @param[out] version Version of the image.
 *
 * @retval 0       The secondary slot holds an image.
 * @retval -ENOENT It holds none, or the target has no secondary slot.
 *
 * @internal
 * Without MCUboot there is no secondary slot.
 * @endinternal
 */
int application_platform_secondary_image_version(struct application_image_version *version)
{
	ARG_UNUSED(version);

	return -ENOENT;
}
#endif

/**
 * @brief Record an event in the security event log, without waiting.
 *
 * @param type Type.
 * @param detail Detail.
 * @param value First value.
 * @param value2 Second value.
 */
void application_platform_record_event(enum security_log_event_type type, uint8_t detail,
				       uint32_t value, uint32_t value2)
{
	security_log_record(type, detail, value, value2);
}

#ifdef CONFIG_TESSERA_SECURITY_LOG_MODULE
/**
 * @brief Get the firmware record of the security event log. Called in Init only.
 *
 * @param[out] record The record.
 *
 * @retval 0       Success.
 * @retval -ENODEV No security event log runs.
 * @retval <0      The log did not answer.
 */
int application_platform_firmware_record_get(struct security_log_firmware *record)
{
	return security_log_firmware_get(record, APPLICATION_PLATFORM_SECURITY_LOG_TIMEOUT);
}

/**
 * @brief Set the firmware record of the security event log. Called in Init only.
 *
 * @param record The record.
 *
 * @retval 0       Success.
 * @retval -ENODEV No security event log runs.
 * @retval <0      The log did not answer, or the write failed.
 */
int application_platform_firmware_record_set(const struct security_log_firmware *record)
{
	return security_log_firmware_set(record, APPLICATION_PLATFORM_SECURITY_LOG_TIMEOUT);
}
#else
/**
 * @brief Get the firmware record of the security event log. Called in Init only.
 *
 * @param[out] record The record.
 *
 * @retval 0       Success.
 * @retval -ENODEV No security event log runs.
 * @retval <0      The log did not answer.
 *
 * @internal
 * Without the module of the log: no record.
 * @endinternal
 */
int application_platform_firmware_record_get(struct security_log_firmware *record)
{
	ARG_UNUSED(record);

	return -ENODEV;
}

/**
 * @brief Set the firmware record of the security event log. Called in Init only.
 *
 * @param record The record.
 *
 * @retval 0       Success.
 * @retval -ENODEV No security event log runs.
 * @retval <0      The log did not answer, or the write failed.
 *
 * @internal
 * Without the module of the log: no record.
 * @endinternal
 */
int application_platform_firmware_record_set(const struct security_log_firmware *record)
{
	ARG_UNUSED(record);

	return -ENODEV;
}
#endif
