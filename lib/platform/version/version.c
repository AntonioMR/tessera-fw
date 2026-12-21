/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup version
 * @brief Version module: version information of the bootloader, and the log of the versions of the
 * application and the bootloader at start-up.
 *
 * See <tessera/version.h>.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/init.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/printk.h>

#include <tessera/version.h>

#ifdef CONFIG_TESSERA_BOOTLOADER_SLOTS
#include <tessera/drivers/bootloader_slots.h>
#endif

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(version, CONFIG_TESSERA_VERSION_LOG_LEVEL);

/** Size of the text of one slot in the log, "version 32767, invalidated", terminator included. */
#define VERSION_SLOT_TEXT_SIZE 40U

/** Slot S0 of the bootloader, as reported. */
#define VERSION_BOOTLOADER_SLOT_S0 0U

/** Slot S1 of the bootloader, as reported. */
#define VERSION_BOOTLOADER_SLOT_S1 1U

#ifdef CONFIG_TESSERA_BOOTLOADER_SLOTS
BUILD_ASSERT(VERSION_BOOTLOADER_SLOT_COUNT == BOOTLOADER_SLOTS_COUNT, "S0 and S1");

/** The bootloader slots device. */
static const struct device *const version_bootloader_slots =
	DEVICE_DT_GET(DT_NODELABEL(bootloader_slots));

/**
 * @brief Read the version information of the bootloader: the slots, the slot that runs and the
 * version information of the bootloader that runs.
 *
 * The version information is read from the code of the bootloader of the slot that runs; it is
 * known when it is valid (version_info_is_valid()) and describes the MCUboot of that slot.
 *
 * @param[out] bootloader Version information of the bootloader.
 *
 * @retval 0        Success.
 * @retval -ENOTSUP The image has no bootloader slots driver, as on native_sim.
 * @retval -ENODEV  The bootloader slots device is not ready.
 * @retval <0       Error from the bootloader slots driver.
 *
 * @internal
 * With the bootloader slots driver. A slot that runs without a valid version information of its
 * own MCUboot, such as an MCUboot built without it, leaves info_known false.
 * @endinternal
 */
int version_bootloader_read(struct version_bootloader *bootloader)
{
	struct bootloader_slots_state state = {.active = BOOTLOADER_SLOTS_NONE};
	uint8_t expected_image;
	int result;

	__ASSERT_NO_MSG(bootloader != NULL);

	(void)memset(bootloader, 0, sizeof(*bootloader));
	bootloader->active_slot = VERSION_BOOTLOADER_SLOT_NONE;

	if (!device_is_ready(version_bootloader_slots)) {
		return -ENODEV;
	}

	result = bootloader_slots_read(version_bootloader_slots, &state);
	if (result < 0) {
		return result;
	}

	for (size_t slot = 0; slot < VERSION_BOOTLOADER_SLOT_COUNT; slot++) {
		bootloader->valid[slot] = state.slots[slot].present && state.slots[slot].valid;
		bootloader->firmware_versions[slot] = state.slots[slot].firmware_version;
	}

	if ((state.active != BOOTLOADER_SLOTS_S0) && (state.active != BOOTLOADER_SLOTS_S1)) {
		return 0;
	}
	bootloader->active_slot = (uint8_t)state.active;

	result = bootloader_slots_read_code(version_bootloader_slots, state.active,
					    VERSION_INFO_OFFSET, &bootloader->info,
					    sizeof(bootloader->info));
	expected_image = (state.active == BOOTLOADER_SLOTS_S1) ? VERSION_IMAGE_MCUBOOT_S1
							       : VERSION_IMAGE_MCUBOOT_S0;
	bootloader->info_known = (result == 0) && version_info_is_valid(&bootloader->info) &&
				 (bootloader->info.image == expected_image);
	if (!bootloader->info_known) {
		(void)memset(&bootloader->info, 0, sizeof(bootloader->info));
	}

	return 0;
}
#else
/**
 * @brief Read the version information of the bootloader: the slots, the slot that runs and the
 * version information of the bootloader that runs.
 *
 * The version information is read from the code of the bootloader of the slot that runs; it is
 * known when it is valid (version_info_is_valid()) and describes the MCUboot of that slot.
 *
 * @param[out] bootloader Version information of the bootloader.
 *
 * @retval 0        Success.
 * @retval -ENOTSUP The image has no bootloader slots driver, as on native_sim.
 * @retval -ENODEV  The bootloader slots device is not ready.
 * @retval <0       Error from the bootloader slots driver.
 *
 * @internal
 * Without the bootloader slots driver: no slot, -ENOTSUP.
 * @endinternal
 */
int version_bootloader_read(struct version_bootloader *bootloader)
{
	__ASSERT_NO_MSG(bootloader != NULL);

	(void)memset(bootloader, 0, sizeof(*bootloader));
	bootloader->active_slot = VERSION_BOOTLOADER_SLOT_NONE;

	return -ENOTSUP;
}
#endif

/**
 * @brief Describe one slot of the bootloader: "version 1", "version 1, invalidated" or "empty".
 *
 * @param bootloader Version information of the bootloader.
 * @param slot Slot, VERSION_BOOTLOADER_SLOT_S0 or VERSION_BOOTLOADER_SLOT_S1.
 * @param[out] text Buffer of VERSION_SLOT_TEXT_SIZE bytes.
 */
static void version_slot_text(const struct version_bootloader *bootloader, size_t slot, char *text)
{
	if (bootloader->firmware_versions[slot] == 0U) {
		(void)snprintk(text, VERSION_SLOT_TEXT_SIZE, "empty");
	} else {
		(void)snprintk(text, VERSION_SLOT_TEXT_SIZE, "version %u%s",
			       (unsigned int)bootloader->firmware_versions[slot],
			       bootloader->valid[slot] ? "" : ", invalidated");
	}
}

/**
 * @brief Describe the slots of the bootloader in one line, for the log and the shell.
 *
 * For example "S0 version 1, S1 version 2; S1 runs", or "S0 version 3, invalidated, S1 empty; none
 * runs".
 *
 * @param bootloader Version information of the bootloader.
 * @param[out] text Buffer for the text, terminated.
 * @param size Size of the buffer: VERSION_SLOTS_DESCRIPTION_SIZE is always enough.
 *
 * @retval >=0     Length of the text, terminator excluded.
 * @retval -ENOSPC The buffer is too small: the text is cut.
 */
int version_describe_slots(const struct version_bootloader *bootloader, char *text, size_t size)
{
	char s0_text[VERSION_SLOT_TEXT_SIZE];
	char s1_text[VERSION_SLOT_TEXT_SIZE];
	int length;

	__ASSERT_NO_MSG((bootloader != NULL) && (text != NULL) && (size > 0U));

	version_slot_text(bootloader, VERSION_BOOTLOADER_SLOT_S0, s0_text);
	version_slot_text(bootloader, VERSION_BOOTLOADER_SLOT_S1, s1_text);
	if (bootloader->active_slot == VERSION_BOOTLOADER_SLOT_NONE) {
		length = snprintk(text, size, "S0 %s, S1 %s; none runs", s0_text, s1_text);
	} else {
		length = snprintk(text, size, "S0 %s, S1 %s; S%u runs", s0_text, s1_text,
				  (unsigned int)bootloader->active_slot);
	}

	return ((length < 0) || ((size_t)length >= size)) ? -ENOSPC : length;
}

/**
 * @brief Log the version information of the bootloader: the slots, the one that runs, and the
 * version information of its MCUboot. Nothing without a bootloader slots driver.
 */
static void version_log_bootloader(void)
{
	char description[VERSION_DESCRIPTION_SIZE];
	char slots[VERSION_SLOTS_DESCRIPTION_SIZE];
	struct version_bootloader bootloader;
	int result;

	result = version_bootloader_read(&bootloader);
	if (result == -ENOTSUP) {
		return;
	}
	if (result < 0) {
		LOG_WRN("Bootloader slots not read (%d)", result);
		return;
	}

	(void)version_describe_slots(&bootloader, slots, sizeof(slots));
	LOG_INF("Bootloader slots: %s", slots);
	if (bootloader.info_known) {
		(void)version_describe(&bootloader.info, description, sizeof(description));
		LOG_INF("Bootloader: %s", description);
	} else if (bootloader.active_slot != VERSION_BOOTLOADER_SLOT_NONE) {
		LOG_WRN("Bootloader: no version information in S%u",
			(unsigned int)bootloader.active_slot);
	} else {
		/* No slot runs a bootloader: the slots say it. */
	}
}

/**
 * @brief Log the version information of the application and of the bootloader.
 *
 * The application logs it once at start-up. An image without bootloader slots logs nothing about
 * the bootloader.
 */
void version_log(void)
{
	char description[VERSION_DESCRIPTION_SIZE];

	(void)version_describe(version_firmware(), description, sizeof(description));
	LOG_INF("Firmware: %s", description);
	version_log_bootloader();
}

/**
 * @brief Log the version information once, at start-up.
 *
 * @retval 0 Always.
 */
static int version_log_at_startup(void)
{
	version_log();

	return 0;
}

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-9: Zephyr init macro */
SYS_INIT(version_log_at_startup, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);
