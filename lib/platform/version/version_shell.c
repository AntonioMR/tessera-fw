/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup version
 * @brief Version module: shell command "version".
 *
 * Prints the version information of the image, the hardware revision of the last read of the
 * straps, and the bootloader that runs.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/shell/shell.h>

#include <tessera/version.h>

/**
 * @brief Shell command "version": the version information, the hardware revision and the
 * bootloader.
 *
 * @param shell Shell that runs the command.
 * @param argc Number of arguments, the command included.
 * @param argv Arguments, unused.
 *
 * @retval 0 Always.
 */
static int version_shell_command(const struct shell *shell, size_t argc, char **argv)
{
	char description[VERSION_DESCRIPTION_SIZE];
	char slots[VERSION_SLOTS_DESCRIPTION_SIZE];
	struct version_bootloader bootloader;
	uint8_t revision;
	int result;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);

	(void)version_describe(version_firmware(), description, sizeof(description));
	shell_print(shell, "Firmware: %s", description);

	if (version_hardware_revision_get(&revision) == 0) {
		shell_print(shell, "Hardware revision: %u", (unsigned int)revision);
	} else {
		shell_print(shell, "Hardware revision: not read yet");
	}

	result = version_bootloader_read(&bootloader);
	if (result == -ENOTSUP) {
		shell_print(shell, "Bootloader: none");
		return 0;
	}
	if (result < 0) {
		shell_print(shell, "Bootloader: not read (%d)", result);
		return 0;
	}

	(void)version_describe_slots(&bootloader, slots, sizeof(slots));
	shell_print(shell, "Bootloader slots: %s", slots);
	if (bootloader.info_known) {
		(void)version_describe(&bootloader.info, description, sizeof(description));
		shell_print(shell, "Bootloader: %s", description);
	} else if (bootloader.active_slot != VERSION_BOOTLOADER_SLOT_NONE) {
		shell_print(shell, "Bootloader: no version information in S%u",
			    (unsigned int)bootloader.active_slot);
	} else {
		/* No slot runs a bootloader: the slots say it. */
	}

	return 0;
}

/** Shell command `version`. */
SHELL_CMD_REGISTER(version, NULL, "Version information of the firmware and the hardware",
		   version_shell_command);
