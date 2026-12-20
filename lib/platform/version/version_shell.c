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
 * Prints the version information of the image and the hardware revision of the last read of the
 * straps.
 */

#include <stdint.h>

#include <zephyr/shell/shell.h>

#include <tessera/version.h>

/**
 * @brief Shell command "version": the version information and the hardware revision.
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
	uint8_t revision;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);

	(void)version_describe(version_firmware(), description, sizeof(description));
	shell_print(shell, "Firmware: %s", description);

	if (version_hardware_revision_get(&revision) == 0) {
		shell_print(shell, "Hardware revision: %u", (unsigned int)revision);
	} else {
		shell_print(shell, "Hardware revision: not read yet");
	}

	return 0;
}

/** Shell command `version`. */
SHELL_CMD_REGISTER(version, NULL, "Version information of the firmware and the hardware",
		   version_shell_command);
