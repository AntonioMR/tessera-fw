/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the shell command of the test images.
 *
 * `token latency <milliseconds>` delays every command APDU of the token, as a long operation of
 * the secure element does, so that the end-to-end tests see the time extensions of the CCID
 * interface. Built with CONFIG_TESSERA_TOKEN_TEST_SHELL only, which test images enable.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/shell/shell.h>

#include "token_test.h"

/** Radix of the latency argument: decimal. */
#define TOKEN_TEST_SHELL_RADIX 10

/**
 * @brief Shell command `token latency <milliseconds>`: delay every command APDU of the token.
 *
 * @param shell    Shell of the command.
 * @param argc     Number of arguments: 2.
 * @param argv     Arguments: the command, then the latency in milliseconds.
 *
 * @retval 0       The latency is set.
 * @retval -EINVAL The latency is not a number up to TOKEN_TEST_LATENCY_MAX_MS.
 */
static int token_test_shell_latency(const struct shell *shell, size_t argc, char **argv)
{
	int error = 0;
	const unsigned long latency = shell_strtoul(argv[1], TOKEN_TEST_SHELL_RADIX, &error);

	ARG_UNUSED(argc);

	if ((error != 0) || (latency > TOKEN_TEST_LATENCY_MAX_MS)) {
		shell_error(shell, "Latency: 0 to %u ms", TOKEN_TEST_LATENCY_MAX_MS);
		return -EINVAL;
	}

	token_module_set_test_latency((uint32_t)latency);
	shell_print(shell, "Token latency %lu ms", latency);

	return 0;
}

/** Subcommands of `token`. */
SHELL_STATIC_SUBCMD_SET_CREATE(token_test_shell_commands,
			       SHELL_CMD_ARG(latency, NULL,
					     "Delay every command APDU: latency <milliseconds>",
					     token_test_shell_latency, 2, 0),
			       SHELL_SUBCMD_SET_END);

/** Shell command `token`, of the test images. */
SHELL_CMD_REGISTER(token, &token_test_shell_commands, "Token service test commands", NULL);
