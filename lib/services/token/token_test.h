/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service, module-internal: the hook of the test images.
 *
 * Built with CONFIG_TESSERA_TOKEN_TEST_SHELL only, which test images enable.
 */

#ifndef TESSERA_TOKEN_TEST_H_
#define TESSERA_TOKEN_TEST_H_

#include <stdint.h>

/** Longest latency that the test images set, in milliseconds. */
#define TOKEN_TEST_LATENCY_MAX_MS 60000U

/**
 * @brief Delay every command APDU of the token, as a long operation of the secure element does.
 *
 * The delay runs on the queue of the token, before the command. Power on and power off are not
 * delayed.
 *
 * @param milliseconds Delay, 0 for none, at most TOKEN_TEST_LATENCY_MAX_MS.
 */
void token_module_set_test_latency(uint32_t milliseconds);

#endif /* TESSERA_TOKEN_TEST_H_ */
