/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: zbus channels.
 *
 * See <tessera/crypto.h>.
 */

#include <stdbool.h>

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/crypto.h>

BUILD_ASSERT(sizeof(struct crypto_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "crypto_state_message larger than a zbus message buffer");

/** State of the crypto service. Published by the crypto service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(crypto_state_channel, struct crypto_state_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.activity = CRYPTO_ACTIVITY_IDLE, .healthy = true, .quiesced = false,
			       .self_test_done = false, .erase_marker_checked = false,
			       .erase_marked = false, .erase_step = USER_DATA_ERASE_STEP_NONE,
			       .erase_result = USER_DATA_ERASE_RESULT_NONE));
