/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: zbus channels.
 *
 * See <tessera/token.h>.
 */

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/token.h>

BUILD_ASSERT(sizeof(struct token_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "token_state_message larger than a zbus message buffer");
BUILD_ASSERT(sizeof(struct token_event_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "token_event_message larger than a zbus message buffer");

/** State of the token service. Published by the token service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(token_state_channel, struct token_state_message, NULL, NULL, ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.available = false, .healthy = true,
			       .confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE));

/** Events of the token service. Published by the token service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(token_event_channel, struct token_event_message, NULL, NULL, ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.type = TOKEN_EVENT_TYPE_ANSWERED));
