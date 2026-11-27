/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: zbus channels.
 *
 * See <tessera/security_key.h>.
 */

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/security_key.h>

BUILD_ASSERT(sizeof(struct security_key_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "security_key_state_message larger than a zbus message buffer");

/** State of the security key service. Published by the security key service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(security_key_state_channel, struct security_key_state_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.healthy = true,
			       .confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE));
