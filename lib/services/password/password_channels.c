/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service: zbus channels.
 *
 * See <tessera/password.h>.
 */

#include <stdbool.h>

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/password.h>

BUILD_ASSERT(sizeof(struct password_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "password_state_message larger than a zbus message buffer");

BUILD_ASSERT(PASSWORD_SLOT_COUNT <= 8U, "stored_slots has one bit per slot in one byte");

/** State of the password keyboard service. Published by the password keyboard service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(password_state_channel, struct password_state_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.healthy = true, .available = false, .keyboard_ready = false,
			       .typing = false, .stored_slots = 0U, .typable_slots = 0U));

BUILD_ASSERT(sizeof(struct password_event_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "password_event_message larger than a zbus message buffer");

/** Outcomes of the password gestures. Published by the password keyboard service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(password_event_channel, struct password_event_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.type = PASSWORD_EVENT_TYPE_NOT_TYPED, .slot = 0U, .result = 0));
