/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup ble_transport
 * @brief BLE transport: zbus channels.
 *
 * See <tessera/ble_transport.h>.
 */

#include <stdbool.h>

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/ble_transport.h>

BUILD_ASSERT(sizeof(struct ble_transport_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "ble_transport_state_message larger than a zbus message buffer");

/** State of BLE. Published by the BLE transport only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(ble_transport_state_channel, struct ble_transport_state_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.state = BLE_TRANSPORT_STATE_OFF, .healthy = true,
			       .quiesced = false));
