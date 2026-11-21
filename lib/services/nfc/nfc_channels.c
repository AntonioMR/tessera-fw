/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service: zbus channels.
 *
 * See <tessera/nfc.h>.
 */

#include <stdbool.h>

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/nfc.h>

BUILD_ASSERT(sizeof(struct nfc_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "nfc_state_message larger than a zbus message buffer");

/** State of the NFC content service. Published by the NFC content service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(nfc_state_channel, struct nfc_state_message, NULL, NULL, ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.healthy = true, .quiesced = false, .configured = false));

BUILD_ASSERT(sizeof(struct nfc_event_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "nfc_event_message larger than a zbus message buffer");

/** RF events of the NFC tag. Published by the NFC content service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(nfc_event_channel, struct nfc_event_message, NULL, NULL, ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.event = NFC_EVENT_RF_FIELD_DETECTED));
