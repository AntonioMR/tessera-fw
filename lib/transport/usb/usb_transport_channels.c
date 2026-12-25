/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: zbus channels.
 *
 * See <tessera/usb_transport.h>.
 */

#include <stdbool.h>

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/usb_transport.h>

BUILD_ASSERT(sizeof(struct usb_transport_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "usb_transport_state_message larger than a zbus message buffer");

/** State of the USB device. Published by the USB transport only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(usb_transport_state_channel, struct usb_transport_state_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.state = USB_TRANSPORT_STATE_DETACHED,
			       .confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE));

BUILD_ASSERT(sizeof(struct usb_transport_event_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "usb_transport_event_message larger than a zbus message buffer");

/**
 * Activity of the interfaces, for an activity indicator. Published by the USB transport only,
 * without waiting: an event that finds the channel busy or no zbus message buffer is lost.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(usb_transport_event_channel, struct usb_transport_event_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY, ZBUS_MSG_INIT(.event = USB_TRANSPORT_EVENT_CCID_COMMAND));

BUILD_ASSERT(sizeof(struct management_request_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "management_request_message larger than a zbus message buffer");

/** Requests of the management interface. Published by the USB transport only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(management_request_channel, struct management_request_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY, ZBUS_MSG_INIT(.request = MANAGEMENT_REQUEST_REBOOT));
