/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * USB transport: USB device state, published on usb_transport_state_channel, and requests of the
 * management interface, published on management_request_channel.
 */

#ifndef TESSERA_USB_TRANSPORT_H_
#define TESSERA_USB_TRANSPORT_H_

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/** State of the USB device. */
enum usb_transport_state {
	/** Not enumerated by a host. */
	USB_TRANSPORT_STATE_NOT_ENUMERATED,
	/** Configured by the host, no token session open. */
	USB_TRANSPORT_STATE_CONFIGURED,
	/** Token session open. Not left until in-flight crypto and settings writes complete. */
	USB_TRANSPORT_STATE_SESSION_OPEN,
};

/** Message of usb_transport_state_channel. */
struct usb_transport_state_message {
	/** State of the USB device. */
	enum usb_transport_state state;
};

/** Request received on the management interface. */
enum management_request {
	/** Reboot into the bootloader (recovery mode). */
	MANAGEMENT_REQUEST_ENTER_BOOTLOADER,
	/** Reboot the application. */
	MANAGEMENT_REQUEST_REBOOT,
};

/** Message of management_request_channel. */
struct management_request_message {
	/** Received request. */
	enum management_request request;
};

/** State of the USB device. Published by the USB transport only. */
ZBUS_CHAN_DECLARE(usb_transport_state_channel);

/** Requests of the management interface. Published by the USB transport only. */
ZBUS_CHAN_DECLARE(management_request_channel);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_USB_TRANSPORT_H_ */
