/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: public interface.
 */

#ifndef TESSERA_USB_TRANSPORT_H_
#define TESSERA_USB_TRANSPORT_H_

#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup usb_transport USB transport
 * @ingroup transport_layer
 * @brief USB device state, published on usb_transport_state_channel, activity of the interfaces,
 * published on usb_transport_event_channel, and requests of the management interface, published
 * on management_request_channel.
 *
 * The USB transport owns the USB device of the badge: its descriptors, the USB power (VBUS)
 * detection that puts the device on the bus and takes it off, and the state of the device as
 * the host drives it.
 * @{
 */

/** State of the USB device. */
enum usb_transport_state {
	/**
	 * Off the bus: no USB power (VBUS), or the device could not be enabled. Also the initial
	 * value.
	 */
	USB_TRANSPORT_STATE_DETACHED,
	/**
	 * On the bus, not configured: the host has not finished the enumeration, or the USB power
	 * comes from a charger without a host.
	 */
	USB_TRANSPORT_STATE_ATTACHED,
	/** Configured by the host: the interfaces can be used. No token session open. */
	USB_TRANSPORT_STATE_CONFIGURED,
	/**
	 * Configured by the host, with a token session open: the host powered on the card of the
	 * CCID interface, and has not powered it off since.
	 */
	USB_TRANSPORT_STATE_SESSION_OPEN,
	/**
	 * The host suspended the bus: it sleeps, or it stopped all traffic. The device keeps its
	 * configuration and returns to it when the host resumes the bus.
	 */
	USB_TRANSPORT_STATE_SUSPENDED,
};

/** Message of usb_transport_state_channel. */
struct usb_transport_state_message {
	/** State of the USB device. */
	enum usb_transport_state state;
	/**
	 * Request of the management interface that waits for a confirmation of the user,
	 * APPLICATION_CONFIRMATION_REQUEST_NONE without one. The outcome comes on
	 * application_event_channel.
	 */
	enum application_confirmation_request confirmation_request;
};

/** Activity of an interface of the USB device. */
enum usb_transport_event {
	/**
	 * The CCID interface received a command of the host. Announced at most once every
	 * CONFIG_TESSERA_USB_TRANSPORT_CCID_EVENT_INTERVAL_MS: the commands in between are not.
	 */
	USB_TRANSPORT_EVENT_CCID_COMMAND,
};

/** Message of usb_transport_event_channel. */
struct usb_transport_event_message {
	/** Event. */
	enum usb_transport_event event;
};

/** Request received on the management interface. */
enum management_request {
	/** Reboot into the bootloader (recovery mode). */
	MANAGEMENT_REQUEST_ENTER_BOOTLOADER,
	/** Reboot the application. */
	MANAGEMENT_REQUEST_REBOOT,
	/** An image upload is complete: its last chunk is written. Closes the upload window. */
	MANAGEMENT_REQUEST_UPLOAD_COMPLETED,
	/** The host closes the access window of the management interface. */
	MANAGEMENT_REQUEST_ACCESS_WINDOW_CLOSE,
};

/** Message of management_request_channel. */
struct management_request_message {
	/** Received request. */
	enum management_request request;
};

/** State of the USB device. Published by the USB transport only. */
ZBUS_CHAN_DECLARE(usb_transport_state_channel);

/**
 * Activity of the interfaces, for an activity indicator. Published by the USB transport only,
 * without waiting: an event that finds the channel busy or no zbus message buffer is lost.
 */
ZBUS_CHAN_DECLARE(usb_transport_event_channel);

/** Requests of the management interface. Published by the USB transport only. */
ZBUS_CHAN_DECLARE(management_request_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_USB_TRANSPORT_H_ */
