/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: module, USB power and device state.
 *
 * See <tessera/usb_transport.h>.
 *
 * The USB device stack reports its events (VBUS ready or removed, bus reset, suspend, resume,
 * configuration, errors) through a message callback on the system work queue. The callback only
 * publishes the event on usb_transport_device_event_channel, a channel of this module alone: the
 * module listener handles the event on the module queue, as the other modules handle their
 * messages.
 *
 * - VBUS ready puts the device on the bus, and VBUS removed takes it off. A controller that does
 *   not detect VBUS (the virtual controller of native_sim) has the device on the bus from the
 *   start-up. Each VBUS event is also reported to the power service, which publishes the power
 *   source: the USB device stack is the only receiver of the VBUS events of the controller.
 * - The state published on usb_transport_state_channel follows from four facts: the device is
 *   on the bus, the host configured it, the host suspended the bus, and the host has the card of
 *   the CCID interface powered on (a token session).
 * - The same message announces the request of the management interface that waits for a
 *   confirmation of the user (the upload window). It is withdrawn when the device leaves the
 *   configured state.
 * - The CCID interface follows the state and the answers of the token (usb_transport_ccid.c).
 */

#include <errno.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/module_runtime.h>
#include <tessera/power.h>
#include <tessera/token.h>
#include <tessera/usb_transport.h>

/* Also the API of the USB device stack, <zephyr/usb/usbd.h>. */
#include "usb_transport_device.h"
#include "usb_transport_ccid.h"
#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

/** Start order of the USB transport module: a transport. */
#define USB_TRANSPORT_MODULE_ORDER 300

/** Notification priority of the module listener on each channel. */
#define USB_TRANSPORT_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish a zbus message. */
#define USB_TRANSPORT_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Event of the USB device stack, copied from its message. Message of the device event channel. */
struct usb_transport_device_event_message {
	/** Type of the message. */
	enum usbd_msg_type type;
	/** Status or value of the message: the configuration value of USBD_MSG_CONFIGURATION. */
	int status;
};

/** Facts about the device, from which the published state follows. */
struct usb_transport_module_status {
	/** The device is on the bus. */
	bool enabled;
	/** The host selected a configuration. */
	bool configured;
	/** The host suspended the bus. */
	bool suspended;
	/** The host has the card of the CCID interface powered on. */
	bool session_open;
};

static int usb_transport_module_init(void);

/** The USB transport module: not essential. */
MODULE_RUNTIME_DEFINE(usb_transport, USB_TRANSPORT_MODULE_ORDER,
		      CONFIG_TESSERA_USB_TRANSPORT_QUEUE_PRIORITY,
		      CONFIG_TESSERA_USB_TRANSPORT_QUEUE_STACK_SIZE, false,
		      usb_transport_module_init, CONFIG_TESSERA_USB_TRANSPORT_JOB_TIME_LIMIT_MS);

BUILD_ASSERT(sizeof(struct usb_transport_device_event_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "usb_transport_device_event_message larger than a zbus message buffer");

/**
 * Events of the USB device stack: published by the message callback, observed by the module
 * listener only, so not declared in a header. Nothing reads the initial value.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(usb_transport_device_event_channel, struct usb_transport_device_event_message,
		 NULL, NULL, ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.type = USBD_MSG_VBUS_REMOVED, .status = 0));

/** Facts about the device. Changed on the module queue only. */
static struct usb_transport_module_status usb_transport_module_status;

/** State published on usb_transport_state_channel. Changed on the module queue only. */
static struct usb_transport_state_message usb_transport_module_state = {
	.state = USB_TRANSPORT_STATE_DETACHED,
};

/**
 * @brief Tell whether a state of the USB device is configured by a host.
 *
 * @param state State of the USB device.
 *
 * @retval true  Configured, with or without a token session.
 * @retval false Detached, attached or suspended.
 */
static bool usb_transport_module_is_configured(enum usb_transport_state state)
{
	return (state == USB_TRANSPORT_STATE_CONFIGURED) ||
	       (state == USB_TRANSPORT_STATE_SESSION_OPEN);
}

/**
 * @brief Publish the state if it changed.
 *
 * When the device leaves the configured state, the management interface loses its host: its
 * request that waits for a confirmation is withdrawn in the same message.
 *
 * @param state New state.
 */
static void usb_transport_module_set_state(const struct usb_transport_state_message *state)
{
	const bool unconfigured =
		usb_transport_module_is_configured(usb_transport_module_state.state) &&
		!usb_transport_module_is_configured(state->state);
	int result;

	if ((state->state == usb_transport_module_state.state) &&
	    (state->confirmation_request == usb_transport_module_state.confirmation_request)) {
		return;
	}

	usb_transport_module_state = *state;

	if (unconfigured && (usb_transport_module_state.confirmation_request !=
			     APPLICATION_CONFIRMATION_REQUEST_NONE)) {
		usb_transport_module_state.confirmation_request =
			APPLICATION_CONFIRMATION_REQUEST_NONE;
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE
		usb_transport_management_on_unconfigured();
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_ACCESS
		usb_transport_management_access_on_unconfigured();
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE
		usb_transport_management_user_data_erase_on_unconfigured();
#endif
	}

	result = zbus_chan_pub(&usb_transport_state_channel, &usb_transport_module_state,
			       USB_TRANSPORT_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the state (%d)", result);
	}
}

/** @brief Publish the state that follows from the facts about the device, if it changed. */
static void usb_transport_module_update_state(void)
{
	struct usb_transport_state_message state = usb_transport_module_state;

	if (!usb_transport_module_status.enabled) {
		state.state = USB_TRANSPORT_STATE_DETACHED;
	} else if (usb_transport_module_status.suspended) {
		state.state = USB_TRANSPORT_STATE_SUSPENDED;
	} else if (usb_transport_module_status.configured) {
		state.state = usb_transport_module_status.session_open
				      ? USB_TRANSPORT_STATE_SESSION_OPEN
				      : USB_TRANSPORT_STATE_CONFIGURED;
	} else {
		state.state = USB_TRANSPORT_STATE_ATTACHED;
	}

	usb_transport_module_set_state(&state);
}

/**
 * @brief Tell the module whether the host has the card powered on: a token session is open.
 * Implemented by the module. Runs on the queue of the USB transport only.
 *
 * @param open The session is open.
 */
void usb_transport_module_set_session_open(bool open)
{
	usb_transport_module_status.session_open = open;
	usb_transport_module_update_state();
}

/**
 * @brief Announce a request that waits for a confirmation of the user on
 * usb_transport_state_channel. Runs on the queue of the USB transport only.
 *
 * @param request Request, APPLICATION_CONFIRMATION_REQUEST_NONE to withdraw it.
 */
void usb_transport_module_announce_request(enum application_confirmation_request request)
{
	struct usb_transport_state_message state = usb_transport_module_state;

	state.confirmation_request = request;
	usb_transport_module_set_state(&state);
}

/** @brief Put the device on the bus, unless it is already there. */
static void usb_transport_module_enable(void)
{
	int result;

	if (usb_transport_module_status.enabled) {
		return;
	}

	result = usb_transport_device_enable();
	if ((result == 0) || (result == -EALREADY)) {
		usb_transport_module_status.enabled = true;
		LOG_INF("USB device on the bus");
	} else {
		LOG_ERR("Cannot enable the USB device (%d)", result);
	}
}

/**
 * @brief Take the device off the bus.
 *
 * Without VBUS the device is off the bus whatever the result: the facts are cleared, and the
 * next VBUS ready enables the device again.
 */
static void usb_transport_module_disable(void)
{
	int result;

	result = usb_transport_device_disable();
	if ((result != 0) && (result != -EALREADY)) {
		LOG_ERR("Cannot disable the USB device (%d)", result);
	}

	usb_transport_module_status.enabled = false;
	usb_transport_module_status.configured = false;
	usb_transport_module_status.suspended = false;
	LOG_INF("USB device off the bus");
}

/**
 * @brief Report a VBUS event to the power service, when the application has it.
 *
 * @param present True when VBUS arrived, false when it went.
 */
static void usb_transport_module_report_vbus(bool present)
{
#ifdef CONFIG_TESSERA_POWER_MODULE
	int result = power_report_vbus(present);

	if (result != 0) {
		LOG_ERR("VBUS report lost (%d)", result);
	}
#else
	ARG_UNUSED(present);
#endif
}

/**
 * @brief Update the facts about the device after an event of the USB device stack, then publish
 * the state.
 *
 * @param event Event.
 */
static void
usb_transport_module_on_device_event(const struct usb_transport_device_event_message *event)
{
	switch (event->type) {
	case USBD_MSG_VBUS_READY:
		usb_transport_module_report_vbus(true);
		usb_transport_module_enable();
		break;
	case USBD_MSG_VBUS_REMOVED:
		usb_transport_module_report_vbus(false);
		usb_transport_module_disable();
		break;
	case USBD_MSG_RESET:
		/* A bus reset returns the device to the default state, without configuration. */
		usb_transport_module_status.configured = false;
		usb_transport_module_status.suspended = false;
		break;
	case USBD_MSG_CONFIGURATION:
		/* Configuration value 0 is the unconfigured state. */
		usb_transport_module_status.configured = (event->status != 0);
		break;
	case USBD_MSG_SUSPEND:
		usb_transport_module_status.suspended = true;
		break;
	case USBD_MSG_RESUME:
		usb_transport_module_status.suspended = false;
		break;
	case USBD_MSG_UDC_ERROR:
	case USBD_MSG_STACK_ERROR:
		LOG_ERR("USB %s (%d)", usbd_msg_type_string(event->type), event->status);
		break;
	default:
		/* Not an event of the device: the messages of the classes are not published. */
		break;
	}

	usb_transport_module_update_state();
}

#if defined(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE) ||                                      \
	defined(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_ACCESS)
/**
 * @brief Pass an event of the application to the requests of the management interface that
 * wait for a confirmation: the upload window, the access window and the erase of the user data.
 *
 * @param message Event of application_event_channel.
 */
static void
usb_transport_module_on_application_event(const struct application_event_message *message)
{
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE
	usb_transport_management_on_application_event(message);
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_ACCESS
	usb_transport_management_access_on_application_event(message);
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE
	usb_transport_management_user_data_erase_on_application_event(message);
#endif
}
#endif

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void usb_transport_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &usb_transport_device_event_channel) {
		usb_transport_module_on_device_event(message);
#if defined(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE) ||                                      \
	defined(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_ACCESS)
	} else if (channel == &application_event_channel) {
		usb_transport_module_on_application_event(message);
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_CCID
	} else if (channel == &token_state_channel) {
		usb_transport_ccid_on_token_state(message);
	} else if (channel == &token_event_channel) {
		usb_transport_ccid_on_token_event(message);
#endif
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/**
 * Listener of the events of the USB device stack, of the confirmation outcomes of the
 * application, and of the state and the answers of the token, on the queue of the module.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(usb_transport, usb_transport_listener,
			       usb_transport_module_on_message);

ZBUS_CHAN_ADD_OBS(usb_transport_device_event_channel, usb_transport_listener,
		  USB_TRANSPORT_MODULE_OBSERVER_PRIORITY);
#if defined(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE) ||                                      \
	defined(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_ACCESS)
ZBUS_CHAN_ADD_OBS(application_event_channel, usb_transport_listener,
		  USB_TRANSPORT_MODULE_OBSERVER_PRIORITY);
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_CCID
ZBUS_CHAN_ADD_OBS(token_state_channel, usb_transport_listener,
		  USB_TRANSPORT_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(token_event_channel, usb_transport_listener,
		  USB_TRANSPORT_MODULE_OBSERVER_PRIORITY);
#endif

/**
 * @brief Tell whether a message of the USB device stack is an event of the device.
 *
 * @param type Type of the message.
 *
 * @retval true  An event that the module handles.
 * @retval false A message of a class, such as the line coding of CDC ACM.
 */
static bool usb_transport_module_is_device_event(enum usbd_msg_type type)
{
	switch (type) {
	case USBD_MSG_VBUS_READY:
	case USBD_MSG_VBUS_REMOVED:
	case USBD_MSG_RESUME:
	case USBD_MSG_SUSPEND:
	case USBD_MSG_RESET:
	case USBD_MSG_CONFIGURATION:
	case USBD_MSG_UDC_ERROR:
	case USBD_MSG_STACK_ERROR:
		return true;
	default:
		return false;
	}
}

/**
 * @brief Message callback of the USB device stack: publish the event for the module.
 *
 * Runs on the system work queue, so it does no more than copy the event and publish it. An event
 * that finds no zbus message buffer within the channel timeout is lost, which is logged.
 *
 * @param context Device context. Unused: the module has one device.
 * @param message Message of the USB device stack.
 */
static void usb_transport_module_on_device_message(struct usbd_context *const context,
						   const struct usbd_msg *const message)
{
	struct usb_transport_device_event_message event;
	int result;

	ARG_UNUSED(context);

	if (!usb_transport_module_is_device_event(message->type)) {
		return;
	}

	event.type = message->type;
	event.status = message->status;

	result = zbus_chan_pub(&usb_transport_device_event_channel, &event,
			       USB_TRANSPORT_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("USB event lost: %s (%d)", usbd_msg_type_string(message->type), result);
	}
}

/**
 * @brief Init of the USB transport module.
 *
 * Prepares the CCID interface, then sets up the USB device and initialises its controller. With
 * VBUS detection, the device goes on the bus on the first VBUS ready, which the controller reports
 * at once if the cable is already plugged in: the event waits in the module queue behind this
 * init. Without it, the device goes on the bus here.
 *
 * @retval 0  Success.
 * @retval <0 Error from the USB device stack.
 */
static int usb_transport_module_init(void)
{
	int result;

#ifdef CONFIG_TESSERA_USB_TRANSPORT_CCID
	usb_transport_ccid_init();
#endif

	result = usb_transport_device_init(usb_transport_module_on_device_message);
	if (result != 0) {
		LOG_ERR("USB device not initialised (%d)", result);
		return result;
	}

	if (!usb_transport_device_can_detect_vbus()) {
		usb_transport_module_enable();
		usb_transport_module_update_state();
	}

	return 0;
}
