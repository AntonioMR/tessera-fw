/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: the access window of the management interface.
 *
 * The commands that need an access confirmed by the user (policy flag
 * USB_TRANSPORT_MANAGEMENT_NEEDS_ACCESS) run while the access window of the application is open.
 * The access window command of the system group asks for it: the USB transport announces the
 * request on usb_transport_state_channel, the user confirms it on a button, and the application
 * opens the window and publishes it in its state. The response does not wait for the user: the
 * client reads the command until the request ends.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/mgmt/mcumgr/mgmt/handlers.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/usb_transport.h>

#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

MODULE_RUNTIME_DECLARE(usb_transport);

/** Longest wait to read a zbus message. */
#define USB_TRANSPORT_MANAGEMENT_ACCESS_CHANNEL_TIMEOUT K_MSEC(100)

/**
 * Status of the last access window request: an enum
 * usb_transport_management_access_window_status. Set to pending on the work queue of MCUmgr, to
 * the outcome on the queue of the USB transport.
 */
static atomic_t usb_transport_management_access_status;

/** Announces the access window request on the queue of the USB transport. */
static struct module_runtime_work usb_transport_management_access_announce_work;

/**
 * @brief Announce the access window request. Runs on the queue of the USB transport.
 *
 * @param work The announce work item. Unused: there is one.
 */
static void usb_transport_management_access_announce(struct module_runtime_work *work)
{
	ARG_UNUSED(work);
	usb_transport_module_announce_request(APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS);
}

/**
 * @brief Tell whether the upload window request of the USB transport waits for the user.
 *
 * @retval true  It waits.
 * @retval false It does not, or the image commands are not built.
 */
static bool usb_transport_management_access_upload_pending(void)
{
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE
	return usb_transport_management_upload_window_status() ==
	       USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING;
#else
	return false;
#endif
}

/**
 * @brief Access window command (write): ask the user to confirm the access window.
 *
 * Runs on the work queue of MCUmgr. The request is announced on usb_transport_state_channel from
 * the queue of the USB transport.
 *
 * @retval 0       The request is announced.
 * @retval -EBUSY  A confirmation is pending: this request, or one of another requester.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_access_window_request(void)
{
	struct application_state_message state = {
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
	};
	int result;

	(void)zbus_chan_read(&application_state_channel, &state,
			     USB_TRANSPORT_MANAGEMENT_ACCESS_CHANNEL_TIMEOUT);

	if ((atomic_get(&usb_transport_management_access_status) ==
	     USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING) ||
	    usb_transport_management_access_upload_pending() ||
	    (state.confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_NONE)) {
		return -EBUSY;
	}

	(void)atomic_set(&usb_transport_management_access_status,
			 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING);

	result = module_runtime_work_submit(&usb_transport_management_access_announce_work);
	if (result < 0) {
		(void)atomic_set(&usb_transport_management_access_status,
				 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_CANCELLED);
		return result;
	}

	LOG_INF("Access window requested on the management interface");

	return 0;
}

/**
 * @brief Status of the last access window request.
 *
 * @return Status.
 */
enum usb_transport_management_access_window_status
usb_transport_management_access_window_status(void)
{
	return (enum usb_transport_management_access_window_status)atomic_get(
		&usb_transport_management_access_status);
}

/**
 * @brief Handle an event of the application on the queue of the USB transport: the outcome of
 * the access window request ends it.
 *
 * @param message Event of application_event_channel.
 */
void usb_transport_management_access_on_application_event(
	const struct application_event_message *message)
{
	enum usb_transport_management_access_window_status status;

	if ((message->confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT) ||
	    (message->confirmation_request != APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS)) {
		return;
	}

	switch (message->type) {
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED:
		status = USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_CONFIRMED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED:
		status = USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_REJECTED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT:
		status = USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_TIMED_OUT;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED:
		status = USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_CANCELLED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY:
		status = USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_BUSY;
		break;
	default:
		return;
	}

	(void)atomic_set(&usb_transport_management_access_status, (atomic_val_t)status);
	usb_transport_module_announce_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
}

/**
 * @brief Handle the end of the configured state of the USB device, on the queue of the USB
 * transport: a pending access window request is cancelled.
 */
void usb_transport_management_access_on_unconfigured(void)
{
	(void)atomic_cas(&usb_transport_management_access_status,
			 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING,
			 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_CANCELLED);
}

/**
 * @brief Prepare the announce work item. Called by MCUmgr at start-up, before the USB device is
 * on the bus.
 */
static void usb_transport_management_access_register(void)
{
	module_runtime_work_init(&usb_transport_management_access_announce_work,
				 MODULE_RUNTIME_GET(usb_transport),
				 usb_transport_management_access_announce);
}

/** Registration with MCUmgr: the work item is ready before the first command. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_access, usb_transport_management_access_register);
