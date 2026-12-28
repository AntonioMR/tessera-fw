/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: upload window requests and image uploads of the management interface.
 *
 * Image management of MCUmgr writes the uploads to the secondary slot. The policy of the
 * management interface lets an upload or an erase run only while the upload window of the
 * application is open (FW-15). This file connects the two ends of the window:
 *
 * - The upload window command of the system group asks the user to confirm the window. The USB
 *   transport announces the request on usb_transport_state_channel, and the application publishes
 *   the outcome on application_event_channel. A confirmed request opens the window: the
 *   application owns it. The status of the last request answers the read of the command.
 * - When the last chunk of an upload is written, the upload is complete: the application closes
 *   the window. An upload that fails leaves the window open until its timeout, so the host can
 *   try again.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
/* Also the events of image management, MGMT_EVT_OP_IMG_MGMT_*. */
#include <zephyr/mgmt/mcumgr/mgmt/callbacks.h>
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
#define USB_TRANSPORT_MANAGEMENT_IMAGE_CHANNEL_TIMEOUT K_MSEC(100)

/**
 * Status of the last upload window request: an enum usb_transport_management_upload_window_status.
 * Set to pending on the work queue of MCUmgr, to the outcome on the queue of the USB transport.
 */
static atomic_t usb_transport_management_image_status;

/** Announces the upload window request on the queue of the USB transport. */
static struct module_runtime_work usb_transport_management_image_announce_work;

/**
 * @brief Announce the upload window request. Runs on the queue of the USB transport.
 *
 * @param work The announce work item. Unused: there is one.
 */
static void usb_transport_management_image_announce(struct module_runtime_work *work)
{
	ARG_UNUSED(work);
	usb_transport_module_announce_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
}

/**
 * @brief Tell whether the access window request of the USB transport waits for the user.
 *
 * @retval true  It waits.
 * @retval false It does not, or the access window is not built.
 */
static bool usb_transport_management_image_access_pending(void)
{
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_ACCESS
	return usb_transport_management_access_window_status() ==
	       USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING;
#else
	return false;
#endif
}

/**
 * @brief Upload window command (write): ask the user to confirm the upload window.
 *
 * Runs on the work queue of MCUmgr. The request is announced on usb_transport_state_channel from
 * the queue of the USB transport.
 *
 * @retval 0       The request is announced.
 * @retval -EBUSY  A confirmation is pending: this request, or one of another requester.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_upload_window_request(void)
{
	struct application_state_message state = {
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
	};
	int result;

	(void)zbus_chan_read(&application_state_channel, &state,
			     USB_TRANSPORT_MANAGEMENT_IMAGE_CHANNEL_TIMEOUT);

	if ((atomic_get(&usb_transport_management_image_status) ==
	     USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING) ||
	    usb_transport_management_image_access_pending() ||
	    (state.confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_NONE)) {
		return -EBUSY;
	}

	(void)atomic_set(&usb_transport_management_image_status,
			 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING);

	result = module_runtime_work_submit(&usb_transport_management_image_announce_work);
	if (result < 0) {
		(void)atomic_set(&usb_transport_management_image_status,
				 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_CANCELLED);
		return result;
	}

	LOG_INF("Upload window requested on the management interface");

	return 0;
}

/**
 * @brief Status of the last upload window request.
 *
 * @return Status.
 */
enum usb_transport_management_upload_window_status
usb_transport_management_upload_window_status(void)
{
	return (enum usb_transport_management_upload_window_status)atomic_get(
		&usb_transport_management_image_status);
}

/**
 * @brief Handle an event of the application on the queue of the USB transport: the outcome of
 * the upload window request ends it.
 *
 * @param message Event of application_event_channel.
 */
void usb_transport_management_on_application_event(const struct application_event_message *message)
{
	enum usb_transport_management_upload_window_status status;

	if ((message->confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT) ||
	    (message->confirmation_request != APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW)) {
		return;
	}

	switch (message->type) {
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED:
		status = USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_CONFIRMED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED:
		status = USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_REJECTED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT:
		status = USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_TIMED_OUT;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED:
		status = USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_CANCELLED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY:
		status = USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_BUSY;
		break;
	default:
		return;
	}

	(void)atomic_set(&usb_transport_management_image_status, (atomic_val_t)status);
	usb_transport_module_announce_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
}

/**
 * @brief Handle the end of the configured state of the USB device, on the queue of the USB
 * transport: a pending upload window request is cancelled.
 */
void usb_transport_management_on_unconfigured(void)
{
	(void)atomic_cas(&usb_transport_management_image_status,
			 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING,
			 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_CANCELLED);
}

/**
 * @brief MCUmgr hook of image management: the last chunk of an upload is written.
 *
 * @param event MGMT_EVT_OP_IMG_MGMT_DFU_PENDING.
 * @param previous_status Status set by an earlier hook. Unused.
 * @param[out] result Unused: a notification only.
 * @param[out] group Unused.
 * @param[out] abort_more Unused.
 * @param data Unused: no data.
 * @param data_size Unused.
 *
 * @return MGMT_CB_OK.
 */
static enum mgmt_cb_return usb_transport_management_image_on_upload_completed(
	uint32_t event, enum mgmt_cb_return previous_status, int32_t *result, uint16_t *group,
	bool *abort_more, void *data, size_t data_size)
{
	int request_result;

	ARG_UNUSED(event);
	ARG_UNUSED(previous_status);
	ARG_UNUSED(result);
	ARG_UNUSED(group);
	ARG_UNUSED(abort_more);
	ARG_UNUSED(data);
	ARG_UNUSED(data_size);

	LOG_INF("Image upload complete");

	request_result = usb_transport_management_request_now(MANAGEMENT_REQUEST_UPLOAD_COMPLETED);
	if (request_result != 0) {
		LOG_ERR("Upload completion not handed to the application (%d)", request_result);
	}

	return MGMT_CB_OK;
}

/** Hook of image management at the end of an upload. */
static struct mgmt_callback usb_transport_management_image_upload_completed_callback = {
	.callback = usb_transport_management_image_on_upload_completed,
	.event_id = MGMT_EVT_OP_IMG_MGMT_DFU_PENDING,
};

/**
 * @brief Register the hook of image management. Called by MCUmgr at start-up, before the USB
 * device is on the bus.
 */
static void usb_transport_management_image_register(void)
{
	module_runtime_work_init(&usb_transport_management_image_announce_work,
				 MODULE_RUNTIME_GET(usb_transport),
				 usb_transport_management_image_announce);

	mgmt_callback_register(&usb_transport_management_image_upload_completed_callback);
}

/** Registration of the hook with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_image, usb_transport_management_image_register);
