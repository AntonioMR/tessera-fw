/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: system command group of the management interface.
 *
 * The bootloader command asks the application to reboot into the bootloader, for a firmware update
 * by serial recovery. The application decides: it enters the bootloader only with USB power, and
 * quiesces the services first. The response only tells that the request was handed over.
 *
 * The upload window command asks the user to confirm the image upload window on a button
 * (usb_transport_management_image.c). Its read gives the window and the status of the request.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zcbor_encode.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/mgmt/mcumgr/mgmt/handlers.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/mgmt/mcumgr/smp/smp.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/usb_transport.h>

#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

/** Longest wait to read the state of the application. */
#define USB_TRANSPORT_MANAGEMENT_SYSTEM_CHANNEL_TIMEOUT K_MSEC(100)

/**
 * @brief Bootloader command (write): ask the application to reboot into the bootloader.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty on success, else a group error.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_system_bootloader(struct smp_streamer *context)
{
	int result;

	result = usb_transport_management_request(MANAGEMENT_REQUEST_ENTER_BOOTLOADER);
	if (result == 0) {
		LOG_INF("Bootloader requested on the management interface");
		return MGMT_ERR_EOK;
	}

	LOG_ERR("Bootloader request not scheduled (%d)", result);

	return smp_add_cmd_err(context->writer->zs, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
			       USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_UNKNOWN)
		       ? MGMT_ERR_EOK
		       : MGMT_ERR_EMSGSIZE;
}

#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE
/**
 * @brief Upload window command (write): ask the user to confirm the upload window.
 *
 * The response does not wait for the user: the client reads the command until the request ends.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty on success, else a group error.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_system_upload_window_write(struct smp_streamer *context)
{
	uint16_t error;
	int result;

	result = usb_transport_management_upload_window_request();
	if (result == 0) {
		return MGMT_ERR_EOK;
	}

	if (result == -EBUSY) {
		LOG_WRN("Upload window request refused: a confirmation is pending");
		error = USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY;
	} else {
		LOG_ERR("Upload window request not announced (%d)", result);
		error = USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_UNKNOWN;
	}

	return smp_add_cmd_err(context->writer->zs, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM, error)
		       ? MGMT_ERR_EOK
		       : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Upload window command (read): the window and the status of the last request.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: {"open": bool, "request": uint}.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit.
 */
static int usb_transport_management_system_upload_window_read(struct smp_streamer *context)
{
	struct application_state_message state = {
		.upload_window_open = false,
	};
	zcbor_state_t *encoder = context->writer->zs;
	bool encoded;

	(void)zbus_chan_read(&application_state_channel, &state,
			     USB_TRANSPORT_MANAGEMENT_SYSTEM_CHANNEL_TIMEOUT);

	encoded = zcbor_tstr_put_lit(encoder, "open") &&
		  zcbor_bool_put(encoder, state.upload_window_open) &&
		  zcbor_tstr_put_lit(encoder, "request") &&
		  zcbor_uint32_put(encoder,
				   (uint32_t)usb_transport_management_upload_window_status());

	return encoded ? MGMT_ERR_EOK : MGMT_ERR_EMSGSIZE;
}
#endif /* CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE */

#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
/**
 * @brief Translate an error of the system group for a client of the original SMP protocol.
 *
 * @param error Error of the group.
 *
 * @return Generic MCUmgr error.
 */
static int usb_transport_management_system_translate_error(uint16_t error)
{
	switch (error) {
	case USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_OK:
		return MGMT_ERR_EOK;
	case USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY:
		return MGMT_ERR_EBUSY;
	default:
		return MGMT_ERR_EUNKNOWN;
	}
}
#endif

/**
 * Commands of the system group, indexed by command. Not formatted by clang-format, which would
 * put each opening brace on a line of its own.
 */
/* clang-format off */
static const struct mgmt_handler usb_transport_management_system_handlers[] = {
	[USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_BOOTLOADER] = {
		.mh_read = NULL,
		.mh_write = usb_transport_management_system_bootloader,
	},
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE
	[USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW] = {
		.mh_read = usb_transport_management_system_upload_window_read,
		.mh_write = usb_transport_management_system_upload_window_write,
	},
#endif
};
/* clang-format on */

/** System command group. */
static struct mgmt_group usb_transport_management_system_group = {
	.mg_handlers = usb_transport_management_system_handlers,
	.mg_handlers_count = ARRAY_SIZE(usb_transport_management_system_handlers),
	.mg_group_id = USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
	.mg_translate_error = usb_transport_management_system_translate_error,
#endif
};

/** @brief Register the system group. Called by MCUmgr at start-up. */
static void usb_transport_management_system_register(void)
{
	mgmt_register_group(&usb_transport_management_system_group);
}

/** Registration of the system group with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_system, usb_transport_management_system_register);
