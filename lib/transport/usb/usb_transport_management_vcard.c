/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: vCard command group of the management interface.
 *
 * The vCard command reads and writes the vCard of the NFC tag through the NFC content service.
 * The host composes the vCard: the badge stores it as written, up to NFC_VCARD_SIZE_MAX bytes,
 * and empty bytes erase it. Each command waits for the service at most
 * CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>
#include <zcbor_encode.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/mgmt/mcumgr/mgmt/handlers.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/mgmt/mcumgr/smp/smp.h>
#include <zephyr/sys/util.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/nfc.h>

#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

/** Longest wait for the NFC content service. */
#define USB_TRANSPORT_MANAGEMENT_VCARD_TIMEOUT                                                     \
	K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS)

/** vCard read from the tag. Used by the read command only, on the work queue of MCUmgr. */
static uint8_t usb_transport_management_vcard_buffer[NFC_VCARD_SIZE_MAX];

/**
 * @brief Error of the vCard group for an error of the NFC content service.
 *
 * @param error Negative errno value from nfc_write_vcard() or nfc_read_vcard().
 *
 * @return Error of the vCard group.
 */
static enum usb_transport_management_vcard_error usb_transport_management_vcard_error(int error)
{
	switch (error) {
	case -EMSGSIZE:
		return USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TOO_LARGE;
	case -EBUSY:
	case -EAGAIN:
		return USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_BUSY;
	case -ENODEV:
	case -ESHUTDOWN:
		return USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNAVAILABLE;
	case -ENODATA:
		return USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_NO_CONTENT;
	case -EBADMSG:
		return USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_FOREIGN_CONTENT;
	case -EACCES:
	case -EIO:
		return USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TAG;
	default:
		return USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNKNOWN;
	}
}

/**
 * @brief Encode an error of the vCard group in the response.
 *
 * @param context SMP request and response.
 * @param error Error of the vCard group.
 *
 * @retval MGMT_ERR_EOK      The error is in the response.
 * @retval MGMT_ERR_EMSGSIZE The error does not fit in the response.
 */
static int
usb_transport_management_vcard_reply_error(struct smp_streamer *context,
					   enum usb_transport_management_vcard_error error)
{
	return smp_add_cmd_err(context->writer->zs, USB_TRANSPORT_MANAGEMENT_GROUP_VCARD,
			       (uint16_t)error)
		       ? MGMT_ERR_EOK
		       : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief vCard command, read: the vCard of the tag.
 *
 * Response: {"vcard": bytes}, empty bytes if the tag holds an empty NDEF message.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: the vCard, or a group error.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer.
 */
static int usb_transport_management_vcard_read(struct smp_streamer *context)
{
	size_t length = 0U;
	int result;

	result = nfc_read_vcard(usb_transport_management_vcard_buffer,
				sizeof(usb_transport_management_vcard_buffer), &length,
				USB_TRANSPORT_MANAGEMENT_VCARD_TIMEOUT);
	if (result != 0) {
		LOG_WRN("vCard not read (%d)", result);
		return usb_transport_management_vcard_reply_error(
			context, usb_transport_management_vcard_error(result));
	}

	return (zcbor_tstr_put_lit(context->writer->zs, "vcard") &&
		zcbor_bstr_encode_ptr(context->writer->zs,
				      (const char *)usb_transport_management_vcard_buffer, length))
		       ? MGMT_ERR_EOK
		       : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief vCard command, write: store the vCard in the tag, or erase it.
 *
 * Request: {"vcard": bytes}, empty bytes to erase the vCard. Response: empty on success.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty, or a group error.
 * @retval MGMT_ERR_EINVAL   The request has no "vcard" bytes.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_vcard_write(struct smp_streamer *context)
{
	struct zcbor_string vcard = {0};
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val request[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("vcard", zcbor_bstr_decode, &vcard),
	};
	int result;

	if ((zcbor_map_decode_bulk(context->reader->zs, request, ARRAY_SIZE(request), &decoded) !=
	     0) ||
	    !zcbor_map_decode_bulk_key_found(request, ARRAY_SIZE(request), "vcard")) {
		return MGMT_ERR_EINVAL;
	}

	if (vcard.len > NFC_VCARD_SIZE_MAX) {
		return usb_transport_management_vcard_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TOO_LARGE);
	}

	result = nfc_write_vcard((vcard.len == 0U) ? NULL : vcard.value, vcard.len,
				 USB_TRANSPORT_MANAGEMENT_VCARD_TIMEOUT);
	if (result != 0) {
		LOG_WRN("vCard not written (%d)", result);
		return usb_transport_management_vcard_reply_error(
			context, usb_transport_management_vcard_error(result));
	}

	LOG_INF("vCard %s on the management interface", (vcard.len == 0U) ? "erased" : "written");

	return MGMT_ERR_EOK;
}

#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
/**
 * @brief Translate an error of the vCard group for a client of the original SMP protocol.
 *
 * @param error Error of the group.
 *
 * @return Generic MCUmgr error.
 */
static int usb_transport_management_vcard_translate_error(uint16_t error)
{
	switch (error) {
	case USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_OK:
		return MGMT_ERR_EOK;
	case USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TOO_LARGE:
		return MGMT_ERR_EINVAL;
	case USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_BUSY:
		return MGMT_ERR_EBUSY;
	case USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNAVAILABLE:
		return MGMT_ERR_EBADSTATE;
	case USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_NO_CONTENT:
	case USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_FOREIGN_CONTENT:
		return MGMT_ERR_ENOENT;
	default:
		return MGMT_ERR_EUNKNOWN;
	}
}
#endif

/**
 * Commands of the vCard group, indexed by command. Not formatted by clang-format, which would put
 * each opening brace on a line of its own.
 */
/* clang-format off */
static const struct mgmt_handler usb_transport_management_vcard_handlers[] = {
	[USB_TRANSPORT_MANAGEMENT_VCARD_COMMAND_VCARD] = {
		.mh_read = usb_transport_management_vcard_read,
		.mh_write = usb_transport_management_vcard_write,
	},
};
/* clang-format on */

/** vCard command group. */
static struct mgmt_group usb_transport_management_vcard_group = {
	.mg_handlers = usb_transport_management_vcard_handlers,
	.mg_handlers_count = ARRAY_SIZE(usb_transport_management_vcard_handlers),
	.mg_group_id = USB_TRANSPORT_MANAGEMENT_GROUP_VCARD,
#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
	.mg_translate_error = usb_transport_management_vcard_translate_error,
#endif
};

/** @brief Register the vCard group. Called by MCUmgr at start-up. */
static void usb_transport_management_vcard_register(void)
{
	mgmt_register_group(&usb_transport_management_vcard_group);
}

/** Registration of the vCard group with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_vcard, usb_transport_management_vcard_register);
