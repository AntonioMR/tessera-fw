/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: password command group of the management interface.
 *
 * The password commands write, erase and list the password slots through the password keyboard
 * service. No command reads a password back: the list gives the settings of each slot only. Each
 * command waits for the service at most CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS.
 *
 * A password crosses the management interface in plaintext, in the SMP request: the host tool
 * sends it once, when the user writes it.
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

#include <tessera/password.h>

#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

/** Longest wait for the password keyboard service. */
#define USB_TRANSPORT_MANAGEMENT_PASSWORD_TIMEOUT                                                  \
	K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS)

/** Members of the map of a slot in the response of the slots command. */
#define USB_TRANSPORT_MANAGEMENT_PASSWORD_SLOT_MEMBERS 4U

/**
 * @brief Error of the password group for an error of the password keyboard service.
 *
 * @param error Negative errno value from a function of <tessera/password.h>.
 *
 * @return Error of the password group.
 */
static enum usb_transport_management_password_error
usb_transport_management_password_error(int error)
{
	switch (error) {
	case -ENODATA:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_EMPTY;
	case -EMSGSIZE:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_LONG;
	case -EILSEQ:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_UTF8;
	case -ENOTSUP:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_CHARACTER_NOT_TYPED;
	case -ERANGE:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_MANY_OMITTED;
	case -EBUSY:
	case -EAGAIN:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_BUSY;
	case -ENODEV:
	case -ESHUTDOWN:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_UNAVAILABLE;
	case -EPERM:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_PAIRED;
	case -EIO:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_SECURE_ELEMENT;
	case -EBADMSG:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_AREA;
	default:
		return USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_UNKNOWN;
	}
}

/**
 * @brief Encode an error of the password group in the response.
 *
 * @param context SMP request and response.
 * @param error Error of the password group.
 *
 * @retval MGMT_ERR_EOK      The error is in the response.
 * @retval MGMT_ERR_EMSGSIZE The error does not fit in the response.
 */
static int
usb_transport_management_password_reply_error(struct smp_streamer *context,
					      enum usb_transport_management_password_error error)
{
	return smp_add_cmd_err(context->writer->zs, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
			       (uint16_t)error)
		       ? MGMT_ERR_EOK
		       : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Encode an error of the password service in the response, with the position of the
 * character that fails a password.
 *
 * @param context SMP request and response.
 * @param result Negative errno value from the service.
 * @param position Position of the character that fails, for -EILSEQ and -ENOTSUP.
 *
 * @retval MGMT_ERR_EOK      The error is in the response.
 * @retval MGMT_ERR_EMSGSIZE The error does not fit in the response.
 */
static int usb_transport_management_password_reply_result(struct smp_streamer *context, int result,
							  size_t position)
{
	int reply = usb_transport_management_password_reply_error(
		context, usb_transport_management_password_error(result));

	if ((reply == MGMT_ERR_EOK) && ((result == -EILSEQ) || (result == -ENOTSUP))) {
		reply = (zcbor_tstr_put_lit(context->writer->zs, "position") &&
			 zcbor_uint32_put(context->writer->zs, (uint32_t)position))
				? MGMT_ERR_EOK
				: MGMT_ERR_EMSGSIZE;
	}

	return reply;
}

/**
 * @brief Slots command, read: the settings of each slot, never its password.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: the slots, or a group error.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer.
 */
static int usb_transport_management_password_slots(struct smp_streamer *context)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];
	zcbor_state_t *state = context->writer->zs;
	bool encoded;
	int result;

	result = password_list(statuses, USB_TRANSPORT_MANAGEMENT_PASSWORD_TIMEOUT);
	if (result != 0) {
		LOG_WRN("Password slots not listed (%d)", result);
		return usb_transport_management_password_reply_result(context, result, 0U);
	}

	encoded = zcbor_tstr_put_lit(state, "slots") &&
		  zcbor_list_start_encode(state, PASSWORD_SLOT_COUNT);
	for (size_t slot = 0U; encoded && (slot < PASSWORD_SLOT_COUNT); slot++) {
		encoded =
			zcbor_map_start_encode(state,
					       USB_TRANSPORT_MANAGEMENT_PASSWORD_SLOT_MEMBERS) &&
			zcbor_tstr_put_lit(state, "stored") &&
			zcbor_bool_put(state, statuses[slot].stored) &&
			zcbor_tstr_put_lit(state, "layout") &&
			zcbor_uint32_put(state, (uint32_t)statuses[slot].settings.layout) &&
			zcbor_tstr_put_lit(state, "omitted") &&
			zcbor_uint32_put(state, statuses[slot].settings.omitted_count) &&
			zcbor_tstr_put_lit(state, "enter") &&
			zcbor_bool_put(state, statuses[slot].settings.enter) &&
			zcbor_map_end_encode(state, USB_TRANSPORT_MANAGEMENT_PASSWORD_SLOT_MEMBERS);
	}
	encoded = encoded && zcbor_list_end_encode(state, PASSWORD_SLOT_COUNT);

	return encoded ? MGMT_ERR_EOK : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Password command, write: store a password and its settings in a slot.
 *
 * Request: {"slot": uint, "password": text, "layout": uint, "omitted": uint, "enter": bool},
 * "enter" optional. Response: empty on success.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty, or a group error.
 * @retval MGMT_ERR_EINVAL   A member is missing or has another type.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_password_write(struct smp_streamer *context)
{
	uint32_t slot = 0U;
	uint32_t layout = 0U;
	uint32_t omitted = 0U;
	bool enter = false;
	struct zcbor_string password = {0};
	size_t decoded = 0U;
	size_t position = 0U;
	struct zcbor_map_decode_key_val request[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("slot", zcbor_uint32_decode, &slot),
		ZCBOR_MAP_DECODE_KEY_DECODER("password", zcbor_tstr_decode, &password),
		ZCBOR_MAP_DECODE_KEY_DECODER("layout", zcbor_uint32_decode, &layout),
		ZCBOR_MAP_DECODE_KEY_DECODER("omitted", zcbor_uint32_decode, &omitted),
		ZCBOR_MAP_DECODE_KEY_DECODER("enter", zcbor_bool_decode, &enter),
	};
	int result;

	if ((zcbor_map_decode_bulk(context->reader->zs, request, ARRAY_SIZE(request), &decoded) !=
	     0) ||
	    !zcbor_map_decode_bulk_key_found(request, ARRAY_SIZE(request), "slot") ||
	    !zcbor_map_decode_bulk_key_found(request, ARRAY_SIZE(request), "password") ||
	    !zcbor_map_decode_bulk_key_found(request, ARRAY_SIZE(request), "layout") ||
	    !zcbor_map_decode_bulk_key_found(request, ARRAY_SIZE(request), "omitted")) {
		return MGMT_ERR_EINVAL;
	}

	if (slot >= PASSWORD_SLOT_COUNT) {
		return usb_transport_management_password_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_SLOT);
	}
	if (layout >= PASSWORD_LAYOUT_COUNT) {
		return usb_transport_management_password_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_LAYOUT);
	}
	if (omitted > UINT8_MAX) {
		return usb_transport_management_password_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_MANY_OMITTED);
	}
	if (password.len > PASSWORD_SIZE_MAX) {
		return usb_transport_management_password_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_LONG);
	}

	result = password_write((uint8_t)slot, password.value, password.len,
				(struct password_slot_settings){
					.layout = (enum password_layout)layout,
					.omitted_count = (uint8_t)omitted,
					.enter = enter,
				},
				&position, USB_TRANSPORT_MANAGEMENT_PASSWORD_TIMEOUT);
	if (result != 0) {
		LOG_WRN("Password of slot %u not written (%d)", slot, result);
		return usb_transport_management_password_reply_result(context, result, position);
	}

	LOG_INF("Password of slot %u written on the management interface", slot);

	return MGMT_ERR_EOK;
}

/**
 * @brief Clear command, write: erase the password of a slot.
 *
 * Request: {"slot": uint}. Response: empty on success.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty, or a group error.
 * @retval MGMT_ERR_EINVAL   The request has no "slot" number.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_password_clear(struct smp_streamer *context)
{
	uint32_t slot = 0U;
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val request[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("slot", zcbor_uint32_decode, &slot),
	};
	int result;

	if ((zcbor_map_decode_bulk(context->reader->zs, request, ARRAY_SIZE(request), &decoded) !=
	     0) ||
	    !zcbor_map_decode_bulk_key_found(request, ARRAY_SIZE(request), "slot")) {
		return MGMT_ERR_EINVAL;
	}

	if (slot >= PASSWORD_SLOT_COUNT) {
		return usb_transport_management_password_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_SLOT);
	}

	result = password_clear((uint8_t)slot, USB_TRANSPORT_MANAGEMENT_PASSWORD_TIMEOUT);
	if (result != 0) {
		LOG_WRN("Password of slot %u not erased (%d)", slot, result);
		return usb_transport_management_password_reply_result(context, result, 0U);
	}

	LOG_INF("Password of slot %u erased on the management interface", slot);

	return MGMT_ERR_EOK;
}

/**
 * @brief Clear-all command, write: erase every password and format the password area.
 *
 * Request: empty map. Response: empty on success.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty, or a group error.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_password_clear_all(struct smp_streamer *context)
{
	int result;

	result = password_clear_all(USB_TRANSPORT_MANAGEMENT_PASSWORD_TIMEOUT);
	if (result != 0) {
		LOG_WRN("Passwords not erased (%d)", result);
		return usb_transport_management_password_reply_result(context, result, 0U);
	}

	LOG_INF("Every password erased on the management interface");

	return MGMT_ERR_EOK;
}

#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
/**
 * @brief Translate an error of the password group for a client of the original SMP protocol.
 *
 * @param error Error of the group.
 *
 * @return Generic MCUmgr error.
 */
static int usb_transport_management_password_translate_error(uint16_t error)
{
	switch (error) {
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_OK:
		return MGMT_ERR_EOK;
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_SLOT:
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_LAYOUT:
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_EMPTY:
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_LONG:
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_UTF8:
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_CHARACTER_NOT_TYPED:
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_MANY_OMITTED:
		return MGMT_ERR_EINVAL;
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_BUSY:
		return MGMT_ERR_EBUSY;
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_UNAVAILABLE:
	case USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_PAIRED:
		return MGMT_ERR_EBADSTATE;
	default:
		return MGMT_ERR_EUNKNOWN;
	}
}
#endif

/**
 * Commands of the password group, indexed by command: none reads a password. Not formatted by
 * clang-format, which would put each opening brace on a line of its own.
 */
/* clang-format off */
static const struct mgmt_handler usb_transport_management_password_handlers[] = {
	[USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_SLOTS] = {
		.mh_read = usb_transport_management_password_slots,
		.mh_write = NULL,
	},
	[USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_PASSWORD] = {
		.mh_read = NULL,
		.mh_write = usb_transport_management_password_write,
	},
	[USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR] = {
		.mh_read = NULL,
		.mh_write = usb_transport_management_password_clear,
	},
	[USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR_ALL] = {
		.mh_read = NULL,
		.mh_write = usb_transport_management_password_clear_all,
	},
};
/* clang-format on */

/** Password command group. */
static struct mgmt_group usb_transport_management_password_group = {
	.mg_handlers = usb_transport_management_password_handlers,
	.mg_handlers_count = ARRAY_SIZE(usb_transport_management_password_handlers),
	.mg_group_id = USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
	.mg_translate_error = usb_transport_management_password_translate_error,
#endif
};

/** @brief Register the password group. Called by MCUmgr at start-up. */
static void usb_transport_management_password_register(void)
{
	mgmt_register_group(&usb_transport_management_password_group);
}

/** Registration of the password group with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_password,
		      usb_transport_management_password_register);
