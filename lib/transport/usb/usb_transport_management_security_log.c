/*
 * Copyright (c) 2026 Antonio Morales
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: security log command group of the management interface.
 *
 * The events command reads the security event log a page at a time, oldest first. An event is a
 * CBOR list of its nine fields in a fixed order, without keys, so that a page of the largest
 * values fits in one SMP buffer (checked at build time). The command needs the access window,
 * which the user confirms on a button: the policy of the management interface refuses it while
 * the window is closed. It waits for the log at most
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

#include <tessera/security_log.h>

#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

/** Longest wait for the security event log. */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_TIMEOUT                                              \
	K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS)

/** First sequence number of the log: the read starts at the oldest event kept. */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_FIRST_SEQUENCE 1U

/** Fields of an event in the response, each an unsigned integer. */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_EVENT_FIELDS 9U

/** Members of the response map: "events", "next", "latest", "healthy". */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_MEMBERS 4U

/** Largest CBOR encoding of an unsigned integer of 32 bits: its head and four bytes. */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_UINT_SIZE_MAX 5U

/** Largest CBOR encoding of the start and the end of a list. */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_LIST_SIZE_MAX 2U

/** Largest encoding of an event: its list and its fields. */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_EVENT_SIZE_MAX                                       \
	(USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_LIST_SIZE_MAX +                                     \
	 (USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_EVENT_FIELDS *                                     \
	  USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_UINT_SIZE_MAX))

/**
 * Room of the rest of a response: the SMP header (8 bytes), the response map, its keys, the list
 * of the events and the other members (42 bytes at most).
 */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_RESPONSE_OVERHEAD 64U

BUILD_ASSERT(USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_RESPONSE_OVERHEAD +
			     (SECURITY_LOG_PAGE_EVENTS *
			      USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_EVENT_SIZE_MAX) <=
		     CONFIG_MCUMGR_TRANSPORT_NETBUF_SIZE,
	     "A page of events does not fit in an SMP buffer");

/**
 * Page of the events command. Static: the command runs in the SMP thread only, one at a time,
 * and the page is too large for its stack.
 */
static struct security_log_page usb_transport_management_security_log_page;

/**
 * @brief Encode an error of the security log group in the response.
 *
 * @param context SMP request and response.
 * @param error Error of the security log group.
 *
 * @retval MGMT_ERR_EOK      The error is in the response.
 * @retval MGMT_ERR_EMSGSIZE The error does not fit in the response.
 */
static int usb_transport_management_security_log_reply_error(
	struct smp_streamer *context, enum usb_transport_management_security_log_error error)
{
	return smp_add_cmd_err(context->writer->zs, USB_TRANSPORT_MANAGEMENT_GROUP_SECURITY_LOG,
			       (uint16_t)error)
		       ? MGMT_ERR_EOK
		       : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Encode an event as the list of its fields.
 *
 * A failure stays in the error state of the encoder, which the command checks once, at the end:
 * the encoder checks the room left on every write.
 *
 * @param state Encoder state, in the list of the events.
 * @param event The event.
 */
static void usb_transport_management_security_log_put_event(zcbor_state_t *state,
							    const struct security_log_event *event)
{
	(void)zcbor_list_start_encode(state, USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_EVENT_FIELDS);
	(void)zcbor_uint32_put(state, event->sequence);
	(void)zcbor_uint32_put(state, event->boot);
	(void)zcbor_uint32_put(state, event->uptime);
	(void)zcbor_uint32_put(state, event->time);
	(void)zcbor_uint32_put(state, event->type);
	(void)zcbor_uint32_put(state, event->detail);
	(void)zcbor_uint32_put(state, event->count);
	(void)zcbor_uint32_put(state, event->value);
	(void)zcbor_uint32_put(state, event->value2);
	(void)zcbor_list_end_encode(state, USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_EVENT_FIELDS);
}

/**
 * @brief Events command, read: a page of events from a sequence number on.
 *
 * Request: {"from": uint}, optional. Response: {"events": [[sequence, boot, uptime, time, type,
 * detail, count, value, value2], ...], "next": uint, "latest": uint, "healthy": bool}.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: the page, or a group error.
 * @retval MGMT_ERR_EINVAL   "from" is not an unsigned integer.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer.
 */
static int usb_transport_management_security_log_events(struct smp_streamer *context)
{
	struct security_log_page *page = &usb_transport_management_security_log_page;
	uint32_t from = USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_FIRST_SEQUENCE;
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val request[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("from", zcbor_uint32_decode, &from),
	};
	zcbor_state_t *state = context->writer->zs;
	int result;

	if (zcbor_map_decode_bulk(context->reader->zs, request, ARRAY_SIZE(request), &decoded) !=
	    0) {
		return MGMT_ERR_EINVAL;
	}

	result = security_log_read(from, page, USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_TIMEOUT);
	if (result != 0) {
		LOG_WRN("Security log not read (%d)", result);
		return usb_transport_management_security_log_reply_error(
			context, (result == -EAGAIN)
					 ? USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_BUSY
					 : USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_UNAVAILABLE);
	}

	(void)zcbor_tstr_put_lit(state, "events");
	(void)zcbor_list_start_encode(state, SECURITY_LOG_PAGE_EVENTS);
	for (size_t index = 0U; index < page->count; index++) {
		usb_transport_management_security_log_put_event(state, &page->events[index]);
	}
	(void)zcbor_list_end_encode(state, SECURITY_LOG_PAGE_EVENTS);
	(void)zcbor_tstr_put_lit(state, "next");
	(void)zcbor_uint32_put(state, page->next);
	(void)zcbor_tstr_put_lit(state, "latest");
	(void)zcbor_uint32_put(state, page->latest);
	(void)zcbor_tstr_put_lit(state, "healthy");
	(void)zcbor_bool_put(state, page->healthy);

	return (zcbor_peek_error(state) == ZCBOR_SUCCESS) ? MGMT_ERR_EOK : MGMT_ERR_EMSGSIZE;
}

#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
/**
 * @brief Translate an error of the security log group for a client of the original SMP protocol.
 *
 * MCUmgr calls it for an error of the group only: never with
 * USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_OK.
 *
 * @param error Error of the group.
 *
 * @return Generic MCUmgr error.
 */
static int usb_transport_management_security_log_translate_error(uint16_t error)
{
	switch (error) {
	case USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_BUSY:
		return MGMT_ERR_EBUSY;
	case USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_UNAVAILABLE:
		return MGMT_ERR_EBADSTATE;
	default:
		return MGMT_ERR_EUNKNOWN;
	}
}
#endif

/**
 * Commands of the security log group, indexed by command. Not formatted by clang-format, which
 * would put each opening brace on a line of its own.
 */
/* clang-format off */
static const struct mgmt_handler usb_transport_management_security_log_handlers[] = {
	[USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_COMMAND_EVENTS] = {
		.mh_read = usb_transport_management_security_log_events,
		.mh_write = NULL,
	},
};
/* clang-format on */

/** Security log command group. */
static struct mgmt_group usb_transport_management_security_log_group = {
	.mg_handlers = usb_transport_management_security_log_handlers,
	.mg_handlers_count = ARRAY_SIZE(usb_transport_management_security_log_handlers),
	.mg_group_id = USB_TRANSPORT_MANAGEMENT_GROUP_SECURITY_LOG,
#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
	.mg_translate_error = usb_transport_management_security_log_translate_error,
#endif
};

/** @brief Register the security log group. Called by MCUmgr at start-up. */
static void usb_transport_management_security_log_register(void)
{
	mgmt_register_group(&usb_transport_management_security_log_group);
}

/** Registration of the security log group with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_security_log,
		      usb_transport_management_security_log_register);
