/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: fault command group of the management interface.
 *
 * The fault commands read the fault report and the stack uses of the fault service. They change
 * nothing, so they are allowed in every state: a badge in Error tells why. The report holds no
 * memory content and no data register.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>
#include <zcbor_encode.h>

#include <zephyr/mgmt/mcumgr/mgmt/handlers.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/mgmt/mcumgr/smp/smp.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/fault.h>
#include <tessera/module_runtime.h>

#include "usb_transport_management.h"

/** Members of a counter map: "module", "name", "faults". */
#define USB_TRANSPORT_MANAGEMENT_FAULT_COUNTER_MEMBERS 3

/** Members of the report map, at most: "kind" to "size". */
#define USB_TRANSPORT_MANAGEMENT_FAULT_REPORT_MEMBERS 11

/** Members of a stack map: "module", "name", "size", "unused", "low". */
#define USB_TRANSPORT_MANAGEMENT_FAULT_STACK_MEMBERS 5

/** Stack uses: one per module queue and one for the supervisor. */
#define USB_TRANSPORT_MANAGEMENT_FAULT_STACK_COUNT (MODULE_RUNTIME_MODULE_COUNT_MAX + 1)

/** Largest CBOR encoding of a stack map without its name: the map, the keys and the other values.
 */
#define USB_TRANSPORT_MANAGEMENT_FAULT_STACK_SIZE_MAX 48U

/** Room for the name of a module in a page of stacks. A page of longer names may not fit. */
#define USB_TRANSPORT_MANAGEMENT_FAULT_NAME_SIZE_MAX 24U

/** Room of the rest of a page of stacks: the SMP header, the response map, "next" and "count". */
#define USB_TRANSPORT_MANAGEMENT_FAULT_RESPONSE_OVERHEAD 48U

BUILD_ASSERT(USB_TRANSPORT_MANAGEMENT_FAULT_RESPONSE_OVERHEAD +
			     (USB_TRANSPORT_MANAGEMENT_FAULT_STACKS_PAGE_COUNT *
			      (USB_TRANSPORT_MANAGEMENT_FAULT_STACK_SIZE_MAX +
			       USB_TRANSPORT_MANAGEMENT_FAULT_NAME_SIZE_MAX)) <=
		     CONFIG_MCUMGR_TRANSPORT_NETBUF_SIZE,
	     "A page of stacks does not fit in an SMP buffer");

/** Size of the version text "major.minor.revision+build", terminator included. */
#define USB_TRANSPORT_MANAGEMENT_FAULT_VERSION_SIZE 32

/** Counters of the report. Used by the report command only, on the work queue of MCUmgr. */
static struct fault_counter
	usb_transport_management_fault_counters[MODULE_RUNTIME_MODULE_COUNT_MAX];

/** Stack uses. Used by the stacks command only, on the work queue of MCUmgr. */
static struct fault_stack_usage
	usb_transport_management_fault_stacks[USB_TRANSPORT_MANAGEMENT_FAULT_STACK_COUNT];

/**
 * @brief Encode a member of a map with an unsigned integer value.
 *
 * A failure stays in the error state of the encoder, which the command checks once, at the end
 * (usb_transport_management_fault_result()): the encoder checks the room left on every write.
 *
 * @param state Encoder state, in a map.
 * @param key   Key, a C string.
 * @param value Value.
 */
static void usb_transport_management_fault_put_uint(zcbor_state_t *state, const char *key,
						    uint32_t value)
{
	(void)zcbor_tstr_put_term(state, key, SIZE_MAX);
	(void)zcbor_uint32_put(state, value);
}

/**
 * @brief Encode a member of a map with a text value. A failure stays in the error state of the
 * encoder.
 *
 * @param state Encoder state, in a map.
 * @param key   Key, a C string.
 * @param text  Value, a C string.
 */
static void usb_transport_management_fault_put_text(zcbor_state_t *state, const char *key,
						    const char *text)
{
	(void)zcbor_tstr_put_term(state, key, SIZE_MAX);
	(void)zcbor_tstr_put_term(state, text, SIZE_MAX);
}

/**
 * @brief Encode a member of a map with a boolean value. A failure stays in the error state of
 * the encoder.
 *
 * @param state Encoder state, in a map.
 * @param key   Key, a C string.
 * @param value Value.
 */
static void usb_transport_management_fault_put_bool(zcbor_state_t *state, const char *key,
						    bool value)
{
	(void)zcbor_tstr_put_term(state, key, SIZE_MAX);
	(void)zcbor_bool_put(state, value);
}

/**
 * @brief Result of a command from the error state of the encoder.
 *
 * @param state Encoder state.
 *
 * @retval MGMT_ERR_EOK      Every member was encoded.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer: MCUmgr sends an error
 *                           instead.
 */
static int usb_transport_management_fault_result(const zcbor_state_t *state)
{
	return (zcbor_peek_error(state) == ZCBOR_SUCCESS) ? MGMT_ERR_EOK : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Encode the counters of the faults of each module. A failure stays in the error state
 * of the encoder.
 *
 * @param state Encoder state, in the response map.
 * @param count Number of counters in usb_transport_management_fault_counters.
 */
static void usb_transport_management_fault_encode_counters(zcbor_state_t *state, size_t count)
{
	(void)zcbor_tstr_put_lit(state, "counters");
	(void)zcbor_list_start_encode(state, count);
	for (size_t index = 0U; index < count; index++) {
		const struct fault_counter *counter =
			&usb_transport_management_fault_counters[index];
		const char *name = fault_module_name(counter->module_order);

		(void)zcbor_map_start_encode(state, USB_TRANSPORT_MANAGEMENT_FAULT_COUNTER_MEMBERS);
		usb_transport_management_fault_put_uint(state, "module", counter->module_order);
		usb_transport_management_fault_put_text(state, "name", (name != NULL) ? name : "");
		usb_transport_management_fault_put_uint(state, "faults", counter->faults);
		(void)zcbor_map_end_encode(state, USB_TRANSPORT_MANAGEMENT_FAULT_COUNTER_MEMBERS);
	}
	(void)zcbor_list_end_encode(state, count);
}

/**
 * @brief Encode the last fault. A failure stays in the error state of the encoder.
 *
 * @param state  Encoder state, in the response map.
 * @param report Last fault.
 */
static void usb_transport_management_fault_encode_report(zcbor_state_t *state,
							 const struct fault_report *report)
{
	char version[USB_TRANSPORT_MANAGEMENT_FAULT_VERSION_SIZE];
	const char *name = fault_module_name(report->module_order);

	(void)snprintk(version, sizeof(version), "%u.%u.%u+%u", report->image.major,
		       report->image.minor, report->image.revision, report->image.build_number);

	(void)zcbor_tstr_put_lit(state, "report");
	(void)zcbor_map_start_encode(state, USB_TRANSPORT_MANAGEMENT_FAULT_REPORT_MEMBERS);
	usb_transport_management_fault_put_uint(state, "kind", (uint32_t)report->kind);
	if (report->module_order != FAULT_MODULE_UNATTRIBUTABLE) {
		usb_transport_management_fault_put_uint(state, "module", report->module_order);
	}
	if (name != NULL) {
		usb_transport_management_fault_put_text(state, "name", name);
	}
	usb_transport_management_fault_put_uint(state, "reason", report->reason);
	usb_transport_management_fault_put_uint(state, "elapsed", report->elapsed);
	usb_transport_management_fault_put_uint(state, "pc", report->program_counter);
	usb_transport_management_fault_put_uint(state, "lr", report->link_register);
	usb_transport_management_fault_put_uint(state, "xpsr", report->program_status);
	usb_transport_management_fault_put_uint(state, "uptime", report->uptime);
	usb_transport_management_fault_put_text(state, "version", version);
	usb_transport_management_fault_put_uint(state, "size", report->image.size);
	(void)zcbor_map_end_encode(state, USB_TRANSPORT_MANAGEMENT_FAULT_REPORT_MEMBERS);
}

/**
 * @brief Fault report command, read: the reset reason, the fault counters and the last fault.
 *
 * Response: see USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer.
 */
static int usb_transport_management_fault_report(struct smp_streamer *context)
{
	zcbor_state_t *state = context->writer->zs;
	struct fault_status status;
	const size_t count =
		fault_counters_get(usb_transport_management_fault_counters,
				   ARRAY_SIZE(usb_transport_management_fault_counters));

	fault_status_get(&status);

	usb_transport_management_fault_put_uint(state, "reset", status.reset_cause);
	usb_transport_management_fault_put_uint(state, "boot", status.boot_count);
	usb_transport_management_fault_put_bool(state, "faulted", status.fault_caused_reset);
	usb_transport_management_fault_put_uint(state, "unattributable",
						status.unattributable_faults);
	usb_transport_management_fault_encode_counters(state, count);
	if (status.report_valid) {
		usb_transport_management_fault_encode_report(state, &status.report);
	}

	return usb_transport_management_fault_result(state);
}

/**
 * @brief Stacks command, read: a page of the stack uses, as last measured by the supervisor.
 *
 * Request and response: see USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_STACKS.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded.
 * @retval MGMT_ERR_EINVAL   "from" is not an unsigned integer.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer.
 */
static int usb_transport_management_fault_stacks_read(struct smp_streamer *context)
{
	zcbor_state_t *state = context->writer->zs;
	const size_t count =
		fault_stack_usages_get(usb_transport_management_fault_stacks,
				       ARRAY_SIZE(usb_transport_management_fault_stacks));
	uint32_t from = 0U;
	size_t decoded = 0U;
	size_t first;
	size_t next;
	struct zcbor_map_decode_key_val request[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("from", zcbor_uint32_decode, &from),
	};

	if (zcbor_map_decode_bulk(context->reader->zs, request, ARRAY_SIZE(request), &decoded) !=
	    0) {
		return MGMT_ERR_EINVAL;
	}

	/* A start after the last stack gives an empty page. */
	first = MIN((size_t)from, count);
	next = first + MIN(count - first, USB_TRANSPORT_MANAGEMENT_FAULT_STACKS_PAGE_COUNT);

	(void)zcbor_tstr_put_lit(state, "stacks");
	(void)zcbor_list_start_encode(state, USB_TRANSPORT_MANAGEMENT_FAULT_STACKS_PAGE_COUNT);
	for (size_t index = first; index < next; index++) {
		const struct fault_stack_usage *usage =
			&usb_transport_management_fault_stacks[index];

		(void)zcbor_map_start_encode(state, USB_TRANSPORT_MANAGEMENT_FAULT_STACK_MEMBERS);
		usb_transport_management_fault_put_uint(state, "module", usage->module_order);
		usb_transport_management_fault_put_text(state, "name", usage->name);
		usb_transport_management_fault_put_uint(state, "size", usage->size);
		usb_transport_management_fault_put_uint(state, "unused", usage->unused);
		usb_transport_management_fault_put_bool(state, "low", usage->low);
		(void)zcbor_map_end_encode(state, USB_TRANSPORT_MANAGEMENT_FAULT_STACK_MEMBERS);
	}
	(void)zcbor_list_end_encode(state, USB_TRANSPORT_MANAGEMENT_FAULT_STACKS_PAGE_COUNT);
	usb_transport_management_fault_put_uint(state, "next", (uint32_t)next);
	usb_transport_management_fault_put_uint(state, "count", (uint32_t)count);

	return usb_transport_management_fault_result(state);
}

/**
 * Commands of the fault group, indexed by command. Not formatted by clang-format, which would put
 * each opening brace on a line of its own.
 */
/* clang-format off */
static const struct mgmt_handler usb_transport_management_fault_handlers[] = {
	[USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT] = {
		.mh_read = usb_transport_management_fault_report,
	},
	[USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_STACKS] = {
		.mh_read = usb_transport_management_fault_stacks_read,
	},
};
/* clang-format on */

/** Fault command group. */
static struct mgmt_group usb_transport_management_fault_group = {
	.mg_handlers = usb_transport_management_fault_handlers,
	.mg_handlers_count = ARRAY_SIZE(usb_transport_management_fault_handlers),
	.mg_group_id = USB_TRANSPORT_MANAGEMENT_GROUP_FAULT,
};

/** @brief Register the fault group. Called by MCUmgr at start-up. */
static void usb_transport_management_fault_register(void)
{
	mgmt_register_group(&usb_transport_management_fault_group);
}

/** Registration of the fault group with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_fault, usb_transport_management_fault_register);
