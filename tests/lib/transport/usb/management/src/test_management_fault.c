/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the fault commands of the management interface (group 104), on the fault service
 * itself: the tests simulate its start-ups and faults through its internal interface. Shared
 * support in management_test.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>
#include <zcbor_encode.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/fatal.h>
#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/application.h>
#include <tessera/fault.h>
#include <tessera/module_runtime.h>

#include "fault_internal.h"
#include "management_test.h"
#include "usb_transport_management.h"

/** Start order that no module of the tests has: a module of another image. */
#define USB_TRANSPORT_TEST_UNKNOWN_ORDER 4242U

/** Registers of the fault of the tests. */
#define USB_TRANSPORT_TEST_PROGRAM_COUNTER 0x00031234U
#define USB_TRANSPORT_TEST_LINK_REGISTER   0x00035679U
#define USB_TRANSPORT_TEST_PROGRAM_STATUS  0x21000000U
#define USB_TRANSPORT_TEST_UPTIME          1500U

/** Entries of the lists that the decoder keeps. */
#define USB_TRANSPORT_TEST_ENTRIES_MAX 4

/** Length of the texts that the decoder keeps, terminator included. */
#define USB_TRANSPORT_TEST_TEXT_SIZE 24

MODULE_RUNTIME_DECLARE(usb_transport);

/** A map of "counters" or "stacks". */
struct usb_transport_test_fault_entry {
	/** "module". */
	uint32_t module;
	/** "name", NUL-terminated. */
	char name[USB_TRANSPORT_TEST_TEXT_SIZE];
	/** "faults" of a counter. */
	uint32_t faults;
	/** "size" of a stack. */
	uint32_t size;
	/** "unused" of a stack. */
	uint32_t unused;
	/** "low" of a stack. */
	bool low;
};

/** Response of a fault command, as decoded by the tests. */
struct usb_transport_test_fault_response {
	/** "reset". */
	uint32_t reset;
	/** "boot". */
	uint32_t boot;
	/** "faulted". */
	bool faulted;
	/** "unattributable". */
	uint32_t unattributable;
	/** Entries of "counters", or of "stacks". */
	struct usb_transport_test_fault_entry entries[USB_TRANSPORT_TEST_ENTRIES_MAX];
	/** Number of entries. */
	size_t entry_count;
	/** "next" of a page of stacks. */
	uint32_t next;
	/** "count" of a page of stacks. */
	uint32_t count;
	/** The response has a "report". */
	bool has_report;
	/** The report has a "module". */
	bool has_module;
	/** The report has a "name". */
	bool has_name;
	/** "kind" of the report. */
	uint32_t kind;
	/** "module" of the report. */
	uint32_t module;
	/** "name" of the report, NUL-terminated. */
	char name[USB_TRANSPORT_TEST_TEXT_SIZE];
	/** "reason" of the report. */
	uint32_t reason;
	/** "pc" of the report. */
	uint32_t program_counter;
	/** "lr" of the report. */
	uint32_t link_register;
	/** "xpsr" of the report. */
	uint32_t program_status;
	/** "uptime" of the report. */
	uint32_t uptime;
	/** "version" of the report, NUL-terminated. */
	char version[USB_TRANSPORT_TEST_TEXT_SIZE];
};

/** Response of the last fault command. */
static struct usb_transport_test_fault_response usb_transport_test_fault;

/**
 * @brief Copy a decoded text, NUL-terminated.
 *
 * @param[out] copy Copy, USB_TRANSPORT_TEST_TEXT_SIZE bytes.
 * @param      text Decoded text.
 */
static void usb_transport_test_copy_text(char *copy, const struct zcbor_string *text)
{
	zassert_true(text->len < USB_TRANSPORT_TEST_TEXT_SIZE, "text too long");
	memcpy(copy, text->value, text->len);
	copy[text->len] = '\0';
}

/**
 * @brief Decode a list of "counters" or "stacks". zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state  Decoder state, at the list.
 * @param result struct usb_transport_test_fault_response, which gets the entries.
 *
 * @retval true  Decoded.
 * @retval false Not a list of maps.
 */
static bool usb_transport_test_decode_entries(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_fault_response *response = result;

	if (!zcbor_list_start_decode(state)) {
		return false;
	}
	while (!zcbor_array_at_end(state)) {
		struct usb_transport_test_fault_entry entry = {0};
		struct zcbor_string name = {0};
		size_t decoded = 0U;
		struct zcbor_map_decode_key_val map[] = {
			ZCBOR_MAP_DECODE_KEY_DECODER("module", zcbor_uint32_decode, &entry.module),
			ZCBOR_MAP_DECODE_KEY_DECODER("name", zcbor_tstr_decode, &name),
			ZCBOR_MAP_DECODE_KEY_DECODER("faults", zcbor_uint32_decode, &entry.faults),
			ZCBOR_MAP_DECODE_KEY_DECODER("size", zcbor_uint32_decode, &entry.size),
			ZCBOR_MAP_DECODE_KEY_DECODER("unused", zcbor_uint32_decode, &entry.unused),
			ZCBOR_MAP_DECODE_KEY_DECODER("low", zcbor_bool_decode, &entry.low),
		};

		if (zcbor_map_decode_bulk(state, map, ARRAY_SIZE(map), &decoded) != 0) {
			return false;
		}
		usb_transport_test_copy_text(entry.name, &name);
		if (response->entry_count < ARRAY_SIZE(response->entries)) {
			response->entries[response->entry_count] = entry;
		}
		response->entry_count++;
	}

	return zcbor_list_end_decode(state);
}

/**
 * @brief Decode the "report" map. zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state  Decoder state, at the map.
 * @param result struct usb_transport_test_fault_response, which gets the report.
 *
 * @retval true  Decoded.
 * @retval false Not a report map.
 */
static bool usb_transport_test_decode_report(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_fault_response *response = result;
	struct zcbor_string name = {0};
	struct zcbor_string version = {0};
	uint32_t elapsed;
	uint32_t size;
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("kind", zcbor_uint32_decode, &response->kind),
		ZCBOR_MAP_DECODE_KEY_DECODER("module", zcbor_uint32_decode, &response->module),
		ZCBOR_MAP_DECODE_KEY_DECODER("name", zcbor_tstr_decode, &name),
		ZCBOR_MAP_DECODE_KEY_DECODER("reason", zcbor_uint32_decode, &response->reason),
		ZCBOR_MAP_DECODE_KEY_DECODER("elapsed", zcbor_uint32_decode, &elapsed),
		ZCBOR_MAP_DECODE_KEY_DECODER("pc", zcbor_uint32_decode, &response->program_counter),
		ZCBOR_MAP_DECODE_KEY_DECODER("lr", zcbor_uint32_decode, &response->link_register),
		ZCBOR_MAP_DECODE_KEY_DECODER("xpsr", zcbor_uint32_decode,
					     &response->program_status),
		ZCBOR_MAP_DECODE_KEY_DECODER("uptime", zcbor_uint32_decode, &response->uptime),
		ZCBOR_MAP_DECODE_KEY_DECODER("version", zcbor_tstr_decode, &version),
		ZCBOR_MAP_DECODE_KEY_DECODER("size", zcbor_uint32_decode, &size),
	};

	if (zcbor_map_decode_bulk(state, map, ARRAY_SIZE(map), &decoded) != 0) {
		return false;
	}
	response->has_module = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "module");
	response->has_name = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "name");
	if (response->has_name) {
		usb_transport_test_copy_text(response->name, &name);
	}
	usb_transport_test_copy_text(response->version, &version);

	return zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "kind") &&
	       zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "size");
}

/** @brief Decode the response of the last fault command. */
static void usb_transport_test_fault_decode(void)
{
	struct usb_transport_test_fault_response *response = &usb_transport_test_fault;
	zcbor_state_t states[6];
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("reset", zcbor_uint32_decode, &response->reset),
		ZCBOR_MAP_DECODE_KEY_DECODER("boot", zcbor_uint32_decode, &response->boot),
		ZCBOR_MAP_DECODE_KEY_DECODER("faulted", zcbor_bool_decode, &response->faulted),
		ZCBOR_MAP_DECODE_KEY_DECODER("unattributable", zcbor_uint32_decode,
					     &response->unattributable),
		ZCBOR_MAP_DECODE_KEY_DECODER("counters", usb_transport_test_decode_entries,
					     response),
		ZCBOR_MAP_DECODE_KEY_DECODER("stacks", usb_transport_test_decode_entries, response),
		ZCBOR_MAP_DECODE_KEY_DECODER("next", zcbor_uint32_decode, &response->next),
		ZCBOR_MAP_DECODE_KEY_DECODER("count", zcbor_uint32_decode, &response->count),
		ZCBOR_MAP_DECODE_KEY_DECODER("report", usb_transport_test_decode_report, response),
	};

	memset(response, 0, sizeof(*response));
	usb_transport_test_expect_success();

	zcbor_new_decode_state(states, ARRAY_SIZE(states), usb_transport_test_response.payload,
			       usb_transport_test_response.payload_length, 1, NULL, 0);
	zassert_ok(zcbor_map_decode_bulk(states, map, ARRAY_SIZE(map), &decoded),
		   "response not a fault map");
	response->has_report = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "report");
}

/**
 * @brief Send a read of a fault command and decode its response.
 *
 * @param command Command of the fault group.
 */
static void usb_transport_test_fault_read(uint8_t command)
{
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_FAULT,
					 command);
	usb_transport_test_fault_decode();
}

/**
 * @brief Send a read of the stacks command from a position on.
 *
 * @param from "from", encoded as a negative integer when it is below 0.
 */
static void usb_transport_test_fault_send_stacks_from(int32_t from)
{
	static uint8_t payload[16];
	zcbor_state_t states[2];
	bool encoded;

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	encoded = zcbor_map_start_encode(states, 1) && zcbor_tstr_put_lit(states, "from") &&
		  zcbor_int32_put(states, from) && zcbor_map_end_encode(states, 1);
	zassert_true(encoded, "request not encoded");

	usb_transport_test_command(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_FAULT,
				   USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_STACKS, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/**
 * @brief Record a fatal error of a module, then simulate the reboot.
 *
 * @param module_order Start order of the module, or FAULT_MODULE_UNATTRIBUTABLE.
 */
static void usb_transport_test_fault_and_reboot(uint32_t module_order)
{
	const struct fault_report report = {
		.kind = FAULT_KIND_FATAL_ERROR,
		.module_order = module_order,
		.reason = K_ERR_KERNEL_OOPS,
		.program_counter = USB_TRANSPORT_TEST_PROGRAM_COUNTER,
		.link_register = USB_TRANSPORT_TEST_LINK_REGISTER,
		.program_status = USB_TRANSPORT_TEST_PROGRAM_STATUS,
		.uptime = USB_TRANSPORT_TEST_UPTIME,
	};

	fault_service_store_report(&report);
	fault_service_boot(RESET_SOFTWARE);
}

/**
 * @brief Before each test: the shared support, then a power-on reset of the fault records.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_fault_before(void *fixture)
{
	usb_transport_test_before(fixture);
	fault_service_boot(RESET_POR);
}

ZTEST_SUITE(usb_transport_management_fault, NULL, usb_transport_test_setup,
	    usb_transport_test_fault_before, NULL, NULL);

/** @verifies FW-23 */
ZTEST(usb_transport_management_fault, test_report_without_a_fault_gives_the_reset_reason)
{
	usb_transport_test_fault_read(USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT);

	zassert_equal(usb_transport_test_fault.reset, RESET_POR);
	zassert_equal(usb_transport_test_fault.boot, 1U);
	zassert_false(usb_transport_test_fault.faulted);
	zassert_equal(usb_transport_test_fault.unattributable, 0U);
	zassert_equal(usb_transport_test_fault.entry_count, 0U);
	zassert_false(usb_transport_test_fault.has_report);
}

/** @verifies FW-05, FW-23 */
ZTEST(usb_transport_management_fault, test_report_gives_the_last_fault_and_the_counters)
{
	const uint32_t order = MODULE_RUNTIME_GET(usb_transport)->order;

	usb_transport_test_fault_and_reboot(order);
	usb_transport_test_fault_read(USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT);

	zassert_equal(usb_transport_test_fault.reset, RESET_SOFTWARE);
	zassert_equal(usb_transport_test_fault.boot, 2U);
	zassert_true(usb_transport_test_fault.faulted);
	zassert_true(usb_transport_test_fault.has_report);
	zassert_equal(usb_transport_test_fault.kind, FAULT_KIND_FATAL_ERROR);
	zassert_true(usb_transport_test_fault.has_module);
	zassert_equal(usb_transport_test_fault.module, order);
	zassert_str_equal(usb_transport_test_fault.name, "usb_transport");
	zassert_equal(usb_transport_test_fault.reason, K_ERR_KERNEL_OOPS);
	zassert_equal(usb_transport_test_fault.program_counter, USB_TRANSPORT_TEST_PROGRAM_COUNTER);
	zassert_equal(usb_transport_test_fault.link_register, USB_TRANSPORT_TEST_LINK_REGISTER);
	zassert_equal(usb_transport_test_fault.program_status, USB_TRANSPORT_TEST_PROGRAM_STATUS);
	zassert_equal(usb_transport_test_fault.uptime, USB_TRANSPORT_TEST_UPTIME);
	zassert_str_equal(usb_transport_test_fault.version, "0.0.0+0", "native_sim: no header");

	zassert_equal(usb_transport_test_fault.entry_count, 1U);
	zassert_equal(usb_transport_test_fault.entries[0].module, order);
	zassert_str_equal(usb_transport_test_fault.entries[0].name, "usb_transport");
	zassert_equal(usb_transport_test_fault.entries[0].faults, 1U);
}

/** @verifies FW-23 */
ZTEST(usb_transport_management_fault, test_module_of_another_image_has_no_name)
{
	usb_transport_test_fault_and_reboot(USB_TRANSPORT_TEST_UNKNOWN_ORDER);
	usb_transport_test_fault_read(USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT);

	zassert_true(usb_transport_test_fault.has_module);
	zassert_equal(usb_transport_test_fault.module, USB_TRANSPORT_TEST_UNKNOWN_ORDER);
	zassert_false(usb_transport_test_fault.has_name);
	zassert_equal(usb_transport_test_fault.entry_count, 1U);
	zassert_str_equal(usb_transport_test_fault.entries[0].name, "");
}

/** @verifies FW-23 */
ZTEST(usb_transport_management_fault, test_unattributable_fault_has_no_module)
{
	usb_transport_test_fault_and_reboot(FAULT_MODULE_UNATTRIBUTABLE);
	usb_transport_test_fault_read(USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT);

	zassert_true(usb_transport_test_fault.has_report);
	zassert_false(usb_transport_test_fault.has_module);
	zassert_false(usb_transport_test_fault.has_name);
	zassert_equal(usb_transport_test_fault.unattributable, 1U);
	zassert_equal(usb_transport_test_fault.entry_count, 0U);
}

/** @verifies FW-21, FW-23 */
ZTEST(usb_transport_management_fault, test_stacks_give_the_measured_stacks)
{
	const struct usb_transport_test_fault_entry *queue;
	const struct usb_transport_test_fault_entry *supervisor;

	fault_supervisor_stacks_measure();
	usb_transport_test_fault_read(USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_STACKS);

	/* The queue of the USB transport, then the calling thread as the supervisor. */
	zassert_equal(usb_transport_test_fault.entry_count, 2U);
	queue = &usb_transport_test_fault.entries[0];
	supervisor = &usb_transport_test_fault.entries[1];
	zassert_equal(queue->module, MODULE_RUNTIME_GET(usb_transport)->order);
	zassert_str_equal(queue->name, "usb_transport");
	zassert_equal(queue->size, MODULE_RUNTIME_GET(usb_transport)->stack_size);
	zassert_true((queue->unused > 0U) && (queue->unused < queue->size));
	zassert_equal(supervisor->module, FAULT_MODULE_UNATTRIBUTABLE);
	zassert_str_equal(supervisor->name, "supervisor");
	zassert_equal(usb_transport_test_fault.next, 2U);
	zassert_equal(usb_transport_test_fault.count, 2U);
}

/** @verifies FW-21 */
ZTEST(usb_transport_management_fault, test_stacks_start_at_the_position_of_the_request)
{
	fault_supervisor_stacks_measure();

	usb_transport_test_fault_send_stacks_from(1);
	usb_transport_test_fault_decode();
	zassert_equal(usb_transport_test_fault.entry_count, 1U);
	zassert_str_equal(usb_transport_test_fault.entries[0].name, "supervisor");
	zassert_equal(usb_transport_test_fault.next, 2U);
	zassert_equal(usb_transport_test_fault.count, 2U);
}

ZTEST(usb_transport_management_fault, test_stacks_after_the_last_one_are_an_empty_page)
{
	fault_supervisor_stacks_measure();

	usb_transport_test_fault_send_stacks_from(INT32_MAX);
	usb_transport_test_fault_decode();
	zassert_equal(usb_transport_test_fault.entry_count, 0U);
	zassert_equal(usb_transport_test_fault.next, 2U);
	zassert_equal(usb_transport_test_fault.count, 2U);
}

ZTEST(usb_transport_management_fault, test_stacks_from_a_negative_position_are_invalid)
{
	usb_transport_test_fault_send_stacks_from(-1);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);
}

/** @verifies FW-23 */
ZTEST(usb_transport_management_fault, test_fault_commands_answer_in_error_and_while_shutting_down)
{
	const enum application_lifecycle_state states[] = {
		APPLICATION_LIFECYCLE_STATE_INIT,
		APPLICATION_LIFECYCLE_STATE_ERROR,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
	};

	for (size_t index = 0U; index < ARRAY_SIZE(states); index++) {
		usb_transport_test_set_state(states[index]);
		usb_transport_test_fault_read(USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT);
		usb_transport_test_fault_read(USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_STACKS);
	}
}
