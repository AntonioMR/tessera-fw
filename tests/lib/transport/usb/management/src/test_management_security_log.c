/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security log commands of the management interface (group 107), on the
 * security event log itself, which keeps its events through the settings service on the flash
 * simulator. The tests record events, publish the access window as the application does, and
 * read the pages. Shared support in management_test.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>
#include <zcbor_encode.h>

#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/security_log.h>

#include "management_test.h"
#include "usb_transport_management.h"

/** Longest wait for a request of the log. */
#define USB_TRANSPORT_TEST_LOG_TIMEOUT K_SECONDS(1)

/** Time for the log to handle a report. */
#define USB_TRANSPORT_TEST_LOG_HANDLING_TIME K_MSEC(20)

/** Events of the page test: more than a page. */
#define USB_TRANSPORT_TEST_LOG_EVENTS (SECURITY_LOG_PAGE_EVENTS + 2U)

/** Fields of an event in the response. */
#define USB_TRANSPORT_TEST_LOG_EVENT_FIELDS 9U

/** First value of the events of the page test: large, for the largest encoding. */
#define USB_TRANSPORT_TEST_LOG_LARGE_VALUE UINT32_MAX

MODULE_RUNTIME_DECLARE(settings_service);
MODULE_RUNTIME_DECLARE(security_log);

/** A page of the events response, as decoded by the tests. */
struct usb_transport_test_log_page {
	/** "events", the first SECURITY_LOG_PAGE_EVENTS of them. */
	struct security_log_event events[SECURITY_LOG_PAGE_EVENTS];
	/** Number of events in the response. */
	size_t count;
	/** "next". */
	uint32_t next;
	/** "latest". */
	uint32_t latest;
	/** "healthy". */
	bool healthy;
};

/** Response of the last events command. */
static struct usb_transport_test_log_page usb_transport_test_log_page;

/** The suite setup read the log before its start. */
static bool usb_transport_test_log_read_before_start;

/** The read before the start of the log answered that the log is unavailable. */
static bool usb_transport_test_log_unavailable_before_start;

/**
 * @brief Decode an event: the list of its fields.
 *
 * @param state Decoder state, at the list.
 * @param[out] event The event.
 *
 * @retval true  Decoded.
 * @retval false Not a list of nine fields in their ranges.
 */
static bool usb_transport_test_decode_event(zcbor_state_t *state, struct security_log_event *event)
{
	uint32_t fields[USB_TRANSPORT_TEST_LOG_EVENT_FIELDS];

	if (!zcbor_list_start_decode(state)) {
		return false;
	}
	for (size_t index = 0U; index < ARRAY_SIZE(fields); index++) {
		if (!zcbor_uint32_decode(state, &fields[index])) {
			return false;
		}
	}
	if (!zcbor_list_end_decode(state) || (fields[4] > UINT8_MAX) || (fields[5] > UINT8_MAX) ||
	    (fields[6] > UINT16_MAX)) {
		return false;
	}

	*event = (struct security_log_event){
		.sequence = fields[0],
		.boot = fields[1],
		.uptime = fields[2],
		.time = fields[3],
		.type = (uint8_t)fields[4],
		.detail = (uint8_t)fields[5],
		.count = (uint16_t)fields[6],
		.value = fields[7],
		.value2 = fields[8],
	};

	return true;
}

/**
 * @brief Decode the list of the events. zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state  Decoder state, at the list.
 * @param result struct usb_transport_test_log_page.
 *
 * @retval true  Decoded.
 * @retval false Not a list of events.
 */
static bool usb_transport_test_decode_events(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_log_page *page = result;

	if (!zcbor_list_start_decode(state)) {
		return false;
	}
	while (!zcbor_array_at_end(state)) {
		struct security_log_event event;

		if (!usb_transport_test_decode_event(state, &event)) {
			return false;
		}
		if (page->count < ARRAY_SIZE(page->events)) {
			page->events[page->count] = event;
		}
		page->count++;
	}

	return zcbor_list_end_decode(state);
}

/**
 * @brief Send the events command in a version of SMP.
 *
 * @param version USB_TRANSPORT_TEST_SMP_VERSION_2 or USB_TRANSPORT_TEST_SMP_ORIGINAL.
 * @param has_from The request has a "from".
 * @param from "from".
 */
static void usb_transport_test_log_read_in_version(uint8_t version, bool has_from, uint32_t from)
{
	static uint8_t payload[16];
	zcbor_state_t states[2];
	bool encoded;

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	encoded = zcbor_map_start_encode(states, 1);
	if (has_from) {
		encoded = encoded && zcbor_tstr_put_lit(states, "from") &&
			  zcbor_uint32_put(states, from);
	}
	encoded = encoded && zcbor_map_end_encode(states, 1);
	zassert_true(encoded, "request not encoded");

	usb_transport_test_command_in_version(version, MGMT_OP_READ,
					      USB_TRANSPORT_MANAGEMENT_GROUP_SECURITY_LOG,
					      USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_COMMAND_EVENTS,
					      payload, (size_t)(states[0].payload_mut - payload));
}

/**
 * @brief Send the events command in SMP version 2.
 *
 * @param has_from The request has a "from".
 * @param from "from".
 */
static void usb_transport_test_log_read(bool has_from, uint32_t from)
{
	usb_transport_test_log_read_in_version(USB_TRANSPORT_TEST_SMP_VERSION_2, has_from, from);
}

/**
 * @brief Read a page on the management interface and decode it.
 *
 * @param has_from The request has a "from".
 * @param from "from".
 */
static void usb_transport_test_log_read_page(bool has_from, uint32_t from)
{
	zcbor_state_t states[6];
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("events", usb_transport_test_decode_events,
					     &usb_transport_test_log_page),
		ZCBOR_MAP_DECODE_KEY_DECODER("next", zcbor_uint32_decode,
					     &usb_transport_test_log_page.next),
		ZCBOR_MAP_DECODE_KEY_DECODER("latest", zcbor_uint32_decode,
					     &usb_transport_test_log_page.latest),
		ZCBOR_MAP_DECODE_KEY_DECODER("healthy", zcbor_bool_decode,
					     &usb_transport_test_log_page.healthy),
	};

	memset(&usb_transport_test_log_page, 0, sizeof(usb_transport_test_log_page));
	usb_transport_test_log_read(has_from, from);
	usb_transport_test_expect_success();

	zcbor_new_decode_state(states, ARRAY_SIZE(states), usb_transport_test_response.payload,
			       usb_transport_test_response.payload_length, 1, NULL, 0);
	zassert_ok(zcbor_map_decode_bulk(states, map, ARRAY_SIZE(map), &decoded),
		   "response not a page");
	zassert_equal(decoded, ARRAY_SIZE(map), "a member of the page is missing");
}

/**
 * @brief Check that the last response is an error of the security log group.
 *
 * @param error Expected error.
 */
static void
usb_transport_test_expect_log_error(enum usb_transport_management_security_log_error error)
{
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_SECURITY_LOG, error);
}

/**
 * @brief Sequence number of the latest event, from the log itself.
 *
 * @return The sequence number, 0 when the log is empty.
 */
static uint32_t usb_transport_test_log_latest(void)
{
	static struct security_log_page page;

	zassert_ok(security_log_read(UINT32_MAX, &page, USB_TRANSPORT_TEST_LOG_TIMEOUT));
	zassert_equal(page.count, 0U);

	return page.latest;
}

/**
 * @brief Record an event and give the log the time to handle it.
 *
 * @param type Type.
 * @param detail Detail.
 * @param value First value.
 * @param value2 Second value.
 */
static void usb_transport_test_log_record(enum security_log_event_type type, uint8_t detail,
					  uint32_t value, uint32_t value2)
{
	security_log_record(type, detail, value, value2);
	k_sleep(USB_TRANSPORT_TEST_LOG_HANDLING_TIME);
}

/** Given by the work item that holds the queue of the log once it runs. */
static K_SEM_DEFINE(usb_transport_test_log_held, 0, 1);

/** Given by the test to let the queue of the log go on. */
static K_SEM_DEFINE(usb_transport_test_log_release, 0, 1);

/**
 * @brief Hold the queue of the log until the test releases it.
 *
 * @param work Unused.
 */
static void usb_transport_test_hold_log(struct k_work *work)
{
	ARG_UNUSED(work);

	k_sem_give(&usb_transport_test_log_held);
	(void)k_sem_take(&usb_transport_test_log_release, K_FOREVER);
}

/** Work item that holds the queue of the log. */
static K_WORK_DEFINE(usb_transport_test_hold_log_work, usb_transport_test_hold_log);

/**
 * @brief Suite setup: the shared support, the settings service, then the log. Before the start
 * of the log, a read on the management interface notes the answer, which a test checks.
 *
 * @return No fixture.
 */
static void *usb_transport_test_log_setup(void)
{
	struct module_runtime_status status;

	(void)usb_transport_test_setup();
	usb_transport_test_start_module(MODULE_RUNTIME_GET(settings_service));

	module_runtime_status_get(MODULE_RUNTIME_GET(security_log), &status);
	if (!status.initialised) {
		usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, true);
		usb_transport_test_log_read(false, 0U);
		usb_transport_test_log_read_before_start = true;
		usb_transport_test_log_unavailable_before_start =
			usb_transport_test_response.has_group_error &&
			(usb_transport_test_response.error_group ==
			 USB_TRANSPORT_MANAGEMENT_GROUP_SECURITY_LOG) &&
			(usb_transport_test_response.error ==
			 USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_UNAVAILABLE);
	}
	usb_transport_test_start_module(MODULE_RUNTIME_GET(security_log));

	return NULL;
}

/**
 * @brief Before each test: the shared support, then the application in Run with the access
 * window open. The log takes the image as confirmed.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_log_before(void *fixture)
{
	usb_transport_test_before(fixture);
	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, true);
}

ZTEST_SUITE(usb_transport_management_security_log, NULL, usb_transport_test_log_setup,
	    usb_transport_test_log_before, NULL, NULL);

/** @verifies FW-25 */
ZTEST(usb_transport_management_security_log, test_events_need_the_access_window)
{
	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, false);
	usb_transport_test_log_read(false, 0U);
	usb_transport_test_expect_result(MGMT_ERR_EACCESSDENIED);

	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, true);
	usb_transport_test_log_read(false, 0U);
	usb_transport_test_expect_success();
}

/** @verifies FW-25 */
ZTEST(usb_transport_management_security_log, test_events_come_oldest_first_a_page_at_a_time)
{
	const uint32_t first = usb_transport_test_log_latest() + 1U;
	const struct usb_transport_test_log_page *page = &usb_transport_test_log_page;

	/* A detail each, so that the log does not merge them. */
	for (uint32_t index = 0U; index < USB_TRANSPORT_TEST_LOG_EVENTS; index++) {
		usb_transport_test_log_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED, (uint8_t)index,
					      USB_TRANSPORT_TEST_LOG_LARGE_VALUE - index, index);
	}
	zassert_equal(usb_transport_test_log_latest(), first + USB_TRANSPORT_TEST_LOG_EVENTS - 1U);

	usb_transport_test_log_read_page(true, first);
	zassert_equal(page->count, SECURITY_LOG_PAGE_EVENTS);
	zassert_equal(page->next, first + SECURITY_LOG_PAGE_EVENTS);
	zassert_equal(page->latest, first + USB_TRANSPORT_TEST_LOG_EVENTS - 1U);
	zassert_true(page->healthy);
	for (uint32_t index = 0U; index < SECURITY_LOG_PAGE_EVENTS; index++) {
		const struct security_log_event *event = &page->events[index];

		zassert_equal(event->sequence, first + index);
		zassert_equal(event->boot, page->events[0].boot, "one start-up");
		zassert_true(event->boot >= 1U);
		zassert_true(event->uptime <= (k_uptime_get_32() / MSEC_PER_SEC));
		zassert_equal(event->time, 0U);
		zassert_equal(event->type, SECURITY_LOG_EVENT_PASSWORD_CHANGED);
		zassert_equal(event->detail, index);
		zassert_equal(event->count, 1U);
		zassert_equal(event->value, USB_TRANSPORT_TEST_LOG_LARGE_VALUE - index);
		zassert_equal(event->value2, index);
	}

	usb_transport_test_log_read_page(true, page->next);
	zassert_equal(page->count, USB_TRANSPORT_TEST_LOG_EVENTS - SECURITY_LOG_PAGE_EVENTS);
	zassert_equal(page->events[0].sequence, first + SECURITY_LOG_PAGE_EVENTS);
	zassert_true(page->next > page->latest, "the last page");
}

/** @verifies FW-25 */
ZTEST(usb_transport_management_security_log, test_read_without_from_starts_at_the_oldest_event)
{
	struct security_log_event oldest;
	uint32_t latest;
	size_t count;

	usb_transport_test_log_record(SECURITY_LOG_EVENT_VCARD_CHANGED, SECURITY_LOG_CHANGE_WRITTEN,
				      0U, 0U);
	latest = usb_transport_test_log_latest();

	usb_transport_test_log_read_page(true, 1U);
	zassert_true(usb_transport_test_log_page.count > 0U);
	oldest = usb_transport_test_log_page.events[0];
	count = usb_transport_test_log_page.count;

	usb_transport_test_log_read_page(false, 0U);
	zassert_equal(usb_transport_test_log_page.count, count);
	zassert_equal(usb_transport_test_log_page.events[0].sequence, oldest.sequence);
	zassert_equal(usb_transport_test_log_page.latest, latest);
}

ZTEST(usb_transport_management_security_log, test_from_that_is_not_an_unsigned_integer_is_invalid)
{
	static uint8_t payload[16];
	zcbor_state_t states[2];

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	zassert_true(zcbor_map_start_encode(states, 1) && zcbor_tstr_put_lit(states, "from") &&
		     zcbor_tstr_put_lit(states, "oldest") && zcbor_map_end_encode(states, 1));
	usb_transport_test_command(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_SECURITY_LOG,
				   USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_COMMAND_EVENTS, payload,
				   (size_t)(states[0].payload_mut - payload));

	usb_transport_test_expect_result(MGMT_ERR_EINVAL);
}

ZTEST(usb_transport_management_security_log, test_busy_log_is_reported)
{
	zassert_true(k_work_submit_to_queue(&MODULE_RUNTIME_GET(security_log)->record->queue,
					    &usb_transport_test_hold_log_work) >= 0);
	zassert_ok(k_sem_take(&usb_transport_test_log_held, USB_TRANSPORT_TEST_LOG_TIMEOUT));

	usb_transport_test_log_read(false, 0U);
	usb_transport_test_expect_log_error(USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_BUSY);

	/* The first read holds the request slot of the log until it runs: the second gives up. */
	usb_transport_test_log_read_in_version(USB_TRANSPORT_TEST_SMP_ORIGINAL, false, 0U);
	usb_transport_test_expect_result(MGMT_ERR_EBUSY);

	k_sem_give(&usb_transport_test_log_release);
	(void)usb_transport_test_log_latest();
}

/** @verifies FW-23, FW-25 */
ZTEST(usb_transport_management_security_log, test_events_run_only_in_run)
{
	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_ERROR);
	usb_transport_test_log_read(false, 0U);
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_INIT);
	usb_transport_test_log_read(false, 0U);
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
}

ZTEST(usb_transport_management_security_log, test_log_before_its_start_is_unavailable)
{
	if (!usb_transport_test_log_read_before_start) {
		ztest_test_skip();
	}

	zassert_true(usb_transport_test_log_unavailable_before_start);
}
