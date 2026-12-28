/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the management interface: the access window commands of the system group. The
 * tests act as the application: they read the request announced on usb_transport_state_channel,
 * publish its outcome on application_event_channel, and publish the access window on
 * application_state_channel. Shared support in management_test.h.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/usb_transport.h>

#include "management_test.h"
#include "usb_transport_management.h"

/**
 * @brief Publish the outcome of a request of the USB transport, as the application does, and
 * wait until the USB transport withdraws the request.
 *
 * @param request Request.
 * @param outcome One of the APPLICATION_EVENT_TYPE_CONFIRMATION_* types.
 */
static void usb_transport_test_publish_access_outcome(enum application_confirmation_request request,
						      enum application_event_type outcome)
{
	const struct application_event_message message = {
		.type = outcome,
		.action = APPLICATION_GESTURE_ACTION_NONE,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
		.confirmation_request = request,
	};

	zassert_ok(zbus_chan_pub(&application_event_channel, &message, K_MSEC(100)));
	zassert_true(
		usb_transport_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE),
		"request not withdrawn after its outcome");
}

/** @brief Send the access window command (write). */
static void usb_transport_test_request_access_window(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW);
}

/**
 * @brief Send the access window command (read) and check its response.
 *
 * @param open Expected window.
 * @param status Expected status of the last request.
 */
static void
usb_transport_test_expect_access_window(bool open,
					enum usb_transport_management_access_window_status status)
{
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW);
	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_open, "no \"open\"");
	zassert_equal(usb_transport_test_response.open, open, "window open %d",
		      usb_transport_test_response.open);
	zassert_true(usb_transport_test_response.has_request_status, "no \"request\"");
	zassert_equal(usb_transport_test_response.request_status, (uint32_t)status,
		      "request status %u", usb_transport_test_response.request_status);
}

/**
 * @brief End the requests of the USB transport that wait for the user, as the application does
 * when it cancels them, with the access window closed.
 */
static void usb_transport_test_end_pending_requests(void)
{
	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, false);

	if (usb_transport_management_access_window_status() ==
	    USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING) {
		usb_transport_test_publish_access_outcome(
			APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS,
			APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED);
	}
	if (usb_transport_management_upload_window_status() ==
	    USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING) {
		usb_transport_test_publish_access_outcome(
			APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
			APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED);
	}
}

/**
 * @brief Before each test: the shared set-up, no pending request, the access window closed.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_access_before(void *fixture)
{
	usb_transport_test_before(fixture);
	usb_transport_test_end_pending_requests();
}

/**
 * @brief After each test: no request left pending for the suites that follow.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_access_after(void *fixture)
{
	ARG_UNUSED(fixture);
	usb_transport_test_end_pending_requests();
}

ZTEST_SUITE(usb_transport_management_access, NULL, usb_transport_test_setup,
	    usb_transport_test_access_before, usb_transport_test_access_after, NULL);

/** @verifies FW-25 */
ZTEST(usb_transport_management_access, test_access_request_is_announced_to_the_application)
{
	usb_transport_test_request_access_window();

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_wait_for_announcement(
			     APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS),
		     "request not announced");
	usb_transport_test_expect_access_window(
		false, USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING);
}

/** @verifies FW-25 */
ZTEST(usb_transport_management_access, test_outcome_of_the_application_ends_the_access_request)
{
	static const struct {
		enum application_event_type outcome;
		enum usb_transport_management_access_window_status status;
		bool open;
	} cases[] = {
		{APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
		 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_CONFIRMED, true},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
		 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_REJECTED, false},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
		 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_TIMED_OUT, false},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
		 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_CANCELLED, false},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
		 USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_BUSY, false},
	};

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, false);
		usb_transport_test_request_access_window();
		usb_transport_test_expect_success();
		zassert_true(usb_transport_test_wait_for_announcement(
			APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS));

		usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE,
						    cases[index].open);
		usb_transport_test_publish_access_outcome(
			APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS, cases[index].outcome);

		usb_transport_test_expect_access_window(cases[index].open, cases[index].status);
	}
}

ZTEST(usb_transport_management_access, test_outcome_of_the_upload_window_is_not_the_access)
{
	usb_transport_test_request_access_window();
	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_wait_for_announcement(
		APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS));

	zassert_ok(zbus_chan_pub(
		&application_event_channel,
		&(struct application_event_message){
			.type = APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
			.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
			.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
		},
		K_MSEC(100)));
	k_sleep(USB_TRANSPORT_TEST_ANNOUNCE_STEP);

	usb_transport_test_expect_access_window(
		false, USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING);
}

/** @verifies FW-25 */
ZTEST(usb_transport_management_access, test_access_request_while_a_request_waits_is_busy)
{
	/* Its own request waits. */
	usb_transport_test_request_access_window();
	usb_transport_test_expect_success();
	usb_transport_test_request_access_window();
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					      USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY);

	/* The upload window request does not start while the access request waits. */
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW);
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					      USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY);
	usb_transport_test_publish_access_outcome(
		APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS,
		APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);

	/* An upload window request waits. */
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW);
	usb_transport_test_expect_success();
	usb_transport_test_request_access_window();
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					      USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY);
	usb_transport_test_publish_access_outcome(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
						  APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);

	/* A confirmation of another requester is pending in the application. */
	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP, false);
	usb_transport_test_request_access_window();
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					      USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY);
}

/** @verifies FW-25 */
ZTEST(usb_transport_management_access, test_close_asks_the_application_at_once)
{
	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, true);

	usb_transport_test_command_empty(
		MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
		USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW_CLOSE);

	usb_transport_test_expect_success();
	usb_transport_test_expect_request(MANAGEMENT_REQUEST_ACCESS_WINDOW_CLOSE);
}

ZTEST(usb_transport_management_access, test_access_commands_run_only_in_run)
{
	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_ERROR);

	usb_transport_test_request_access_window();
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	usb_transport_test_command_empty(
		MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
		USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW_CLOSE);
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	usb_transport_test_expect_no_request();
}
