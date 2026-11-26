/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the management interface: the upload window command of the system group, and
 * the commands of image management under the upload window. The tests act as the application:
 * they read the request announced on usb_transport_state_channel, publish its outcome on
 * application_event_channel, and publish the upload window on application_state_channel. Shared
 * support in management_test.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_encode.h>

#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/grp/img_mgmt/img_mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/usb_transport.h>

#include "management_test.h"
#include "usb_transport_management.h"

/** Size of the image of the upload tests: an MCUboot header and a payload, in one chunk. */
#define USB_TRANSPORT_TEST_IMAGE_SIZE 256U

/** Size of the MCUboot image header of the test image. */
#define USB_TRANSPORT_TEST_IMAGE_HEADER_SIZE 32U

/** Magic number of an MCUboot image header. */
#define USB_TRANSPORT_TEST_IMAGE_MAGIC 0x96f3b83dU

/** Longest wait for the USB transport to announce or withdraw a request. */
#define USB_TRANSPORT_TEST_ANNOUNCE_WAIT_MS 500

/** Step of the wait for the USB transport. */
#define USB_TRANSPORT_TEST_ANNOUNCE_STEP K_MSEC(10)

/**
 * @brief Publish the state of the application in Run, with the user modes of the tests.
 *
 * @param requester Requester of the pending confirmation, NONE without one.
 * @param window_open The upload window is open.
 */
static void usb_transport_test_set_run_state(enum application_confirmation_requester requester,
					     bool window_open)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN,
		.run_substate = APPLICATION_RUN_SUBSTATE_USB_POWERED,
		.confirmation_requester = requester,
		.confirmation_request = (requester == APPLICATION_CONFIRMATION_REQUESTER_NONE)
						? APPLICATION_CONFIRMATION_REQUEST_NONE
						: APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
		.upload_window_open = window_open,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Wait until the USB transport announces a request on usb_transport_state_channel.
 *
 * @param request Expected request, APPLICATION_CONFIRMATION_REQUEST_NONE for none.
 *
 * @retval true  The request is announced.
 * @retval false Not within USB_TRANSPORT_TEST_ANNOUNCE_WAIT_MS.
 */
static bool usb_transport_test_wait_for_announcement(enum application_confirmation_request request)
{
	struct usb_transport_state_message state;
	int64_t deadline = k_uptime_get() + USB_TRANSPORT_TEST_ANNOUNCE_WAIT_MS;

	do {
		zassert_ok(zbus_chan_read(&usb_transport_state_channel, &state, K_MSEC(100)));
		if (state.confirmation_request == request) {
			return true;
		}
		k_sleep(USB_TRANSPORT_TEST_ANNOUNCE_STEP);
	} while (k_uptime_get() < deadline);

	return false;
}

/**
 * @brief Publish the outcome of the upload window request of the USB transport, as the
 * application does, and wait until the USB transport withdraws the request.
 *
 * @param outcome One of the APPLICATION_EVENT_TYPE_CONFIRMATION_* types.
 */
static void usb_transport_test_publish_outcome(enum application_event_type outcome)
{
	const struct application_event_message message = {
		.type = outcome,
		.action = APPLICATION_GESTURE_ACTION_NONE,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
	};

	zassert_ok(zbus_chan_pub(&application_event_channel, &message, K_MSEC(100)));
	zassert_true(
		usb_transport_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE),
		"request not withdrawn after its outcome");
}

/** @brief Send the upload window command (write). */
static void usb_transport_test_request_upload_window(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW);
}

/**
 * @brief Send the upload window command (read) and check its response.
 *
 * @param open Expected window.
 * @param status Expected status of the last request.
 */
static void
usb_transport_test_expect_upload_window(bool open,
					enum usb_transport_management_upload_window_status status)
{
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW);
	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_open, "no \"open\"");
	zassert_equal(usb_transport_test_response.open, open, "window open %d",
		      usb_transport_test_response.open);
	zassert_true(usb_transport_test_response.has_request_status, "no \"request\"");
	zassert_equal(usb_transport_test_response.request_status, (uint32_t)status,
		      "request status %u", usb_transport_test_response.request_status);
}

/**
 * @brief Send the first and only chunk of an upload of the test image: an MCUboot header with
 * its magic number, then a payload.
 */
static void usb_transport_test_upload_image(void)
{
	static uint8_t image[USB_TRANSPORT_TEST_IMAGE_SIZE];
	uint8_t payload[USB_TRANSPORT_TEST_IMAGE_SIZE + 32U];
	zcbor_state_t states[2];

	memset(image, 0x5a, sizeof(image));
	memset(image, 0, USB_TRANSPORT_TEST_IMAGE_HEADER_SIZE);
	sys_put_le32(USB_TRANSPORT_TEST_IMAGE_MAGIC, image);

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	zassert_true(zcbor_map_start_encode(states, 4) && zcbor_tstr_put_lit(states, "image") &&
		     zcbor_uint32_put(states, 0U) && zcbor_tstr_put_lit(states, "len") &&
		     zcbor_uint32_put(states, sizeof(image)) && zcbor_tstr_put_lit(states, "off") &&
		     zcbor_uint32_put(states, 0U) && zcbor_tstr_put_lit(states, "data") &&
		     zcbor_bstr_encode_ptr(states, (const char *)image, sizeof(image)) &&
		     zcbor_map_end_encode(states, 4));

	usb_transport_test_command(MGMT_OP_WRITE, MGMT_GROUP_ID_IMAGE, IMG_MGMT_ID_UPLOAD, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/** @brief Send the erase command of image management: the secondary slot. */
static void usb_transport_test_erase_image(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, MGMT_GROUP_ID_IMAGE, IMG_MGMT_ID_ERASE);
}

/** @brief Send the image state command of image management (read). */
static void usb_transport_test_read_image_state(void)
{
	usb_transport_test_command_empty(MGMT_OP_READ, MGMT_GROUP_ID_IMAGE, IMG_MGMT_ID_STATE);
}

/**
 * @brief Before each test: the shared set-up, no pending request, the upload window closed.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_image_before(void *fixture)
{
	usb_transport_test_before(fixture);
	usb_transport_test_set_run_state(APPLICATION_CONFIRMATION_REQUESTER_NONE, false);

	/* End a request left pending by an earlier test. */
	if (usb_transport_management_upload_window_status() ==
	    USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING) {
		usb_transport_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED);
	}
}

ZTEST_SUITE(usb_transport_management_image, NULL, usb_transport_test_setup,
	    usb_transport_test_image_before, NULL, NULL);

/** @verifies FW-15 */
ZTEST(usb_transport_management_image, test_upload_window_request_is_announced_to_the_application)
{
	usb_transport_test_request_upload_window();

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_wait_for_announcement(
			     APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW),
		     "request not announced");
	usb_transport_test_expect_upload_window(
		false, USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING);
}

/** @verifies FW-15 */
ZTEST(usb_transport_management_image, test_outcome_of_the_application_ends_the_request)
{
	static const struct {
		enum application_event_type outcome;
		enum usb_transport_management_upload_window_status status;
		bool open;
	} cases[] = {
		{APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
		 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_CONFIRMED, true},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
		 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_REJECTED, false},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
		 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_TIMED_OUT, false},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
		 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_CANCELLED, false},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
		 USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_BUSY, false},
	};

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		usb_transport_test_set_run_state(APPLICATION_CONFIRMATION_REQUESTER_NONE, false);
		usb_transport_test_request_upload_window();
		usb_transport_test_expect_success();
		zassert_true(usb_transport_test_wait_for_announcement(
			APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW));

		usb_transport_test_set_run_state(APPLICATION_CONFIRMATION_REQUESTER_NONE,
						 cases[index].open);
		usb_transport_test_publish_outcome(cases[index].outcome);

		usb_transport_test_expect_upload_window(cases[index].open, cases[index].status);
	}
}

ZTEST(usb_transport_management_image, test_outcome_of_another_request_is_ignored)
{
	const struct application_event_message gesture = {
		.type = APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
		.action = APPLICATION_GESTURE_ACTION_DEEP_SLEEP,
	};
	/* The outcome of the security key: same event type, another requester. */
	const struct application_event_message other_requester = {
		.type = APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE,
	};

	usb_transport_test_request_upload_window();
	zassert_true(usb_transport_test_wait_for_announcement(
		APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW));

	zassert_ok(zbus_chan_pub(&application_event_channel, &gesture, K_MSEC(100)));
	zassert_ok(zbus_chan_pub(&application_event_channel, &other_requester, K_MSEC(100)));
	k_sleep(K_MSEC(100));

	zassert_true(usb_transport_test_wait_for_announcement(
		APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW));
	usb_transport_test_expect_upload_window(
		false, USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING);
}

ZTEST(usb_transport_management_image, test_request_while_a_confirmation_is_pending_is_busy)
{
	/* This request, still pending. */
	usb_transport_test_request_upload_window();
	usb_transport_test_expect_success();
	usb_transport_test_request_upload_window();
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					      USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY);
	usb_transport_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);

	/* A confirmation that the application shows pending. */
	usb_transport_test_set_run_state(APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT, false);
	usb_transport_test_request_upload_window();
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					      USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY);
	usb_transport_test_expect_upload_window(
		false, USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_REJECTED);
}

/** @verifies FW-15 */
ZTEST(usb_transport_management_image, test_upload_and_erase_need_the_upload_window)
{
	usb_transport_test_upload_image();
	usb_transport_test_expect_result(MGMT_ERR_EACCESSDENIED);

	usb_transport_test_erase_image();
	usb_transport_test_expect_result(MGMT_ERR_EACCESSDENIED);

	/* The image state changes no slot content: allowed without the window. */
	usb_transport_test_read_image_state();
	usb_transport_test_expect_success();

	usb_transport_test_expect_no_request();
}

/** @verifies FW-15 */
ZTEST(usb_transport_management_image, test_completed_upload_closes_the_upload_window)
{
	usb_transport_test_set_run_state(APPLICATION_CONFIRMATION_REQUESTER_NONE, true);

	usb_transport_test_erase_image();
	usb_transport_test_expect_success();

	usb_transport_test_upload_image();

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_offset, "no \"off\"");
	zassert_equal(usb_transport_test_response.offset, USB_TRANSPORT_TEST_IMAGE_SIZE,
		      "offset %u", usb_transport_test_response.offset);
	usb_transport_test_expect_request(MANAGEMENT_REQUEST_UPLOAD_COMPLETED);
}

/** @verifies FW-23 */
ZTEST(usb_transport_management_image, test_image_commands_run_only_in_run)
{
	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_ERROR);

	usb_transport_test_read_image_state();
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

	usb_transport_test_upload_image();
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

	usb_transport_test_request_upload_window();
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW);
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
}
