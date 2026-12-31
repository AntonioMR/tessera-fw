/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the management interface: the erase of the user data, commands of the system
 * group. The tests act as the application: they read the request announced on
 * usb_transport_state_channel, publish its outcome on application_event_channel, and publish the
 * step and the failed parts on application_state_channel. Shared support in management_test.h.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>

#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/application.h>
#include <tessera/usb_transport.h>
#include <tessera/user_data_erase.h>

#include "management_test.h"
#include "usb_transport_management.h"

/** @brief Send the user data erase command (write). */
static void test_request_erase(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE);
}

/**
 * @brief Send a write command of the system group and check that a pending request refuses it.
 *
 * @param command Command.
 */
static void test_expect_busy(uint8_t command)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 command);
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					      USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY);
}

/**
 * @brief Send the user data erase status command and check its response.
 *
 * @param request Expected status of the last request.
 * @param step Expected step.
 * @param failed_parts Expected failed parts.
 */
static void
test_expect_erase_status(enum usb_transport_management_user_data_erase_request_status request,
			 enum user_data_erase_step step, uint8_t failed_parts)
{
	uint32_t decoded_request = UINT32_MAX;
	uint32_t decoded_step = UINT32_MAX;
	uint32_t decoded_failed = UINT32_MAX;
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val fields[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("request", zcbor_uint32_decode, &decoded_request),
		ZCBOR_MAP_DECODE_KEY_DECODER("step", zcbor_uint32_decode, &decoded_step),
		ZCBOR_MAP_DECODE_KEY_DECODER("failed", zcbor_uint32_decode, &decoded_failed),
	};

	usb_transport_test_command_empty(
		MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
		USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE_STATUS);
	usb_transport_test_expect_success();

	ZCBOR_STATE_D(decoder, 2, usb_transport_test_response.payload,
		      usb_transport_test_response.payload_length, 1, 0);

	zassert_ok(zcbor_map_decode_bulk(decoder, fields, ARRAY_SIZE(fields), &decoded));
	zassert_equal(decoded, ARRAY_SIZE(fields), "%zu fields", decoded);
	zassert_equal(decoded_request, (uint32_t)request, "request %u", decoded_request);
	zassert_equal(decoded_step, (uint32_t)step, "step %u", decoded_step);
	zassert_equal(decoded_failed, failed_parts, "failed parts 0x%x", decoded_failed);
}

/**
 * @brief Publish the outcome of a request of the USB transport, as the application does, and
 * wait until the USB transport withdraws the request.
 *
 * @param request Request.
 * @param outcome One of the APPLICATION_EVENT_TYPE_CONFIRMATION_* types.
 */
static void test_publish_outcome(enum application_confirmation_request request,
				 enum application_event_type outcome)
{
	const struct application_event_message message = {
		.type = outcome,
		.action = APPLICATION_GESTURE_ACTION_NONE,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
		.confirmation_request = request,
	};

	zassert_ok(zbus_chan_pub(&application_event_channel, &message, K_MSEC(100)));
	/* Nothing may be announced already: leave the USB transport the time to run. */
	k_sleep(USB_TRANSPORT_TEST_ANNOUNCE_STEP);
	zassert_true(
		usb_transport_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE),
		"request not withdrawn after its outcome");
}

/** @brief End the requests that wait for the user, with the access window open afterwards. */
static void test_end_pending_requests(void)
{
	if (usb_transport_management_upload_window_status() ==
	    USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING) {
		test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
				     APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED);
	}
	if (usb_transport_management_access_window_status() ==
	    USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING) {
		test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS,
				     APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED);
	}
	if (usb_transport_management_user_data_erase_request_status() ==
	    USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_PENDING) {
		test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE,
				     APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED);
	}
	zassert_false(usb_transport_management_confirmation_pending());

	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, true);
}

/**
 * @brief Before each test: the shared set-up, no pending request, the access window open.
 *
 * @param fixture Unused.
 */
static void test_erase_before(void *fixture)
{
	usb_transport_test_before(fixture);
	test_end_pending_requests();
}

/**
 * @brief After each test: no request left pending for the suites that follow.
 *
 * @param fixture Unused.
 */
static void test_erase_after(void *fixture)
{
	ARG_UNUSED(fixture);
	test_end_pending_requests();
}

ZTEST_SUITE(usb_transport_management_user_data_erase, NULL, usb_transport_test_setup,
	    test_erase_before, test_erase_after, NULL);

/** @verifies REG-08, FW-26 */
ZTEST(usb_transport_management_user_data_erase, test_request_is_announced_to_the_application)
{
	test_request_erase();

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_wait_for_announcement(
			     APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE),
		     "request not announced");
	test_expect_erase_status(USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_PENDING,
				 USER_DATA_ERASE_STEP_NONE, 0U);
}

/** @verifies REG-08, FW-26 */
ZTEST(usb_transport_management_user_data_erase, test_request_needs_the_access_window)
{
	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_NONE, false);

	test_request_erase();

	usb_transport_test_expect_result(MGMT_ERR_EACCESSDENIED);
	zassert_false(usb_transport_test_wait_for_announcement(
			      APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE),
		      "announced without the access window");
}

/** @verifies REG-08, FW-26 */
ZTEST(usb_transport_management_user_data_erase, test_outcome_of_the_application_ends_the_request)
{
	static const struct {
		enum application_event_type outcome;
		enum usb_transport_management_user_data_erase_request_status status;
	} cases[] = {
		{APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
		 USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_CONFIRMED},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
		 USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_REJECTED},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
		 USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_TIMED_OUT},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
		 USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_CANCELLED},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
		 USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_BUSY},
	};

	ARRAY_FOR_EACH(cases, index) {
		test_request_erase();
		usb_transport_test_expect_success();
		zassert_true(usb_transport_test_wait_for_announcement(
			APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE));

		/* The outcome of another request is not its own. */
		zassert_ok(zbus_chan_pub(
			&application_event_channel,
			&(struct application_event_message){
				.type = APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
				.confirmation_requester =
					APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
				.confirmation_request =
					APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS,
			},
			K_MSEC(100)));
		k_sleep(USB_TRANSPORT_TEST_ANNOUNCE_STEP);
		test_expect_erase_status(
			USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_PENDING,
			USER_DATA_ERASE_STEP_NONE, 0U);

		test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE,
				     cases[index].outcome);
		test_expect_erase_status(cases[index].status, USER_DATA_ERASE_STEP_NONE, 0U);
	}
}

/** @verifies REG-08, FW-26 */
ZTEST(usb_transport_management_user_data_erase, test_one_request_waits_at_a_time)
{
	/* The erase waits: no request starts. */
	test_request_erase();
	usb_transport_test_expect_success();
	test_expect_busy(USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE);
	test_expect_busy(USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW);
	test_expect_busy(USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW);
	test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE,
			     APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);

	/* Another request waits: the erase does not start. */
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW);
	usb_transport_test_expect_success();
	test_expect_busy(USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE);
	test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS,
			     APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);

	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW);
	usb_transport_test_expect_success();
	test_expect_busy(USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE);
	test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
			     APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);

	/* A confirmation of another requester is pending in the application. */
	usb_transport_test_set_access_state(APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP, true);
	test_expect_busy(USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE);
}

/** @verifies REG-08, FW-26 */
ZTEST(usb_transport_management_user_data_erase, test_status_follows_the_erase)
{
	const uint8_t failed_parts =
		(uint8_t)(BIT(USER_DATA_ERASE_PART_VCARD) | BIT(USER_DATA_ERASE_PART_MARKER));
	struct application_state_message state = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
	};

	test_request_erase();
	test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE,
			     APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);

	for (uint8_t step = USER_DATA_ERASE_STEP_BEGIN; step <= USER_DATA_ERASE_STEP_COMPLETED;
	     step++) {
		state.user_data_erase_step = step;
		zassert_ok(zbus_chan_pub(&application_state_channel, &state, K_MSEC(100)));
		test_expect_erase_status(
			USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_CONFIRMED,
			(enum user_data_erase_step)step, 0U);

		/* No second erase meanwhile. */
		test_request_erase();
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	}

	/* Back in Run after a failure: the access window is closed, the status is readable. */
	state.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN;
	state.user_data_erase_step = USER_DATA_ERASE_STEP_NONE;
	state.user_data_erase_failed_parts = failed_parts;
	zassert_ok(zbus_chan_pub(&application_state_channel, &state, K_MSEC(100)));
	test_expect_erase_status(USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_CONFIRMED,
				 USER_DATA_ERASE_STEP_NONE, failed_parts);
}

/** @verifies REG-08, FW-26 */
ZTEST(usb_transport_management_user_data_erase, test_request_runs_only_in_run)
{
	static const enum application_lifecycle_state states[] = {
		APPLICATION_LIFECYCLE_STATE_INIT,
		APPLICATION_LIFECYCLE_STATE_ERROR,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
	};

	ARRAY_FOR_EACH(states, index) {
		usb_transport_test_set_state(states[index]);
		test_request_erase();
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	}
}

/** @verifies REG-08, FW-26 */
ZTEST(usb_transport_management_user_data_erase, test_request_ends_when_the_host_is_lost)
{
	test_request_erase();
	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_wait_for_announcement(
		APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE));

	usb_transport_management_user_data_erase_on_unconfigured();

	test_expect_erase_status(USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_CANCELLED,
				 USER_DATA_ERASE_STEP_NONE, 0U);

	/* A request that has ended keeps its outcome. */
	test_publish_outcome(APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE,
			     APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);
	usb_transport_management_user_data_erase_on_unconfigured();
	test_expect_erase_status(USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_REJECTED,
				 USER_DATA_ERASE_STEP_NONE, 0U);
}
