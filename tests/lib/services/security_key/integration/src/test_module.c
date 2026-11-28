/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security key service: the module on its work queue, with a fake FIDO
 * HID interface. The tests play the host on the interface and the application on its channels.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/security_key.h>

#include "fake_security_key_hid.h"
#include "security_key_ctap.h"
#include "security_key_ctaphid.h"
#include "security_key_test.h"

/* Request of authenticatorSelection. */
static const uint8_t test_selection[] = {SECURITY_KEY_CTAP_COMMAND_SELECTION};

/* Message sent by the host. */
static uint8_t test_sent[SECURITY_KEY_TEST_MESSAGE_SIZE_MAX];

/**
 * @brief Send authenticatorSelection on a channel and wait until the service waits for the user.
 *
 * @param channel Channel.
 */
static void test_start_selection(uint32_t channel)
{
	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_selection,
			       sizeof(test_selection));
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
}

/**
 * @brief Start the module once, on a configured interface.
 *
 * @return Unused fixture.
 */
static void *module_setup(void)
{
	security_key_test_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a configured interface without reports, nothing pending in the
 * application, and nothing waiting in the service.
 *
 * @param fixture Unused.
 */
static void module_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_security_key_hid_set_ready(false);
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	fake_security_key_hid_reset();
	security_key_test_publish_application_state(false);
	fake_security_key_hid_set_ready(true);
	k_sleep(K_MSEC(20));
}

ZTEST_SUITE(security_key_module, NULL, module_setup, module_before, NULL, NULL);

/** @verifies COM-04 */
ZTEST(security_key_module, test_init_allocates_a_new_channel_each_time)
{
	const uint32_t first = security_key_test_allocate_channel();
	const uint32_t second = security_key_test_allocate_channel();

	zassert_not_equal(first, SECURITY_KEY_CTAPHID_RESERVED_CHANNEL);
	zassert_not_equal(first, SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL);
	zassert_not_equal(first, second);
	/* Protocol version 2, CBOR and no CTAP1 message. */
	zassert_equal(security_key_test_received.data[12], SECURITY_KEY_CTAPHID_PROTOCOL_VERSION);
	zassert_equal(security_key_test_received.data[16],
		      SECURITY_KEY_CTAPHID_CAPABILITY_CBOR |
			      SECURITY_KEY_CTAPHID_CAPABILITY_NO_MSG);
}

ZTEST(security_key_module, test_ping_echoes_a_message_of_many_packets)
{
	const uint32_t channel = security_key_test_allocate_channel();

	for (size_t index = 0U; index < sizeof(test_sent); index++) {
		test_sent[index] = (uint8_t)(index * 13U);
	}

	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent,
			       sizeof(test_sent));

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_PING);
	zassert_equal(security_key_test_received.length, sizeof(test_sent));
	zassert_mem_equal(security_key_test_received.data, test_sent, sizeof(test_sent));
}

/** @verifies FR-14 */
ZTEST(security_key_module, test_get_info_is_answered_over_cbor)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};
	static uint8_t expected[SECURITY_KEY_TEST_MESSAGE_SIZE_MAX];
	/* A new secure element: no PIN, no flag. */
	const struct security_key_ctap_settings settings = {0};
	uint32_t channel;
	size_t length = 0U;

	security_key_test_new_secure_element(true, true);
	channel = security_key_test_allocate_channel();
	zassert_ok(security_key_ctap_write_info(SECURITY_KEY_TEST_MESSAGE_SIZE_MAX, &settings,
						expected, sizeof(expected), &length));

	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, request,
			       sizeof(request));

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_CBOR);
	zassert_equal(security_key_test_received.length, 1U + length);
	zassert_equal(security_key_test_received.data[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(&security_key_test_received.data[1], expected, length);
}

ZTEST(security_key_module, test_ctap1_messages_and_wink_are_not_answered)
{
	const uint32_t channel = security_key_test_allocate_channel();
	static const uint8_t commands[] = {SECURITY_KEY_CTAPHID_COMMAND_MSG,
					   SECURITY_KEY_CTAPHID_COMMAND_WINK,
					   SECURITY_KEY_CTAPHID_COMMAND_LOCK};

	for (size_t index = 0U; index < ARRAY_SIZE(commands); index++) {
		security_key_test_send(channel, commands[index], test_sent, 1U);
		zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
		security_key_test_assert_error(channel, SECURITY_KEY_CTAPHID_ERROR_INVALID_COMMAND);
	}
}

/** @verifies FR-14 */
ZTEST(security_key_module, test_selection_waits_for_the_user_with_keepalives)
{
	const uint32_t channel = security_key_test_allocate_channel();

	test_start_selection(channel);

	/* The user answers after three keepalive intervals. */
	k_sleep(K_MSEC(3 * CONFIG_TESSERA_SECURITY_KEY_KEEPALIVE_INTERVAL_MS));
	security_key_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	security_key_test_assert_cbor_status(channel, SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(security_key_test_received.keepalives >= 3U, "%zu keepalives",
		     security_key_test_received.keepalives);
	zassert_equal(security_key_test_received.keepalive_status,
		      SECURITY_KEY_CTAPHID_KEEPALIVE_USER_PRESENCE_NEEDED);
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

	/* No keepalive after the response. */
	zassert_equal(security_key_test_receive(SECURITY_KEY_TEST_SILENCE), -EAGAIN);
	zassert_equal(security_key_test_received.keepalives, 0U);
}

/** @verifies FR-14 */
ZTEST(security_key_module, test_selection_without_the_user_is_refused)
{
	static const struct {
		enum application_event_type outcome;
		enum security_key_ctap_status status;
	} cases[] = {
		{APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
		 SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
		 SECURITY_KEY_CTAP_STATUS_USER_ACTION_TIMEOUT},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
		 SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED},
		{APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY, SECURITY_KEY_CTAP_STATUS_CHANNEL_BUSY},
	};
	const uint32_t channel = security_key_test_allocate_channel();

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		test_start_selection(channel);
		security_key_test_publish_outcome(cases[index].outcome);
		zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
		security_key_test_assert_cbor_status(channel, cases[index].status);
		security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	}
}

ZTEST(security_key_module, test_selection_while_another_confirmation_is_pending_is_busy)
{
	const uint32_t channel = security_key_test_allocate_channel();
	struct security_key_state_message state;

	security_key_test_publish_application_state(true);
	k_sleep(K_MSEC(10));

	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_selection,
			       sizeof(test_selection));

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	security_key_test_assert_cbor_status(channel, SECURITY_KEY_CTAP_STATUS_CHANNEL_BUSY);
	zassert_equal(security_key_test_received.keepalives, 0U);
	zassert_ok(zbus_chan_read(&security_key_state_channel, &state, K_MSEC(100)));
	zassert_equal(state.confirmation_request, APPLICATION_CONFIRMATION_REQUEST_NONE);
}

ZTEST(security_key_module, test_outcome_of_another_requester_is_ignored)
{
	const uint32_t channel = security_key_test_allocate_channel();
	const struct application_event_message other = {
		.type = APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
	};

	test_start_selection(channel);
	zassert_ok(zbus_chan_pub(&application_event_channel, &other, K_MSEC(100)));
	k_sleep(SECURITY_KEY_TEST_SILENCE);

	/* Still waiting: the response is the one of the outcome of the security key. */
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	security_key_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	security_key_test_assert_cbor_status(channel, SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED);
}

ZTEST(security_key_module, test_cancel_of_the_host_ends_the_wait)
{
	const uint32_t channel = security_key_test_allocate_channel();

	test_start_selection(channel);

	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_CANCEL, NULL, 0U);

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	security_key_test_assert_cbor_status(channel, SECURITY_KEY_CTAP_STATUS_KEEPALIVE_CANCEL);
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
}

ZTEST(security_key_module, test_request_of_another_channel_during_the_wait_is_busy)
{
	const uint32_t channel = security_key_test_allocate_channel();
	const uint32_t other = security_key_test_allocate_channel();

	test_start_selection(channel);

	security_key_test_send(other, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 4U);

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	security_key_test_assert_error(other, SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY);

	/* A host asking for a channel is still answered. */
	(void)security_key_test_allocate_channel();
}

ZTEST(security_key_module, test_init_on_the_waiting_channel_withdraws_the_request)
{
	const uint32_t channel = security_key_test_allocate_channel();
	static const uint8_t nonce[SECURITY_KEY_CTAPHID_NONCE_SIZE] = {1};

	test_start_selection(channel);

	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_INIT, nonce, sizeof(nonce));

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_INIT);
	zassert_equal(sys_get_be32(&security_key_test_received.data[8]), channel,
		      "same channel kept");
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

	/* No late response, even with an outcome. */
	security_key_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_equal(security_key_test_receive(SECURITY_KEY_TEST_SILENCE), -EAGAIN);

	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 4U);
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_PING);
}

ZTEST(security_key_module, test_unconfigured_interface_withdraws_the_request)
{
	const uint32_t channel = security_key_test_allocate_channel();

	test_start_selection(channel);

	fake_security_key_hid_set_ready(false);
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

	fake_security_key_hid_reset();
	fake_security_key_hid_set_ready(true);
	k_sleep(K_MSEC(20));
	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 4U);
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_PING);
}

ZTEST(security_key_module, test_request_whose_packets_stop_times_out)
{
	const uint32_t channel = security_key_test_allocate_channel();
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];

	/* The initialization packet of 100 bytes, without its continuation packet. */
	zassert_ok(security_key_ctaphid_write_report(channel, SECURITY_KEY_CTAPHID_COMMAND_PING,
						     test_sent, 100U, 0U, report));
	fake_security_key_hid_host_send(report);

	zassert_equal(security_key_test_receive(
			      K_MSEC(CONFIG_TESSERA_SECURITY_KEY_PACKET_TIMEOUT_MS / 2)),
		      -EAGAIN);
	zassert_ok(
		security_key_test_receive(K_MSEC(CONFIG_TESSERA_SECURITY_KEY_PACKET_TIMEOUT_MS)));
	security_key_test_assert_error(channel, SECURITY_KEY_CTAPHID_ERROR_MESSAGE_TIMEOUT);
}

ZTEST(security_key_module, test_report_not_sent_in_time_drops_the_response)
{
	const uint32_t channel = security_key_test_allocate_channel();
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];

	fake_security_key_hid_hold(true);
	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 200U);

	/* Only the first report leaves the module while the bus does not take it. */
	zassert_ok(fake_security_key_hid_host_take(report, SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	k_sleep(K_MSEC(CONFIG_TESSERA_SECURITY_KEY_REPORT_TIMEOUT_MS + 50));
	fake_security_key_hid_hold(false);
	zassert_equal(fake_security_key_hid_release_held(), 1U);

	/* The rest of the response is dropped, and the next request is answered. */
	zassert_equal(security_key_test_receive(SECURITY_KEY_TEST_SILENCE), -EAGAIN);
	security_key_test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 4U);
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_PING);
	zassert_equal(security_key_test_received.length, 4U);
}
