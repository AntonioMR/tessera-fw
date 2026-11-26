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

MODULE_RUNTIME_DECLARE(security_key);

/* Longest wait for a response that comes without the user. */
#define TEST_RESPONSE_TIMEOUT K_MSEC(500)

/* Longest wait for a report that must not come. */
#define TEST_SILENCE K_MSEC(150)

/* Longest wait for a change of the state of the service. */
#define TEST_STATE_TIMEOUT_MS 500

/* Longest message of the tests. */
#define TEST_MESSAGE_SIZE_MAX CONFIG_TESSERA_SECURITY_KEY_MESSAGE_SIZE_MAX

/* Request of authenticatorSelection. */
static const uint8_t test_selection[] = {SECURITY_KEY_CTAP_COMMAND_SELECTION};

/* A message received by the host. */
struct test_message {
	/* Channel. */
	uint32_t channel;
	/* Command. */
	uint8_t command;
	/* Data. */
	uint8_t data[TEST_MESSAGE_SIZE_MAX];
	/* Length of the data. */
	size_t length;
	/* Keepalive messages received before it. */
	size_t keepalives;
	/* Status of the last keepalive. */
	uint8_t keepalive_status;
};

/* Message received by the last test_receive(). */
static struct test_message test_received;

/* Message sent by the host. */
static uint8_t test_sent[TEST_MESSAGE_SIZE_MAX];

/**
 * @brief Send a message as the host does.
 *
 * @param channel Channel.
 * @param command Command.
 * @param data Data. May be NULL if length is 0.
 * @param length Length.
 */
static void test_send(uint32_t channel, uint8_t command, const uint8_t *data, size_t length)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];

	for (size_t index = 0U; index < security_key_ctaphid_report_count(length); index++) {
		zassert_ok(security_key_ctaphid_write_report(channel, command, data, length, index,
							     report));
		fake_security_key_hid_host_send(report);
	}
}

/**
 * @brief Receive the next message other than a keepalive, as the host does, into test_received.
 *
 * @param timeout Longest wait for each report.
 *
 * @retval 0       A message.
 * @retval -EAGAIN No report within the timeout.
 */
static int test_receive(k_timeout_t timeout)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	size_t received;

	(void)memset(&test_received, 0, sizeof(test_received));

	for (;;) {
		if (fake_security_key_hid_host_take(report, timeout) != 0) {
			return -EAGAIN;
		}
		zassert_true((report[4] & 0x80U) != 0U, "continuation packet without a message");
		if (report[4] != SECURITY_KEY_CTAPHID_COMMAND_KEEPALIVE) {
			break;
		}
		test_received.keepalives++;
		test_received.keepalive_status = report[7];
	}

	test_received.channel = sys_get_be32(&report[0]);
	test_received.command = report[4];
	test_received.length = sys_get_be16(&report[5]);
	zassert_true(test_received.length <= sizeof(test_received.data));
	received = MIN(test_received.length, (size_t)SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE);
	(void)memcpy(test_received.data, &report[7], received);

	for (uint8_t sequence = 0U; received < test_received.length; sequence++) {
		const size_t part = MIN(test_received.length - received,
					(size_t)SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE);

		zassert_ok(fake_security_key_hid_host_take(report, timeout), "continuation lost");
		zassert_equal(sys_get_be32(&report[0]), test_received.channel);
		zassert_equal(report[4], sequence, "sequence %u, expected %u", report[4], sequence);
		(void)memcpy(&test_received.data[received], &report[5], part);
		received += part;
	}

	return 0;
}

/**
 * @brief Check the error message received last.
 *
 * @param channel Expected channel.
 * @param error Expected error.
 */
static void test_assert_error(uint32_t channel, enum security_key_ctaphid_error error)
{
	zassert_equal(test_received.channel, channel, "channel 0x%08x", test_received.channel);
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_ERROR);
	zassert_equal(test_received.length, 1U);
	zassert_equal(test_received.data[0], error, "error 0x%02x, expected 0x%02x",
		      test_received.data[0], error);
}

/**
 * @brief Check that the CBOR response received last holds a status only.
 *
 * @param channel Expected channel.
 * @param status Expected status.
 */
static void test_assert_cbor_status(uint32_t channel, enum security_key_ctap_status status)
{
	zassert_equal(test_received.channel, channel);
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_CBOR, "command 0x%02x",
		      test_received.command);
	zassert_equal(test_received.length, 1U, "length %zu", test_received.length);
	zassert_equal(test_received.data[0], status, "status 0x%02x, expected 0x%02x",
		      test_received.data[0], status);
}

/**
 * @brief Allocate a channel with INIT on the broadcast channel.
 *
 * @return The channel.
 */
static uint32_t test_allocate_channel(void)
{
	static const uint8_t nonce[SECURITY_KEY_CTAPHID_NONCE_SIZE] = {9, 8, 7, 6, 5, 4, 3, 2};

	test_send(SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_INIT, nonce,
		  sizeof(nonce));
	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT), "no response to INIT");
	zassert_equal(test_received.channel, SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL);
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_INIT);
	zassert_equal(test_received.length, SECURITY_KEY_CTAPHID_INIT_RESPONSE_SIZE);
	zassert_mem_equal(test_received.data, nonce, sizeof(nonce));

	return sys_get_be32(&test_received.data[8]);
}

/**
 * @brief Wait until the service announces a request on security_key_state_channel.
 *
 * @param request Expected request.
 */
static void test_wait_for_announcement(enum application_confirmation_request request)
{
	struct security_key_state_message state;

	for (int elapsed = 0; elapsed < TEST_STATE_TIMEOUT_MS; elapsed += 10) {
		zassert_ok(zbus_chan_read(&security_key_state_channel, &state, K_MSEC(100)));
		if (state.confirmation_request == request) {
			return;
		}
		k_sleep(K_MSEC(10));
	}

	zassert_unreachable("request %d not announced", request);
}

/**
 * @brief Publish the state of the application, with or without a pending confirmation of the
 * USB transport.
 *
 * @param other_pending A confirmation of another requester is pending.
 */
static void test_publish_application_state(bool other_pending)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN,
		.run_substate = APPLICATION_RUN_SUBSTATE_USB_POWERED,
		.confirmation_requester = other_pending
						  ? APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT
						  : APPLICATION_CONFIRMATION_REQUESTER_NONE,
		.confirmation_request = other_pending
						? APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW
						: APPLICATION_CONFIRMATION_REQUEST_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Publish the outcome of the user presence, as the application does.
 *
 * @param type Outcome.
 */
static void test_publish_outcome(enum application_event_type type)
{
	const struct application_event_message message = {
		.type = type,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE,
	};

	zassert_ok(zbus_chan_pub(&application_event_channel, &message, K_MSEC(100)));
}

/**
 * @brief Send authenticatorSelection on a channel and wait until the service waits for the user.
 *
 * @param channel Channel.
 */
static void test_start_selection(uint32_t channel)
{
	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_selection,
		  sizeof(test_selection));
	test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
}

/**
 * @brief Start the module once, on a configured interface.
 *
 * @return Unused fixture.
 */
static void *module_setup(void)
{
	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(security_key)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(security_key), K_SECONDS(1)));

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
	test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	fake_security_key_hid_reset();
	test_publish_application_state(false);
	fake_security_key_hid_set_ready(true);
	k_sleep(K_MSEC(20));
}

ZTEST_SUITE(security_key_module, NULL, module_setup, module_before, NULL, NULL);

/** @verifies COM-04 */
ZTEST(security_key_module, test_init_allocates_a_new_channel_each_time)
{
	const uint32_t first = test_allocate_channel();
	const uint32_t second = test_allocate_channel();

	zassert_not_equal(first, SECURITY_KEY_CTAPHID_RESERVED_CHANNEL);
	zassert_not_equal(first, SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL);
	zassert_not_equal(first, second);
	/* Protocol version 2, CBOR and no CTAP1 message. */
	zassert_equal(test_received.data[12], SECURITY_KEY_CTAPHID_PROTOCOL_VERSION);
	zassert_equal(test_received.data[16], SECURITY_KEY_CTAPHID_CAPABILITY_CBOR |
						      SECURITY_KEY_CTAPHID_CAPABILITY_NO_MSG);
}

ZTEST(security_key_module, test_ping_echoes_a_message_of_many_packets)
{
	const uint32_t channel = test_allocate_channel();

	for (size_t index = 0U; index < sizeof(test_sent); index++) {
		test_sent[index] = (uint8_t)(index * 13U);
	}

	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, sizeof(test_sent));

	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_PING);
	zassert_equal(test_received.length, sizeof(test_sent));
	zassert_mem_equal(test_received.data, test_sent, sizeof(test_sent));
}

/** @verifies FR-14 */
ZTEST(security_key_module, test_get_info_is_answered_over_cbor)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};
	static uint8_t expected[TEST_MESSAGE_SIZE_MAX];
	const uint32_t channel = test_allocate_channel();
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_info(TEST_MESSAGE_SIZE_MAX, expected, sizeof(expected),
						&length));

	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, request, sizeof(request));

	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_CBOR);
	zassert_equal(test_received.length, 1U + length);
	zassert_equal(test_received.data[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(&test_received.data[1], expected, length);
}

ZTEST(security_key_module, test_ctap1_messages_and_wink_are_not_answered)
{
	const uint32_t channel = test_allocate_channel();
	static const uint8_t commands[] = {SECURITY_KEY_CTAPHID_COMMAND_MSG,
					   SECURITY_KEY_CTAPHID_COMMAND_WINK,
					   SECURITY_KEY_CTAPHID_COMMAND_LOCK};

	for (size_t index = 0U; index < ARRAY_SIZE(commands); index++) {
		test_send(channel, commands[index], test_sent, 1U);
		zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
		test_assert_error(channel, SECURITY_KEY_CTAPHID_ERROR_INVALID_COMMAND);
	}
}

/** @verifies FR-14 */
ZTEST(security_key_module, test_selection_waits_for_the_user_with_keepalives)
{
	const uint32_t channel = test_allocate_channel();

	test_start_selection(channel);

	/* The user answers after three keepalive intervals. */
	k_sleep(K_MSEC(3 * CONFIG_TESSERA_SECURITY_KEY_KEEPALIVE_INTERVAL_MS));
	test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);

	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	test_assert_cbor_status(channel, SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received.keepalives >= 3U, "%zu keepalives", test_received.keepalives);
	zassert_equal(test_received.keepalive_status,
		      SECURITY_KEY_CTAPHID_KEEPALIVE_USER_PRESENCE_NEEDED);
	test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

	/* No keepalive after the response. */
	zassert_equal(test_receive(TEST_SILENCE), -EAGAIN);
	zassert_equal(test_received.keepalives, 0U);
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
	const uint32_t channel = test_allocate_channel();

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		test_start_selection(channel);
		test_publish_outcome(cases[index].outcome);
		zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
		test_assert_cbor_status(channel, cases[index].status);
		test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	}
}

ZTEST(security_key_module, test_selection_while_another_confirmation_is_pending_is_busy)
{
	const uint32_t channel = test_allocate_channel();
	struct security_key_state_message state;

	test_publish_application_state(true);
	k_sleep(K_MSEC(10));

	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_selection,
		  sizeof(test_selection));

	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	test_assert_cbor_status(channel, SECURITY_KEY_CTAP_STATUS_CHANNEL_BUSY);
	zassert_equal(test_received.keepalives, 0U);
	zassert_ok(zbus_chan_read(&security_key_state_channel, &state, K_MSEC(100)));
	zassert_equal(state.confirmation_request, APPLICATION_CONFIRMATION_REQUEST_NONE);
}

ZTEST(security_key_module, test_outcome_of_another_requester_is_ignored)
{
	const uint32_t channel = test_allocate_channel();
	const struct application_event_message other = {
		.type = APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
	};

	test_start_selection(channel);
	zassert_ok(zbus_chan_pub(&application_event_channel, &other, K_MSEC(100)));
	k_sleep(TEST_SILENCE);

	/* Still waiting: the response is the one of the outcome of the security key. */
	test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);
	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	test_assert_cbor_status(channel, SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED);
}

ZTEST(security_key_module, test_cancel_of_the_host_ends_the_wait)
{
	const uint32_t channel = test_allocate_channel();

	test_start_selection(channel);

	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_CANCEL, NULL, 0U);

	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	test_assert_cbor_status(channel, SECURITY_KEY_CTAP_STATUS_KEEPALIVE_CANCEL);
	test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
}

ZTEST(security_key_module, test_request_of_another_channel_during_the_wait_is_busy)
{
	const uint32_t channel = test_allocate_channel();
	const uint32_t other = test_allocate_channel();

	test_start_selection(channel);

	test_send(other, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 4U);

	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	test_assert_error(other, SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY);

	/* A host asking for a channel is still answered. */
	(void)test_allocate_channel();
}

ZTEST(security_key_module, test_init_on_the_waiting_channel_withdraws_the_request)
{
	const uint32_t channel = test_allocate_channel();
	static const uint8_t nonce[SECURITY_KEY_CTAPHID_NONCE_SIZE] = {1};

	test_start_selection(channel);

	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_INIT, nonce, sizeof(nonce));

	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_INIT);
	zassert_equal(sys_get_be32(&test_received.data[8]), channel, "same channel kept");
	test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

	/* No late response, even with an outcome. */
	test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_equal(test_receive(TEST_SILENCE), -EAGAIN);

	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 4U);
	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_PING);
}

ZTEST(security_key_module, test_unconfigured_interface_withdraws_the_request)
{
	const uint32_t channel = test_allocate_channel();

	test_start_selection(channel);

	fake_security_key_hid_set_ready(false);
	test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

	fake_security_key_hid_reset();
	fake_security_key_hid_set_ready(true);
	k_sleep(K_MSEC(20));
	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 4U);
	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_PING);
}

ZTEST(security_key_module, test_request_whose_packets_stop_times_out)
{
	const uint32_t channel = test_allocate_channel();
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];

	/* The initialization packet of 100 bytes, without its continuation packet. */
	zassert_ok(security_key_ctaphid_write_report(channel, SECURITY_KEY_CTAPHID_COMMAND_PING,
						     test_sent, 100U, 0U, report));
	fake_security_key_hid_host_send(report);

	zassert_equal(test_receive(K_MSEC(CONFIG_TESSERA_SECURITY_KEY_PACKET_TIMEOUT_MS / 2)),
		      -EAGAIN);
	zassert_ok(test_receive(K_MSEC(CONFIG_TESSERA_SECURITY_KEY_PACKET_TIMEOUT_MS)));
	test_assert_error(channel, SECURITY_KEY_CTAPHID_ERROR_MESSAGE_TIMEOUT);
}

ZTEST(security_key_module, test_report_not_sent_in_time_drops_the_response)
{
	const uint32_t channel = test_allocate_channel();
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];

	fake_security_key_hid_hold(true);
	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 200U);

	/* Only the first report leaves the module while the bus does not take it. */
	zassert_ok(fake_security_key_hid_host_take(report, TEST_RESPONSE_TIMEOUT));
	k_sleep(K_MSEC(CONFIG_TESSERA_SECURITY_KEY_REPORT_TIMEOUT_MS + 50));
	fake_security_key_hid_hold(false);
	zassert_equal(fake_security_key_hid_release_held(), 1U);

	/* The rest of the response is dropped, and the next request is answered. */
	zassert_equal(test_receive(TEST_SILENCE), -EAGAIN);
	test_send(channel, SECURITY_KEY_CTAPHID_COMMAND_PING, test_sent, 4U);
	zassert_ok(test_receive(TEST_RESPONSE_TIMEOUT));
	zassert_equal(test_received.command, SECURITY_KEY_CTAPHID_COMMAND_PING);
	zassert_equal(test_received.length, 4U);
}
