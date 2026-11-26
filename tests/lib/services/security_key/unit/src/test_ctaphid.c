/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: the CTAPHID framing of messages in HID reports
 * (CTAP 2.1, section 11.2).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "security_key_ctaphid.h"

/* Size of the buffer of the receiver in the tests. */
#define TEST_BUFFER_SIZE 1024U

/* Longest wait between two packets, in milliseconds. */
#define TEST_TIMEOUT_MS 500U

/* Channels of the tests. */
#define TEST_CHANNEL       0x01020304U
#define TEST_OTHER_CHANNEL 0x0A0B0C0DU

/* A command of the tests: PING. */
#define TEST_COMMAND ((uint8_t)SECURITY_KEY_CTAPHID_COMMAND_PING)

/* Buffer of the receiver. */
static uint8_t test_buffer[TEST_BUFFER_SIZE];

/* Receiver under test. */
static struct security_key_ctaphid_receiver test_receiver;

/* Message sent by the host in the tests. */
static uint8_t test_message[SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX];

/**
 * @brief Write the initialization packet of a request.
 *
 * @param channel Channel.
 * @param command Command, bit 7 set.
 * @param length Length written in the packet.
 * @param data First data bytes, up to 57. May be NULL.
 * @param size Number of data bytes.
 * @param[out] report Report.
 */
static void test_initialization(uint32_t channel, uint8_t command, uint16_t length,
				const uint8_t *data, size_t size, uint8_t *report)
{
	(void)memset(report, 0, SECURITY_KEY_CTAPHID_REPORT_SIZE);
	sys_put_be32(channel, &report[0]);
	report[4] = command;
	sys_put_be16(length, &report[5]);
	if (data != NULL) {
		(void)memcpy(&report[7], data, size);
	}
}

/**
 * @brief Write a continuation packet.
 *
 * @param channel Channel.
 * @param sequence Sequence number.
 * @param[out] report Report.
 */
static void test_continuation(uint32_t channel, uint8_t sequence, uint8_t *report)
{
	(void)memset(report, 0, SECURITY_KEY_CTAPHID_REPORT_SIZE);
	sys_put_be32(channel, &report[0]);
	report[4] = sequence;
}

/**
 * @brief Receive a report written by a test helper.
 *
 * @param report Report.
 * @param now_ms Time of the report.
 *
 * @return Result of the receiver.
 */
static struct security_key_ctaphid_result test_receive(const uint8_t *report, int64_t now_ms)
{
	return security_key_ctaphid_receive(&test_receiver, report, now_ms);
}

/**
 * @brief Send a message as the host does, with the transmitter of the module, and return the
 * result of its last report.
 *
 * @param channel Channel.
 * @param command Command.
 * @param length Length of test_message to send.
 * @param now_ms Time of the reports.
 *
 * @return Result of the last report.
 */
static struct security_key_ctaphid_result test_send(uint32_t channel, uint8_t command,
						    size_t length, int64_t now_ms)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result = {0};
	const size_t count = security_key_ctaphid_report_count(length);

	for (size_t index = 0U; index < count; index++) {
		zassert_ok(security_key_ctaphid_write_report(channel, command, test_message, length,
							     index, report));
		result = test_receive(report, now_ms);
		if (index + 1U < count) {
			zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE,
				      "report %zu: action %d", index, result.action);
		}
	}

	return result;
}

/**
 * @brief Check that a result asks to answer an error.
 *
 * @param result Result.
 * @param channel Expected channel.
 * @param error Expected error.
 */
static void test_assert_error(const struct security_key_ctaphid_result *result, uint32_t channel,
			      enum security_key_ctaphid_error error)
{
	zassert_equal(result->action, SECURITY_KEY_CTAPHID_ACTION_ERROR, "action %d",
		      result->action);
	zassert_equal(result->channel, channel, "channel 0x%08x", result->channel);
	zassert_equal(result->error, error, "error 0x%02x, expected 0x%02x", result->error, error);
}

/**
 * @brief Check that a result asks to run a request.
 *
 * @param result Result.
 * @param channel Expected channel.
 * @param length Expected length; the data must be the first bytes of test_message.
 */
static void test_assert_request(const struct security_key_ctaphid_result *result, uint32_t channel,
				size_t length)
{
	zassert_equal(result->action, SECURITY_KEY_CTAPHID_ACTION_REQUEST, "action %d",
		      result->action);
	zassert_equal(result->channel, channel, "channel 0x%08x", result->channel);
	zassert_equal(result->command, TEST_COMMAND);
	zassert_equal(result->length, length, "length %zu", result->length);
	zassert_mem_equal(test_buffer, test_message, length);
}

/**
 * @brief Before each test: a new receiver, and a message of distinct bytes.
 *
 * @param fixture Unused.
 */
static void ctaphid_before(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)memset(test_buffer, 0, sizeof(test_buffer));
	for (size_t index = 0U; index < sizeof(test_message); index++) {
		test_message[index] = (uint8_t)((index * 7U) + 1U);
	}
	security_key_ctaphid_receiver_init(&test_receiver, test_buffer, sizeof(test_buffer),
					   TEST_TIMEOUT_MS);
}

ZTEST_SUITE(security_key_ctaphid, NULL, NULL, ctaphid_before, NULL, NULL);

ZTEST(security_key_ctaphid, test_report_count_follows_the_packet_sizes)
{
	zassert_equal(security_key_ctaphid_report_count(0U), 1U);
	zassert_equal(security_key_ctaphid_report_count(57U), 1U);
	zassert_equal(security_key_ctaphid_report_count(58U), 2U);
	zassert_equal(security_key_ctaphid_report_count(116U), 2U);
	zassert_equal(security_key_ctaphid_report_count(117U), 3U);
	zassert_equal(security_key_ctaphid_report_count(SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX),
		      129U);
	zassert_equal(SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX, 7609U);
}

ZTEST(security_key_ctaphid, test_reports_of_a_message_have_the_packet_layout)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	static const uint8_t initialization_header[] = {0x01, 0x02, 0x03, 0x04, 0x90, 0x00, 0x46};
	static const uint8_t continuation_header[] = {0x01, 0x02, 0x03, 0x04, 0x00};

	/* 70 bytes: 57 in the initialization packet, 13 in one continuation packet. */
	zassert_ok(security_key_ctaphid_write_report(
		TEST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_message, 70U, 0U, report));
	zassert_mem_equal(report, initialization_header, sizeof(initialization_header));
	zassert_mem_equal(&report[7], test_message, 57U);

	zassert_ok(security_key_ctaphid_write_report(
		TEST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_message, 70U, 1U, report));
	zassert_mem_equal(report, continuation_header, sizeof(continuation_header));
	zassert_mem_equal(&report[5], &test_message[57], 13U);
	for (size_t index = 5U + 13U; index < sizeof(report); index++) {
		zassert_equal(report[index], 0U, "byte %zu not zero", index);
	}
}

ZTEST(security_key_ctaphid, test_message_without_data_is_one_report)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];

	zassert_ok(security_key_ctaphid_write_report(
		TEST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_KEEPALIVE, NULL, 0U, 0U, report));
	zassert_equal(report[4], SECURITY_KEY_CTAPHID_COMMAND_KEEPALIVE);
	zassert_equal(sys_get_be16(&report[5]), 0U);
}

ZTEST(security_key_ctaphid, test_report_out_of_range_is_refused)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];

	zassert_equal(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message,
							70U, 2U, report),
		      -EINVAL);
	zassert_equal(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message,
							SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX + 1U,
							0U, report),
		      -EINVAL);
	zassert_equal(
		security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, NULL, 1U, 0U, report),
		-EINVAL);
}

/** @verifies COM-04 */
ZTEST(security_key_ctaphid, test_messages_are_reassembled_from_their_reports)
{
	static const size_t lengths[] = {0U, 1U, 57U, 58U, 116U, 117U, 500U, TEST_BUFFER_SIZE};

	for (size_t index = 0U; index < ARRAY_SIZE(lengths); index++) {
		struct security_key_ctaphid_result result;

		(void)memset(test_buffer, 0, sizeof(test_buffer));
		result = test_send(TEST_CHANNEL, TEST_COMMAND, lengths[index], 0);

		test_assert_request(&result, TEST_CHANNEL, lengths[index]);
		security_key_ctaphid_receiver_finish(&test_receiver);
	}
}

ZTEST(security_key_ctaphid, test_request_longer_than_the_buffer_is_refused)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	test_initialization(TEST_CHANNEL, TEST_COMMAND, TEST_BUFFER_SIZE + 1U, NULL, 0U, report);
	result = test_receive(report, 0);

	test_assert_error(&result, TEST_CHANNEL, SECURITY_KEY_CTAPHID_ERROR_INVALID_LENGTH);
	zassert_false(security_key_ctaphid_receiver_assembling(&test_receiver, NULL));
}

ZTEST(security_key_ctaphid, test_receiver_buffer_is_at_most_the_longest_message)
{
	static uint8_t large[SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX + 100U];

	security_key_ctaphid_receiver_init(&test_receiver, large, sizeof(large), TEST_TIMEOUT_MS);

	zassert_equal(test_receiver.size, SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX);
}

ZTEST(security_key_ctaphid, test_init_on_the_broadcast_channel_gives_its_nonce)
{
	static const uint8_t nonce[] = {1, 2, 3, 4, 5, 6, 7, 8};
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	test_initialization(SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL,
			    SECURITY_KEY_CTAPHID_COMMAND_INIT, sizeof(nonce), nonce, sizeof(nonce),
			    report);
	result = test_receive(report, 0);

	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_INIT);
	zassert_equal(result.channel, SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL);
	zassert_mem_equal(result.nonce, nonce, sizeof(nonce));
	zassert_false(result.aborts_request);
}

ZTEST(security_key_ctaphid, test_init_with_a_wrong_length_or_channel_is_refused)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	test_initialization(SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL,
			    SECURITY_KEY_CTAPHID_COMMAND_INIT, 7U, NULL, 0U, report);
	result = test_receive(report, 0);
	test_assert_error(&result, SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL,
			  SECURITY_KEY_CTAPHID_ERROR_INVALID_LENGTH);

	test_initialization(SECURITY_KEY_CTAPHID_RESERVED_CHANNEL,
			    SECURITY_KEY_CTAPHID_COMMAND_INIT, 8U, NULL, 0U, report);
	result = test_receive(report, 0);
	test_assert_error(&result, SECURITY_KEY_CTAPHID_RESERVED_CHANNEL,
			  SECURITY_KEY_CTAPHID_ERROR_INVALID_CHANNEL);
}

ZTEST(security_key_ctaphid, test_init_on_the_busy_channel_aborts_its_request)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	result = test_send(TEST_CHANNEL, TEST_COMMAND, 10U, 0);
	test_assert_request(&result, TEST_CHANNEL, 10U);

	test_initialization(TEST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_INIT, 8U, NULL, 0U, report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_INIT);
	zassert_equal(result.channel, TEST_CHANNEL);
	zassert_true(result.aborts_request);

	/* No longer busy: a new request runs. */
	result = test_send(TEST_CHANNEL, TEST_COMMAND, 20U, 0);
	test_assert_request(&result, TEST_CHANNEL, 20U);
}

ZTEST(security_key_ctaphid, test_init_on_another_channel_leaves_the_request)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	result = test_send(TEST_CHANNEL, TEST_COMMAND, 10U, 0);

	test_initialization(SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL,
			    SECURITY_KEY_CTAPHID_COMMAND_INIT, 8U, NULL, 0U, report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_INIT);
	zassert_false(result.aborts_request);

	/* Still busy with the request. */
	test_initialization(TEST_OTHER_CHANNEL, TEST_COMMAND, 1U, test_message, 1U, report);
	result = test_receive(report, 0);
	test_assert_error(&result, TEST_OTHER_CHANNEL, SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY);
}

ZTEST(security_key_ctaphid, test_init_on_the_reassembled_channel_drops_the_request)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	test_initialization(TEST_CHANNEL, TEST_COMMAND, 100U, test_message, 57U, report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);

	test_initialization(TEST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_INIT, 8U, NULL, 0U, report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_INIT);
	zassert_false(result.aborts_request, "no request was run");
	zassert_false(security_key_ctaphid_receiver_assembling(&test_receiver, NULL));

	/* The rest of the dropped request is ignored. */
	test_continuation(TEST_CHANNEL, 0U, report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);
}

ZTEST(security_key_ctaphid, test_request_on_the_broadcast_or_reserved_channel_is_refused)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	test_initialization(SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL, TEST_COMMAND, 0U, NULL, 0U,
			    report);
	result = test_receive(report, 0);
	test_assert_error(&result, SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL,
			  SECURITY_KEY_CTAPHID_ERROR_INVALID_CHANNEL);

	test_initialization(SECURITY_KEY_CTAPHID_RESERVED_CHANNEL, TEST_COMMAND, 0U, NULL, 0U,
			    report);
	result = test_receive(report, 0);
	test_assert_error(&result, SECURITY_KEY_CTAPHID_RESERVED_CHANNEL,
			  SECURITY_KEY_CTAPHID_ERROR_INVALID_CHANNEL);
}

ZTEST(security_key_ctaphid, test_request_while_one_runs_is_busy_until_it_finishes)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	result = test_send(TEST_CHANNEL, TEST_COMMAND, 10U, 0);
	test_assert_request(&result, TEST_CHANNEL, 10U);

	test_initialization(TEST_OTHER_CHANNEL, TEST_COMMAND, 1U, test_message, 1U, report);
	result = test_receive(report, 0);
	test_assert_error(&result, TEST_OTHER_CHANNEL, SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY);

	/* Its own channel too: one request at a time. */
	test_initialization(TEST_CHANNEL, TEST_COMMAND, 1U, test_message, 1U, report);
	result = test_receive(report, 0);
	test_assert_error(&result, TEST_CHANNEL, SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY);

	security_key_ctaphid_receiver_finish(&test_receiver);
	result = test_send(TEST_OTHER_CHANNEL, TEST_COMMAND, 3U, 0);
	test_assert_request(&result, TEST_OTHER_CHANNEL, 3U);
}

ZTEST(security_key_ctaphid, test_request_of_another_channel_during_a_reassembly_is_busy)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 100U,
						     0U, report));
	(void)test_receive(report, 0);

	test_initialization(TEST_OTHER_CHANNEL, TEST_COMMAND, 1U, test_message, 1U, report);
	result = test_receive(report, 0);
	test_assert_error(&result, TEST_OTHER_CHANNEL, SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY);

	/* The reassembly goes on. */
	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 100U,
						     1U, report));
	result = test_receive(report, 0);
	test_assert_request(&result, TEST_CHANNEL, 100U);
}

ZTEST(security_key_ctaphid, test_new_request_during_its_own_reassembly_is_a_sequence_error)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 100U,
						     0U, report));
	(void)test_receive(report, 0);

	result = test_receive(report, 0);

	test_assert_error(&result, TEST_CHANNEL, SECURITY_KEY_CTAPHID_ERROR_INVALID_SEQUENCE);
	zassert_false(security_key_ctaphid_receiver_assembling(&test_receiver, NULL));
}

ZTEST(security_key_ctaphid, test_continuation_out_of_sequence_drops_the_request)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 200U,
						     0U, report));
	(void)test_receive(report, 0);
	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 200U,
						     2U, report));

	result = test_receive(report, 0);

	test_assert_error(&result, TEST_CHANNEL, SECURITY_KEY_CTAPHID_ERROR_INVALID_SEQUENCE);
	zassert_false(security_key_ctaphid_receiver_assembling(&test_receiver, NULL));
}

ZTEST(security_key_ctaphid, test_spurious_continuations_are_ignored)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	/* Without a request. */
	test_continuation(TEST_CHANNEL, 0U, report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);

	/* Of another channel, during a reassembly that then completes. */
	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 100U,
						     0U, report));
	(void)test_receive(report, 0);
	test_continuation(TEST_OTHER_CHANNEL, 0U, report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);
	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 100U,
						     1U, report));
	result = test_receive(report, 0);
	test_assert_request(&result, TEST_CHANNEL, 100U);
}

ZTEST(security_key_ctaphid, test_cancel_concerns_only_the_request_of_its_channel)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	/* Nothing to cancel: no response. */
	test_initialization(TEST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_CANCEL, 0U, NULL, 0U,
			    report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);

	result = test_send(TEST_CHANNEL, TEST_COMMAND, 10U, 0);

	/* Another channel: ignored, and not busy either. */
	test_initialization(TEST_OTHER_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_CANCEL, 0U, NULL, 0U,
			    report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);

	test_initialization(TEST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_CANCEL, 0U, NULL, 0U,
			    report);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_CANCEL);
	zassert_equal(result.channel, TEST_CHANNEL);

	/* After the request ended, its channel has nothing to cancel. */
	security_key_ctaphid_receiver_finish(&test_receiver);
	result = test_receive(report, 0);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);
}

ZTEST(security_key_ctaphid, test_cancel_during_a_reassembly_drops_the_request)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;

	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 100U,
						     0U, report));
	(void)test_receive(report, 0);

	test_initialization(TEST_CHANNEL, SECURITY_KEY_CTAPHID_COMMAND_CANCEL, 0U, NULL, 0U,
			    report);
	result = test_receive(report, 0);

	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);
	zassert_false(security_key_ctaphid_receiver_assembling(&test_receiver, NULL));
}

ZTEST(security_key_ctaphid, test_reassembly_times_out_between_two_packets)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	struct security_key_ctaphid_result result;
	int64_t deadline_ms = 0;

	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 200U,
						     0U, report));
	(void)test_receive(report, 1000);
	zassert_true(security_key_ctaphid_receiver_assembling(&test_receiver, NULL));
	zassert_true(security_key_ctaphid_receiver_assembling(&test_receiver, &deadline_ms));
	zassert_equal(deadline_ms, 1000 + TEST_TIMEOUT_MS);

	/* Each packet restarts the wait. */
	zassert_ok(security_key_ctaphid_write_report(TEST_CHANNEL, TEST_COMMAND, test_message, 200U,
						     1U, report));
	(void)test_receive(report, 1400);
	result = security_key_ctaphid_check_timeout(&test_receiver, 1000 + TEST_TIMEOUT_MS);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);
	result = security_key_ctaphid_check_timeout(&test_receiver, 1400 + TEST_TIMEOUT_MS - 1);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE);

	result = security_key_ctaphid_check_timeout(&test_receiver, 1400 + TEST_TIMEOUT_MS);

	test_assert_error(&result, TEST_CHANNEL, SECURITY_KEY_CTAPHID_ERROR_MESSAGE_TIMEOUT);
	zassert_false(security_key_ctaphid_receiver_assembling(&test_receiver, NULL));
	result = security_key_ctaphid_check_timeout(&test_receiver, 5000);
	zassert_equal(result.action, SECURITY_KEY_CTAPHID_ACTION_NONE, "timed out once only");
}

ZTEST(security_key_ctaphid, test_reset_drops_every_request)
{
	struct security_key_ctaphid_result result;

	result = test_send(TEST_CHANNEL, TEST_COMMAND, 10U, 0);
	test_assert_request(&result, TEST_CHANNEL, 10U);

	security_key_ctaphid_receiver_reset(&test_receiver);

	result = test_send(TEST_OTHER_CHANNEL, TEST_COMMAND, 10U, 0);
	test_assert_request(&result, TEST_OTHER_CHANNEL, 10U);
}

ZTEST(security_key_ctaphid, test_init_response_has_the_layout_of_the_specification)
{
	static const uint8_t nonce[] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7};
	static const uint8_t version[] = {1, 2, 3};
	static const uint8_t expected[] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0x01,
					   0x02, 0x03, 0x04, 0x02, 0x01, 0x02, 0x03, 0x0C};
	uint8_t response[SECURITY_KEY_CTAPHID_INIT_RESPONSE_SIZE];

	security_key_ctaphid_write_init_response(nonce, TEST_CHANNEL, version,
						 SECURITY_KEY_CTAPHID_CAPABILITY_CBOR |
							 SECURITY_KEY_CTAPHID_CAPABILITY_NO_MSG,
						 response);

	zassert_mem_equal(response, expected, sizeof(expected));
}

ZTEST(security_key_ctaphid, test_channels_skip_the_reserved_and_broadcast_values)
{
	zassert_equal(security_key_ctaphid_next_channel(SECURITY_KEY_CTAPHID_RESERVED_CHANNEL), 1U);
	zassert_equal(security_key_ctaphid_next_channel(41U), 42U);
	zassert_equal(security_key_ctaphid_next_channel(0xFFFFFFFEU), 1U);
	zassert_equal(security_key_ctaphid_next_channel(SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL),
		      1U);
}
