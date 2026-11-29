/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the USB transport: the CCID protocol of the token interface. The receiver puts
 * the command messages together from the packets of the bulk OUT endpoint, and the slot decides
 * the response to each command.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/token.h>

#include "usb_transport_ccid_protocol.h"

/* Sequence number of the commands of the tests. */
#define TEST_SEQUENCE 0x5AU

/* Room for the longest message and more, for the messages longer than the receiver takes. */
#define TEST_MESSAGE_SIZE 512U

/* Buffer of the receiver. */
static uint8_t test_buffer[USB_TRANSPORT_CCID_COMMAND_SIZE_MAX];

/* Receiver under test. */
static struct usb_transport_ccid_receiver test_receiver;

/* Command message of a test. */
static uint8_t test_message[TEST_MESSAGE_SIZE];

/* Response of a test. */
static uint8_t test_response[USB_TRANSPORT_CCID_RESPONSE_SIZE_MAX];

/**
 * @brief Write a command message into test_message.
 *
 * @param type   Message type.
 * @param slot   Slot.
 * @param length Length of the data, written as dwLength; the data is a counting pattern.
 *
 * @return Length of the message.
 */
static size_t test_write_command(uint8_t type, uint8_t slot, size_t length)
{
	(void)memset(test_message, 0, sizeof(test_message));
	test_message[USB_TRANSPORT_CCID_OFFSET_TYPE] = type;
	sys_put_le32((uint32_t)length, &test_message[USB_TRANSPORT_CCID_OFFSET_LENGTH]);
	test_message[USB_TRANSPORT_CCID_OFFSET_SLOT] = slot;
	test_message[USB_TRANSPORT_CCID_OFFSET_SEQUENCE] = TEST_SEQUENCE;
	for (size_t index = 0U;
	     (index < length) && (USB_TRANSPORT_CCID_HEADER_SIZE + index < sizeof(test_message));
	     index++) {
		test_message[USB_TRANSPORT_CCID_HEADER_SIZE + index] = (uint8_t)(index + 1U);
	}

	return USB_TRANSPORT_CCID_HEADER_SIZE + length;
}

/**
 * @brief Give a message to the receiver in packets, as the host sends it.
 *
 * @param length Number of bytes of test_message to send.
 *
 * @return Outcome of the last packet.
 */
static enum usb_transport_ccid_receive_result test_receive(size_t length)
{
	enum usb_transport_ccid_receive_result result = USB_TRANSPORT_CCID_RECEIVE_IGNORED;

	for (size_t offset = 0U; offset < length; offset += USB_TRANSPORT_CCID_BULK_PACKET_SIZE) {
		const size_t packet = MIN(length - offset, USB_TRANSPORT_CCID_BULK_PACKET_SIZE);

		result = usb_transport_ccid_receiver_add(&test_receiver, &test_message[offset],
							 packet);
		if (offset + packet < length) {
			zassert_equal(result, USB_TRANSPORT_CCID_RECEIVE_MORE,
				      "ended at offset %zu", offset);
		}
	}

	return result;
}

/**
 * @brief Check the header of the response.
 *
 * @param type   Expected message type.
 * @param status Expected bStatus.
 * @param error  Expected bError.
 * @param length Expected length of the data.
 */
static void test_assert_response(uint8_t type, uint8_t status, uint8_t error, size_t length)
{
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_TYPE], type, "type 0x%02x",
		      test_response[USB_TRANSPORT_CCID_OFFSET_TYPE]);
	zassert_equal(usb_transport_ccid_data_length(test_response), length);
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_SLOT],
		      test_message[USB_TRANSPORT_CCID_OFFSET_SLOT]);
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_SEQUENCE], TEST_SEQUENCE);
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_STATUS], status, "status 0x%02x",
		      test_response[USB_TRANSPORT_CCID_OFFSET_STATUS]);
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_ERROR], error, "error 0x%02x",
		      test_response[USB_TRANSPORT_CCID_OFFSET_ERROR]);
}

/**
 * @brief Handle a command that the reader answers itself, and check that it does.
 *
 * @param slot Slot.
 *
 * @return Length of the response.
 */
static size_t test_answer(struct usb_transport_ccid_slot *slot)
{
	size_t length = 0U;

	zassert_equal(usb_transport_ccid_slot_handle(slot, test_message, test_response, &length),
		      USB_TRANSPORT_CCID_ACTION_ANSWER);
	zassert_equal(length, USB_TRANSPORT_CCID_HEADER_SIZE +
				      usb_transport_ccid_data_length(test_response));

	return length;
}

/**
 * @brief Handle a command that needs the token, and check the operation.
 *
 * @param slot   Slot.
 * @param action Expected operation.
 */
static void test_assert_action(struct usb_transport_ccid_slot *slot,
			       enum usb_transport_ccid_action action)
{
	size_t length = 1U;

	zassert_equal(usb_transport_ccid_slot_handle(slot, test_message, test_response, &length),
		      action);
	zassert_equal(length, 0U);
}

/**
 * @brief Before each test: an empty receiver, a cleared message and response.
 *
 * @param fixture Unused.
 */
static void ccid_protocol_before(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)memset(test_buffer, 0, sizeof(test_buffer));
	(void)memset(test_response, 0, sizeof(test_response));
	usb_transport_ccid_receiver_init(&test_receiver, test_buffer, sizeof(test_buffer));
}

ZTEST_SUITE(usb_transport_ccid_protocol, NULL, NULL, ccid_protocol_before, NULL, NULL);

ZTEST(usb_transport_ccid_protocol, test_message_of_one_packet_is_complete)
{
	const size_t length =
		test_write_command(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, 0U, 0U);

	zassert_equal(test_receive(length), USB_TRANSPORT_CCID_RECEIVE_COMPLETE);
	zassert_mem_equal(test_buffer, test_message, length);
}

ZTEST(usb_transport_ccid_protocol, test_message_of_whole_packets_ends_with_its_length)
{
	const size_t length = test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U,
						 (2U * USB_TRANSPORT_CCID_BULK_PACKET_SIZE) -
							 USB_TRANSPORT_CCID_HEADER_SIZE);

	zassert_equal(test_receive(length), USB_TRANSPORT_CCID_RECEIVE_COMPLETE);
	zassert_mem_equal(test_buffer, test_message, length);

	/* A zero-length packet after it is ignored. */
	zassert_equal(usb_transport_ccid_receiver_add(&test_receiver, test_message, 0U),
		      USB_TRANSPORT_CCID_RECEIVE_IGNORED);
}

ZTEST(usb_transport_ccid_protocol, test_longest_message_is_complete)
{
	const size_t length = test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U,
						 TOKEN_COMMAND_SIZE_MAX);

	zassert_equal(length, sizeof(test_buffer));
	zassert_equal(test_receive(length), USB_TRANSPORT_CCID_RECEIVE_COMPLETE);
	zassert_mem_equal(test_buffer, test_message, length);
}

ZTEST(usb_transport_ccid_protocol, test_packet_shorter_than_a_header_is_ignored)
{
	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, 0U, 0U);

	zassert_equal(usb_transport_ccid_receiver_add(&test_receiver, test_message,
						      USB_TRANSPORT_CCID_HEADER_SIZE - 1U),
		      USB_TRANSPORT_CCID_RECEIVE_IGNORED);

	/* The next packet starts a message. */
	zassert_equal(test_receive(USB_TRANSPORT_CCID_HEADER_SIZE),
		      USB_TRANSPORT_CCID_RECEIVE_COMPLETE);
}

ZTEST(usb_transport_ccid_protocol, test_message_longer_than_the_buffer_is_drained)
{
	const size_t length = test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U,
						 TOKEN_COMMAND_SIZE_MAX + 1U);

	zassert_equal(test_receive(length), USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH);
	/* The header stays, for the error response. */
	zassert_mem_equal(test_buffer, test_message, USB_TRANSPORT_CCID_HEADER_SIZE);

	/* The next message is read from its start. */
	zassert_equal(test_receive(test_write_command(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS,
						      0U, 0U)),
		      USB_TRANSPORT_CCID_RECEIVE_COMPLETE);
}

ZTEST(usb_transport_ccid_protocol, test_whole_packets_of_a_long_message_are_drained)
{
	/* Announced longer than the buffer, sent in whole packets until its end. */
	const size_t length = test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U,
						 (6U * USB_TRANSPORT_CCID_BULK_PACKET_SIZE) -
							 USB_TRANSPORT_CCID_HEADER_SIZE);

	zassert_equal(test_receive(length), USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH);
}

ZTEST(usb_transport_ccid_protocol, test_endless_message_is_drained_to_a_short_packet)
{
	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 0U);
	sys_put_le32(UINT32_MAX, &test_message[USB_TRANSPORT_CCID_OFFSET_LENGTH]);

	for (unsigned int packet = 0U; packet < 10U; packet++) {
		zassert_equal(usb_transport_ccid_receiver_add(&test_receiver, test_message,
							      USB_TRANSPORT_CCID_BULK_PACKET_SIZE),
			      USB_TRANSPORT_CCID_RECEIVE_MORE);
	}
	zassert_equal(usb_transport_ccid_receiver_add(&test_receiver, test_message, 1U),
		      USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH);
}

ZTEST(usb_transport_ccid_protocol, test_message_cut_short_has_a_bad_length)
{
	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 100U);

	zassert_equal(test_receive(USB_TRANSPORT_CCID_HEADER_SIZE + 30U),
		      USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH);
}

ZTEST(usb_transport_ccid_protocol, test_message_with_more_data_has_a_bad_length)
{
	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 5U);

	zassert_equal(test_receive(USB_TRANSPORT_CCID_HEADER_SIZE + 20U),
		      USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH);
}

ZTEST(usb_transport_ccid_protocol, test_reset_forgets_the_message)
{
	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 100U);
	zassert_equal(usb_transport_ccid_receiver_add(&test_receiver, test_message,
						      USB_TRANSPORT_CCID_BULK_PACKET_SIZE),
		      USB_TRANSPORT_CCID_RECEIVE_MORE);

	usb_transport_ccid_receiver_reset(&test_receiver);

	zassert_equal(test_receive(test_write_command(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS,
						      0U, 0U)),
		      USB_TRANSPORT_CCID_RECEIVE_COMPLETE);
}

ZTEST(usb_transport_ccid_protocol, test_icc_status_follows_presence_and_power)
{
	struct usb_transport_ccid_slot slot = {.present = false, .powered = false};

	zassert_equal(usb_transport_ccid_slot_icc_status(&slot), USB_TRANSPORT_CCID_ICC_ABSENT);
	slot.present = true;
	zassert_equal(usb_transport_ccid_slot_icc_status(&slot), USB_TRANSPORT_CCID_ICC_INACTIVE);
	slot.powered = true;
	zassert_equal(usb_transport_ccid_slot_icc_status(&slot), USB_TRANSPORT_CCID_ICC_ACTIVE);
}

ZTEST(usb_transport_ccid_protocol, test_card_that_leaves_is_no_longer_powered)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	zassert_false(usb_transport_ccid_slot_set_present(&slot, true));
	zassert_true(slot.powered);
	zassert_true(usb_transport_ccid_slot_set_present(&slot, false));
	zassert_false(slot.present);
	zassert_false(slot.powered);
	zassert_true(usb_transport_ccid_slot_set_present(&slot, true));
	zassert_false(slot.powered);
}

ZTEST(usb_transport_ccid_protocol, test_slot_status_tells_the_status_of_the_card)
{
	static const struct {
		bool present;
		bool powered;
		uint8_t status;
	} cases[] = {
		{false, false, USB_TRANSPORT_CCID_ICC_ABSENT},
		{true, false, USB_TRANSPORT_CCID_ICC_INACTIVE},
		{true, true, USB_TRANSPORT_CCID_ICC_ACTIVE},
	};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, 0U, 0U);
	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		struct usb_transport_ccid_slot slot = {.present = cases[index].present,
						       .powered = cases[index].powered};

		(void)test_answer(&slot);
		test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS, cases[index].status,
				     0U, 0U);
	}
}

ZTEST(usb_transport_ccid_protocol, test_power_on_needs_a_card)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = false};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON, 0U, 0U);
	test_assert_action(&slot, USB_TRANSPORT_CCID_ACTION_POWER_ON);

	slot.present = false;
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_ABSENT | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_power_off_of_a_card_not_powered_is_answered_at_once)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_OFF, 0U, 0U);
	test_assert_action(&slot, USB_TRANSPORT_CCID_ACTION_POWER_OFF);

	slot.powered = false;
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_command_apdu_needs_a_powered_card)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 5U);
	test_assert_action(&slot, USB_TRANSPORT_CCID_ACTION_TRANSMIT);

	slot.powered = false;
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE, 0U);

	slot.present = false;
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_ABSENT | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_chained_command_apdu_is_refused)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 5U);
	sys_put_le16(0x0001U, &test_message[USB_TRANSPORT_CCID_OFFSET_LEVEL]);

	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_ACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_LEVEL, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_parameters_of_t1_need_a_card)
{
	static const uint8_t commands[] = {USB_TRANSPORT_CCID_COMMAND_GET_PARAMETERS,
					   USB_TRANSPORT_CCID_COMMAND_RESET_PARAMETERS};
	struct usb_transport_ccid_slot slot = {.present = true, .powered = false};

	for (size_t index = 0U; index < ARRAY_SIZE(commands); index++) {
		(void)test_write_command(commands[index], 0U, 0U);

		slot.present = true;
		(void)test_answer(&slot);
		test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
				     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U,
				     USB_TRANSPORT_CCID_PARAMETERS_T1_SIZE);
		zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_SPECIFIC],
			      USB_TRANSPORT_CCID_PROTOCOL_T1);
		/* bmWaitingIntegersT1 and bIFSC follow TB3 and TA3 of the ATR. */
		zassert_equal(test_response[USB_TRANSPORT_CCID_HEADER_SIZE + 3U], 0x45U);
		zassert_equal(test_response[USB_TRANSPORT_CCID_HEADER_SIZE + 5U], 0xFEU);

		slot.present = false;
		(void)test_answer(&slot);
		test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
				     USB_TRANSPORT_CCID_ICC_ABSENT |
					     USB_TRANSPORT_CCID_COMMAND_FAILED,
				     USB_TRANSPORT_CCID_ERROR_ICC_MUTE, 0U);
	}
}

ZTEST(usb_transport_ccid_protocol, test_set_parameters_takes_t1_only)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_SET_PARAMETERS, 0U,
				 USB_TRANSPORT_CCID_PARAMETERS_T1_SIZE);
	test_message[USB_TRANSPORT_CCID_OFFSET_PROTOCOL] = USB_TRANSPORT_CCID_PROTOCOL_T1;
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U, USB_TRANSPORT_CCID_PARAMETERS_T1_SIZE);

	/* The protocol data structure of T=1 has 7 bytes. */
	sys_put_le32(5U, &test_message[USB_TRANSPORT_CCID_OFFSET_LENGTH]);
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
			     USB_TRANSPORT_CCID_ICC_ACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_LENGTH, 0U);

	/* T=0. */
	test_message[USB_TRANSPORT_CCID_OFFSET_PROTOCOL] = 0U;
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
			     USB_TRANSPORT_CCID_ICC_ACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_PROTOCOL, 0U);

	slot.present = false;
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
			     USB_TRANSPORT_CCID_ICC_ABSENT | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_abort_is_answered_with_the_slot_status)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_ABORT, 0U, 0U);
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_unsupported_commands_get_their_response_type)
{
	static const uint8_t commands[][2] = {
		{USB_TRANSPORT_CCID_COMMAND_ESCAPE, USB_TRANSPORT_CCID_RESPONSE_ESCAPE},
		{USB_TRANSPORT_CCID_COMMAND_SECURE, USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK},
		{USB_TRANSPORT_CCID_COMMAND_ICC_CLOCK, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS},
		{USB_TRANSPORT_CCID_COMMAND_T0_APDU, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS},
		{USB_TRANSPORT_CCID_COMMAND_MECHANICAL, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS},
		{USB_TRANSPORT_CCID_COMMAND_SET_DATA_RATE, USB_TRANSPORT_CCID_RESPONSE_DATA_RATE},
		{0x00U, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS},
	};
	struct usb_transport_ccid_slot slot = {.present = true, .powered = false};

	for (size_t index = 0U; index < ARRAY_SIZE(commands); index++) {
		(void)test_write_command(commands[index][0], 0U, 0U);
		(void)test_answer(&slot);
		test_assert_response(commands[index][1],
				     USB_TRANSPORT_CCID_ICC_INACTIVE |
					     USB_TRANSPORT_CCID_COMMAND_FAILED,
				     USB_TRANSPORT_CCID_ERROR_NOT_SUPPORTED, 0U);
	}
}

ZTEST(usb_transport_ccid_protocol, test_command_to_another_slot_is_refused)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 1U, 5U);
	(void)test_answer(&slot);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_ABSENT | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_SLOT, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_message_of_a_bad_length_is_refused)
{
	const struct usb_transport_ccid_slot slot = {.present = true, .powered = false};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_GET_PARAMETERS, 0U, 0U);
	zassert_equal(usb_transport_ccid_slot_reject_length(&slot, test_message, test_response),
		      USB_TRANSPORT_CCID_HEADER_SIZE);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_LENGTH, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_power_on_by_the_token_activates_the_card)
{
	static const uint8_t answer_to_reset[] = {0x3B, 0x80, 0x80, 0x01, 0x01};
	struct usb_transport_ccid_slot slot = {.present = true, .powered = false};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON, 0U, 0U);
	zassert_equal(usb_transport_ccid_slot_finish(&slot, test_message, 0, answer_to_reset,
						     sizeof(answer_to_reset), test_response),
		      USB_TRANSPORT_CCID_HEADER_SIZE + sizeof(answer_to_reset));
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U, sizeof(answer_to_reset));
	zassert_mem_equal(&test_response[USB_TRANSPORT_CCID_HEADER_SIZE], answer_to_reset,
			  sizeof(answer_to_reset));
	zassert_true(slot.powered);

	zassert_equal(
		usb_transport_ccid_slot_finish(&slot, test_message, -EIO, NULL, 0U, test_response),
		USB_TRANSPORT_CCID_HEADER_SIZE);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE, 0U);
	zassert_false(slot.powered);
}

ZTEST(usb_transport_ccid_protocol, test_power_off_by_the_token_deactivates_the_card)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_OFF, 0U, 0U);
	(void)usb_transport_ccid_slot_finish(&slot, test_message, -EIO, NULL, 0U, test_response);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U, 0U);
	zassert_false(slot.powered);
}

ZTEST(usb_transport_ccid_protocol, test_answer_of_the_token_is_a_data_block)
{
	static uint8_t answer[TOKEN_ANSWER_SIZE_MAX + 4U];
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	for (size_t index = 0U; index < sizeof(answer); index++) {
		answer[index] = (uint8_t)(index + 3U);
	}

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 5U);
	zassert_equal(
		usb_transport_ccid_slot_finish(&slot, test_message, 0, answer, 2U, test_response),
		USB_TRANSPORT_CCID_HEADER_SIZE + 2U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U, 2U);
	zassert_mem_equal(&test_response[USB_TRANSPORT_CCID_HEADER_SIZE], answer, 2U);
	zassert_true(slot.powered);

	/* An answer longer than a response APDU is cut to its size. */
	zassert_equal(usb_transport_ccid_slot_finish(&slot, test_message, 0, answer, sizeof(answer),
						     test_response),
		      USB_TRANSPORT_CCID_RESPONSE_SIZE_MAX);
}

ZTEST(usb_transport_ccid_protocol, test_command_refused_by_the_token_ends_the_session)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 5U);
	(void)usb_transport_ccid_slot_finish(&slot, test_message, -EPERM, NULL, 0U, test_response);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE, 0U);
	zassert_false(slot.powered);
}

ZTEST(usb_transport_ccid_protocol, test_time_extension_is_an_empty_data_block)
{
	const struct usb_transport_ccid_slot slot = {.present = true, .powered = true};

	(void)test_write_command(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, 5U);
	zassert_equal(
		usb_transport_ccid_slot_write_time_extension(&slot, test_message, test_response),
		USB_TRANSPORT_CCID_HEADER_SIZE);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_ACTIVE |
				     USB_TRANSPORT_CCID_COMMAND_TIME_EXTENSION,
			     USB_TRANSPORT_CCID_TIME_EXTENSION_MULTIPLIER, 0U);
}

ZTEST(usb_transport_ccid_protocol, test_change_tells_the_presence_of_the_card)
{
	struct usb_transport_ccid_slot slot = {.present = true, .powered = false};
	uint8_t notification[USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE_SIZE];

	usb_transport_ccid_slot_write_change(&slot, notification);
	zassert_equal(notification[0], USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE);
	zassert_equal(notification[1],
		      USB_TRANSPORT_CCID_SLOT_CHANGED | USB_TRANSPORT_CCID_SLOT_PRESENT);

	slot.present = false;
	usb_transport_ccid_slot_write_change(&slot, notification);
	zassert_equal(notification[1], USB_TRANSPORT_CCID_SLOT_CHANGED);
}
