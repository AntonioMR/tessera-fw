/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the CTAPHID framing of messages in HID reports.
 *
 * See security_key_ctaphid.h.
 *
 * Reference: CTAP 2.1, section 11.2 (USB Human Interface Device): 11.2.4 (message and packet
 * structure), 11.2.9 (commands), 11.2.10 (concurrency and channels).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include "security_key_ctaphid.h"

/** Offset of the channel in a packet. */
#define SECURITY_KEY_CTAPHID_CHANNEL_OFFSET 0U

/** Offset of the command or the sequence number in a packet. */
#define SECURITY_KEY_CTAPHID_COMMAND_OFFSET 4U

/** Offset of the length in an initialization packet. */
#define SECURITY_KEY_CTAPHID_LENGTH_OFFSET 5U

/** Offset of the data in an initialization packet. */
#define SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_OFFSET 7U

/** Offset of the data in a continuation packet. */
#define SECURITY_KEY_CTAPHID_CONTINUATION_DATA_OFFSET 5U

/** Bit 7 of byte 4: set in an initialization packet, clear in a continuation packet. */
#define SECURITY_KEY_CTAPHID_INITIALIZATION_BIT 0x80U

/** Offset of the channel in the response of INIT. */
#define SECURITY_KEY_CTAPHID_INIT_RESPONSE_CHANNEL_OFFSET 8U

/** Offset of the protocol version in the response of INIT. */
#define SECURITY_KEY_CTAPHID_INIT_RESPONSE_PROTOCOL_OFFSET 12U

/** Offset of the device version in the response of INIT: major, minor, build. */
#define SECURITY_KEY_CTAPHID_INIT_RESPONSE_VERSION_OFFSET 13U

/** Offset of the capabilities in the response of INIT. */
#define SECURITY_KEY_CTAPHID_INIT_RESPONSE_CAPABILITIES_OFFSET 16U

BUILD_ASSERT(SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_OFFSET +
			     SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE ==
		     SECURITY_KEY_CTAPHID_REPORT_SIZE,
	     "Initialization packet layout");
BUILD_ASSERT(SECURITY_KEY_CTAPHID_CONTINUATION_DATA_OFFSET +
			     SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE ==
		     SECURITY_KEY_CTAPHID_REPORT_SIZE,
	     "Continuation packet layout");

/**
 * @brief A result that asks for nothing.
 *
 * @return The result.
 */
static struct security_key_ctaphid_result security_key_ctaphid_none(void)
{
	const struct security_key_ctaphid_result result = {
		.action = SECURITY_KEY_CTAPHID_ACTION_NONE,
	};

	return result;
}

/**
 * @brief A result that asks to answer an error.
 *
 * @param channel Channel to answer.
 * @param error Error.
 *
 * @return The result.
 */
static struct security_key_ctaphid_result
security_key_ctaphid_error(uint32_t channel, enum security_key_ctaphid_error error)
{
	const struct security_key_ctaphid_result result = {
		.action = SECURITY_KEY_CTAPHID_ACTION_ERROR,
		.channel = channel,
		.error = error,
	};

	return result;
}

/**
 * @brief Drop the request being reassembled, if any.
 *
 * @param receiver Receiver.
 */
static void security_key_ctaphid_drop_assembly(struct security_key_ctaphid_receiver *receiver)
{
	receiver->assembling = false;
	receiver->length = 0U;
	receiver->received = 0U;
	receiver->next_sequence = 0U;
}

/**
 * @brief The request is complete: the receiver is busy with it until it is finished.
 *
 * @param receiver Receiver.
 *
 * @return A result that asks to run the request.
 */
static struct security_key_ctaphid_result
security_key_ctaphid_complete(struct security_key_ctaphid_receiver *receiver)
{
	const struct security_key_ctaphid_result result = {
		.action = SECURITY_KEY_CTAPHID_ACTION_REQUEST,
		.channel = receiver->channel,
		.command = receiver->command,
		.length = receiver->length,
	};

	receiver->assembling = false;
	receiver->busy = true;

	return result;
}

/**
 * @brief Handle INIT: allocation of a channel on the broadcast channel, or resynchronisation of a
 * channel, which aborts its request in progress.
 *
 * @param receiver Receiver.
 * @param channel Channel of the packet.
 * @param length Length of the message.
 * @param report Report.
 *
 * @return The result.
 */
static struct security_key_ctaphid_result
security_key_ctaphid_receive_init(struct security_key_ctaphid_receiver *receiver, uint32_t channel,
				  size_t length, const uint8_t *report)
{
	struct security_key_ctaphid_result result = {
		.action = SECURITY_KEY_CTAPHID_ACTION_INIT,
		.channel = channel,
	};

	if (channel == SECURITY_KEY_CTAPHID_RESERVED_CHANNEL) {
		return security_key_ctaphid_error(channel,
						  SECURITY_KEY_CTAPHID_ERROR_INVALID_CHANNEL);
	}
	if (length != SECURITY_KEY_CTAPHID_NONCE_SIZE) {
		return security_key_ctaphid_error(channel,
						  SECURITY_KEY_CTAPHID_ERROR_INVALID_LENGTH);
	}

	if ((receiver->assembling || receiver->busy) && (channel == receiver->channel)) {
		result.aborts_request = receiver->busy;
		receiver->busy = false;
		security_key_ctaphid_drop_assembly(receiver);
	}

	(void)memcpy(result.nonce, &report[SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_OFFSET],
		     SECURITY_KEY_CTAPHID_NONCE_SIZE);

	return result;
}

/**
 * @brief Handle CANCEL: it cancels the request being run on its channel, and has no response.
 *
 * @param receiver Receiver.
 * @param channel Channel of the packet.
 *
 * @return CANCEL for the request being run on the channel, otherwise nothing.
 */
static struct security_key_ctaphid_result
security_key_ctaphid_receive_cancel(struct security_key_ctaphid_receiver *receiver,
				    uint32_t channel)
{
	struct security_key_ctaphid_result result = security_key_ctaphid_none();

	if (channel != receiver->channel) {
		return result;
	}

	if (receiver->busy) {
		result.action = SECURITY_KEY_CTAPHID_ACTION_CANCEL;
		result.channel = channel;
	} else if (receiver->assembling) {
		security_key_ctaphid_drop_assembly(receiver);
	} else {
		/* Nothing to cancel. */
	}

	return result;
}

/**
 * @brief Handle an initialization packet.
 *
 * @param receiver Receiver.
 * @param report Report.
 * @param now_ms Time of the report, in milliseconds.
 *
 * @return The result.
 */
static struct security_key_ctaphid_result
security_key_ctaphid_receive_initialization(struct security_key_ctaphid_receiver *receiver,
					    const uint8_t *report, int64_t now_ms)
{
	const uint32_t channel = sys_get_be32(&report[SECURITY_KEY_CTAPHID_CHANNEL_OFFSET]);
	const uint8_t command = report[SECURITY_KEY_CTAPHID_COMMAND_OFFSET];
	const size_t length = sys_get_be16(&report[SECURITY_KEY_CTAPHID_LENGTH_OFFSET]);
	size_t first;

	if (command == (uint8_t)SECURITY_KEY_CTAPHID_COMMAND_INIT) {
		return security_key_ctaphid_receive_init(receiver, channel, length, report);
	}
	if (command == (uint8_t)SECURITY_KEY_CTAPHID_COMMAND_CANCEL) {
		return security_key_ctaphid_receive_cancel(receiver, channel);
	}
	if ((channel == SECURITY_KEY_CTAPHID_RESERVED_CHANNEL) ||
	    (channel == SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL)) {
		return security_key_ctaphid_error(channel,
						  SECURITY_KEY_CTAPHID_ERROR_INVALID_CHANNEL);
	}
	if (receiver->busy) {
		return security_key_ctaphid_error(channel, SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY);
	}
	if (receiver->assembling) {
		if (channel != receiver->channel) {
			return security_key_ctaphid_error(channel,
							  SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY);
		}
		/* A new request before the end of this one: both are dropped. */
		security_key_ctaphid_drop_assembly(receiver);
		return security_key_ctaphid_error(channel,
						  SECURITY_KEY_CTAPHID_ERROR_INVALID_SEQUENCE);
	}
	if (length > receiver->size) {
		return security_key_ctaphid_error(channel,
						  SECURITY_KEY_CTAPHID_ERROR_INVALID_LENGTH);
	}

	first = MIN(length, (size_t)SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE);
	(void)memcpy(receiver->buffer, &report[SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_OFFSET],
		     first);
	receiver->channel = channel;
	receiver->command = command;
	receiver->length = length;
	receiver->received = first;
	receiver->next_sequence = 0U;

	if (first == length) {
		return security_key_ctaphid_complete(receiver);
	}

	receiver->assembling = true;
	receiver->deadline_ms = now_ms + (int64_t)receiver->timeout_ms;

	return security_key_ctaphid_none();
}

/**
 * @brief Handle a continuation packet.
 *
 * Continuation packets of another channel, or without a request being reassembled, are ignored.
 *
 * @param receiver Receiver.
 * @param report Report.
 * @param now_ms Time of the report, in milliseconds.
 *
 * @return The result.
 */
static struct security_key_ctaphid_result
security_key_ctaphid_receive_continuation(struct security_key_ctaphid_receiver *receiver,
					  const uint8_t *report, int64_t now_ms)
{
	const uint32_t channel = sys_get_be32(&report[SECURITY_KEY_CTAPHID_CHANNEL_OFFSET]);
	const uint8_t sequence = report[SECURITY_KEY_CTAPHID_COMMAND_OFFSET];
	size_t part;

	if (!receiver->assembling || (channel != receiver->channel)) {
		return security_key_ctaphid_none();
	}
	if (sequence != receiver->next_sequence) {
		security_key_ctaphid_drop_assembly(receiver);
		return security_key_ctaphid_error(channel,
						  SECURITY_KEY_CTAPHID_ERROR_INVALID_SEQUENCE);
	}

	part = MIN(receiver->length - receiver->received,
		   (size_t)SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE);
	(void)memcpy(&receiver->buffer[receiver->received],
		     &report[SECURITY_KEY_CTAPHID_CONTINUATION_DATA_OFFSET], part);
	receiver->received += part;
	receiver->next_sequence++;

	if (receiver->received == receiver->length) {
		return security_key_ctaphid_complete(receiver);
	}

	receiver->deadline_ms = now_ms + (int64_t)receiver->timeout_ms;

	return security_key_ctaphid_none();
}

/**
 * @brief Prepare a receiver.
 *
 * @param[out] receiver Receiver.
 * @param buffer Buffer of the requests.
 * @param size Size of the buffer, at most SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX.
 * @param timeout_ms Longest wait between two packets of a request, in milliseconds.
 */
void security_key_ctaphid_receiver_init(struct security_key_ctaphid_receiver *receiver,
					uint8_t *buffer, size_t size, uint32_t timeout_ms)
{
	(void)memset(receiver, 0, sizeof(*receiver));
	receiver->buffer = buffer;
	receiver->size = MIN(size, (size_t)SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX);
	receiver->timeout_ms = timeout_ms;
	receiver->channel = SECURITY_KEY_CTAPHID_RESERVED_CHANNEL;
}

/**
 * @brief Handle a report of the host.
 *
 * @param receiver Receiver.
 * @param report Report, SECURITY_KEY_CTAPHID_REPORT_SIZE bytes.
 * @param now_ms Time of the report, in milliseconds.
 *
 * @return What to do with the report.
 */
struct security_key_ctaphid_result
security_key_ctaphid_receive(struct security_key_ctaphid_receiver *receiver, const uint8_t *report,
			     int64_t now_ms)
{
	if ((report[SECURITY_KEY_CTAPHID_COMMAND_OFFSET] &
	     SECURITY_KEY_CTAPHID_INITIALIZATION_BIT) != 0U) {
		return security_key_ctaphid_receive_initialization(receiver, report, now_ms);
	}

	return security_key_ctaphid_receive_continuation(receiver, report, now_ms);
}

/**
 * @brief Check whether the request being reassembled timed out.
 *
 * @param receiver Receiver.
 * @param now_ms Time, in milliseconds.
 *
 * @return SECURITY_KEY_CTAPHID_ACTION_ERROR with ERR_MSG_TIMEOUT for the channel of a request
 *         that timed out, which is dropped; SECURITY_KEY_CTAPHID_ACTION_NONE otherwise.
 */
struct security_key_ctaphid_result
security_key_ctaphid_check_timeout(struct security_key_ctaphid_receiver *receiver, int64_t now_ms)
{
	if (!receiver->assembling || (now_ms < receiver->deadline_ms)) {
		return security_key_ctaphid_none();
	}

	security_key_ctaphid_drop_assembly(receiver);

	return security_key_ctaphid_error(receiver->channel,
					  SECURITY_KEY_CTAPHID_ERROR_MESSAGE_TIMEOUT);
}

/**
 * @brief Tell whether a request is being reassembled, and its deadline.
 *
 * @param receiver Receiver.
 * @param[out] deadline_ms Time after which it times out, in milliseconds. May be NULL.
 *
 * @retval true  A request is being reassembled.
 * @retval false None.
 */
bool security_key_ctaphid_receiver_assembling(const struct security_key_ctaphid_receiver *receiver,
					      int64_t *deadline_ms)
{
	if (receiver->assembling && (deadline_ms != NULL)) {
		*deadline_ms = receiver->deadline_ms;
	}

	return receiver->assembling;
}

/**
 * @brief End the request being run: the receiver accepts a new one.
 *
 * @param receiver Receiver.
 */
void security_key_ctaphid_receiver_finish(struct security_key_ctaphid_receiver *receiver)
{
	receiver->busy = false;
}

/**
 * @brief Drop any request, reassembled or run: the interface stopped.
 *
 * @param receiver Receiver.
 */
void security_key_ctaphid_receiver_reset(struct security_key_ctaphid_receiver *receiver)
{
	receiver->busy = false;
	security_key_ctaphid_drop_assembly(receiver);
}

/**
 * @brief Number of reports of a message.
 *
 * @param length Length of the message, at most SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX.
 *
 * @return Number of reports, at least 1.
 */
size_t security_key_ctaphid_report_count(size_t length)
{
	if (length <= SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE) {
		return 1U;
	}

	return 1U + DIV_ROUND_UP(length - SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE,
				 SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE);
}

/**
 * @brief Write one report of a message.
 *
 * @param channel Channel.
 * @param command Command.
 * @param data Message. May be NULL if length is 0.
 * @param length Length of the message, at most SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX.
 * @param index Index of the report: 0 for the initialization packet, then the continuation
 *              packets, below security_key_ctaphid_report_count().
 * @param[out] report Report, SECURITY_KEY_CTAPHID_REPORT_SIZE bytes. Unused bytes are 0.
 *
 * @retval 0       Success.
 * @retval -EINVAL Index or length out of range, or no data with a length other than 0.
 */
int security_key_ctaphid_write_report(uint32_t channel, uint8_t command, const uint8_t *data,
				      size_t length, size_t index, uint8_t *report)
{
	size_t offset;
	size_t part;

	if ((length > SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX) ||
	    (index >= security_key_ctaphid_report_count(length)) ||
	    ((data == NULL) && (length != 0U))) {
		return -EINVAL;
	}

	(void)memset(report, 0, SECURITY_KEY_CTAPHID_REPORT_SIZE);
	sys_put_be32(channel, &report[SECURITY_KEY_CTAPHID_CHANNEL_OFFSET]);

	if (index == 0U) {
		report[SECURITY_KEY_CTAPHID_COMMAND_OFFSET] = command;
		sys_put_be16((uint16_t)length, &report[SECURITY_KEY_CTAPHID_LENGTH_OFFSET]);
		part = MIN(length, (size_t)SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE);
		if (part != 0U) {
			(void)memcpy(&report[SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_OFFSET], data,
				     part);
		}
		return 0;
	}

	offset = SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE +
		 ((index - 1U) * SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE);
	part = MIN(length - offset, (size_t)SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE);
	report[SECURITY_KEY_CTAPHID_COMMAND_OFFSET] = (uint8_t)(index - 1U);
	(void)memcpy(&report[SECURITY_KEY_CTAPHID_CONTINUATION_DATA_OFFSET], &data[offset], part);

	return 0;
}

/**
 * @brief Write the response of INIT.
 *
 * @param nonce Nonce of the request.
 * @param channel Channel allocated, or the channel of the request for a resynchronisation.
 * @param version Major, minor and build version of the device.
 * @param capabilities SECURITY_KEY_CTAPHID_CAPABILITY_* bits.
 * @param[out] response Response, SECURITY_KEY_CTAPHID_INIT_RESPONSE_SIZE bytes.
 */
void security_key_ctaphid_write_init_response(const uint8_t *nonce, uint32_t channel,
					      const uint8_t version[3], uint8_t capabilities,
					      uint8_t *response)
{
	(void)memcpy(response, nonce, SECURITY_KEY_CTAPHID_NONCE_SIZE);
	sys_put_be32(channel, &response[SECURITY_KEY_CTAPHID_INIT_RESPONSE_CHANNEL_OFFSET]);
	response[SECURITY_KEY_CTAPHID_INIT_RESPONSE_PROTOCOL_OFFSET] =
		SECURITY_KEY_CTAPHID_PROTOCOL_VERSION;
	(void)memcpy(&response[SECURITY_KEY_CTAPHID_INIT_RESPONSE_VERSION_OFFSET], version, 3U);
	response[SECURITY_KEY_CTAPHID_INIT_RESPONSE_CAPABILITIES_OFFSET] = capabilities;
}

/**
 * @brief Next channel to allocate, after a channel.
 *
 * @param channel Last channel allocated, or the reserved channel before the first one.
 *
 * @return The channel after it, never the reserved nor the broadcast channel.
 */
uint32_t security_key_ctaphid_next_channel(uint32_t channel)
{
	const uint32_t next = channel + 1U;

	if ((next == SECURITY_KEY_CTAPHID_RESERVED_CHANNEL) ||
	    (next == SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL)) {
		return 1U;
	}

	return next;
}
