/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the CTAPHID framing of messages in HID reports.
 *
 * CTAPHID (CTAP 2.1, section 11.2) carries each message of the host and of the authenticator in
 * 64-byte HID reports: an initialization packet, then continuation packets.
 *
 * | Packet         | Bytes 0-3 | Byte 4                       | Bytes 5-6       | Data       |
 * |----------------|-----------|------------------------------|-----------------|------------|
 * | Initialization | Channel   | Command, bit 7 set           | Length, big end | 57 bytes   |
 * | Continuation   | Channel   | Sequence 0-127, bit 7 clear  | -               | 59 bytes   |
 *
 * A channel identifies one client of the host: the host asks for one with the INIT command on the
 * broadcast channel. The authenticator runs one transaction at a time: a request of another
 * channel meanwhile is answered with ERR_CHANNEL_BUSY.
 *
 * Pure code: it starts no timer and sends nothing. The receiver reassembles the requests from the
 * reports, and tells the caller what to do with each report: nothing, run a complete request, run
 * an INIT or a CANCEL, or answer an error. The caller gives the time of each report and checks the
 * timeout of a request whose continuation packets stop coming. The transmitter gives the reports
 * of a message, one at a time.
 */

#ifndef TESSERA_SECURITY_KEY_CTAPHID_H_
#define TESSERA_SECURITY_KEY_CTAPHID_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Size of a CTAPHID report, in both directions. */
#define SECURITY_KEY_CTAPHID_REPORT_SIZE 64U

/** Data bytes of an initialization packet. */
#define SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE 57U

/** Data bytes of a continuation packet. */
#define SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE 59U

/** Number of continuation packets of the longest message: sequence numbers 0 to 127. */
#define SECURITY_KEY_CTAPHID_CONTINUATION_COUNT_MAX 128U

/** Longest message that CTAPHID can carry. */
#define SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX                                                      \
	(SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE +                                           \
	 (SECURITY_KEY_CTAPHID_CONTINUATION_COUNT_MAX *                                            \
	  SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE))

/** Broadcast channel: only for INIT, which allocates a channel. */
#define SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL 0xFFFFFFFFU

/** Reserved channel, never used. */
#define SECURITY_KEY_CTAPHID_RESERVED_CHANNEL 0U

/** Size of the nonce of INIT. */
#define SECURITY_KEY_CTAPHID_NONCE_SIZE 8U

/** Size of the response of INIT. */
#define SECURITY_KEY_CTAPHID_INIT_RESPONSE_SIZE 17U

/** Version of the CTAPHID protocol, in the response of INIT. */
#define SECURITY_KEY_CTAPHID_PROTOCOL_VERSION 2U

/** Capability of INIT: the authenticator answers the CBOR command (CTAP 2). */
#define SECURITY_KEY_CTAPHID_CAPABILITY_CBOR 0x04U

/** Capability of INIT: the authenticator does not answer the MSG command (CTAP1/U2F). */
#define SECURITY_KEY_CTAPHID_CAPABILITY_NO_MSG 0x08U

/** Commands, with bit 7 set as in an initialization packet. */
enum security_key_ctaphid_command {
	/** Echo of the data. */
	SECURITY_KEY_CTAPHID_COMMAND_PING = 0x81,
	/** CTAP1/U2F message. Not answered: capability NO_MSG. */
	SECURITY_KEY_CTAPHID_COMMAND_MSG = 0x83,
	/** Lock of the device to one channel. Optional, not answered. */
	SECURITY_KEY_CTAPHID_COMMAND_LOCK = 0x84,
	/** Allocation of a channel, or resynchronisation of one. */
	SECURITY_KEY_CTAPHID_COMMAND_INIT = 0x86,
	/** Identification of the device by the user. Optional, not answered. */
	SECURITY_KEY_CTAPHID_COMMAND_WINK = 0x88,
	/** CTAP 2 message: a command byte, then CBOR. */
	SECURITY_KEY_CTAPHID_COMMAND_CBOR = 0x90,
	/** Cancel the request of the channel. Has no response. */
	SECURITY_KEY_CTAPHID_COMMAND_CANCEL = 0x91,
	/** Status of the authenticator while it processes a request. */
	SECURITY_KEY_CTAPHID_COMMAND_KEEPALIVE = 0xBB,
	/** Error of the transport, with one byte of enum security_key_ctaphid_error. */
	SECURITY_KEY_CTAPHID_COMMAND_ERROR = 0xBF,
};

/** Errors of the ERROR command. */
enum security_key_ctaphid_error {
	/** The command is not known or not supported. */
	SECURITY_KEY_CTAPHID_ERROR_INVALID_COMMAND = 0x01,
	/** A parameter of the command is not valid. */
	SECURITY_KEY_CTAPHID_ERROR_INVALID_PARAMETER = 0x02,
	/** The length of the message is not valid for the command, or too long. */
	SECURITY_KEY_CTAPHID_ERROR_INVALID_LENGTH = 0x03,
	/** A continuation packet out of sequence, or a new request during this one. */
	SECURITY_KEY_CTAPHID_ERROR_INVALID_SEQUENCE = 0x04,
	/** The continuation packets of a request stopped coming. */
	SECURITY_KEY_CTAPHID_ERROR_MESSAGE_TIMEOUT = 0x05,
	/** The authenticator is busy with the request of another channel. */
	SECURITY_KEY_CTAPHID_ERROR_CHANNEL_BUSY = 0x06,
	/** The channel is not valid for the command. */
	SECURITY_KEY_CTAPHID_ERROR_INVALID_CHANNEL = 0x0B,
	/** Other error. */
	SECURITY_KEY_CTAPHID_ERROR_OTHER = 0x7F,
};

/** Status of KEEPALIVE. */
enum security_key_ctaphid_keepalive_status {
	/** The authenticator processes the request. */
	SECURITY_KEY_CTAPHID_KEEPALIVE_PROCESSING = 1,
	/** The authenticator waits for the user presence. */
	SECURITY_KEY_CTAPHID_KEEPALIVE_USER_PRESENCE_NEEDED = 2,
};

/** What the caller does with a received report. */
enum security_key_ctaphid_action {
	/** Nothing: a packet of a request still incomplete, or a packet ignored. */
	SECURITY_KEY_CTAPHID_ACTION_NONE,
	/**
	 * Run the complete request in the buffer of the receiver: channel, command and length of
	 * the result. The receiver is busy with it until security_key_ctaphid_receiver_finish().
	 */
	SECURITY_KEY_CTAPHID_ACTION_REQUEST,
	/**
	 * Answer INIT on the channel of the result, with the nonce of the result. If the result
	 * also aborts a request, that request ends without a response.
	 */
	SECURITY_KEY_CTAPHID_ACTION_INIT,
	/** Cancel the request of the channel of the result, which is the busy channel. */
	SECURITY_KEY_CTAPHID_ACTION_CANCEL,
	/** Answer the error of the result on the channel of the result. */
	SECURITY_KEY_CTAPHID_ACTION_ERROR,
};

/** Result of a received report, or of the check of the timeout. */
struct security_key_ctaphid_result {
	/** What to do. */
	enum security_key_ctaphid_action action;
	/** Channel to answer. */
	uint32_t channel;
	/** Command of a request. */
	uint8_t command;
	/** Length of a request, in the buffer of the receiver. */
	size_t length;
	/** Error to answer. */
	enum security_key_ctaphid_error error;
	/** Nonce of INIT. */
	uint8_t nonce[SECURITY_KEY_CTAPHID_NONCE_SIZE];
	/**
	 * INIT on the channel of the request in progress, which it aborts: the caller drops that
	 * request, whose response is never sent. The receiver is no longer busy.
	 */
	bool aborts_request;
};

/** Reassembly of the requests. */
struct security_key_ctaphid_receiver {
	/** Buffer of a request. */
	uint8_t *buffer;
	/** Size of the buffer: the longest request accepted. */
	size_t size;
	/** Longest wait between two packets of a request, in milliseconds. */
	uint32_t timeout_ms;
	/** A request is being reassembled. */
	bool assembling;
	/** A complete request is being run: security_key_ctaphid_receiver_finish() not called. */
	bool busy;
	/** Channel of the request being reassembled or run. */
	uint32_t channel;
	/** Command of the request being reassembled. */
	uint8_t command;
	/** Length of the request being reassembled. */
	size_t length;
	/** Bytes of the request received. */
	size_t received;
	/** Sequence number of the next continuation packet. */
	uint8_t next_sequence;
	/** Time after which the request being reassembled times out, in milliseconds. */
	int64_t deadline_ms;
};

/**
 * @brief Prepare a receiver.
 *
 * @param[out] receiver Receiver.
 * @param buffer Buffer of the requests.
 * @param size Size of the buffer, at most SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX.
 * @param timeout_ms Longest wait between two packets of a request, in milliseconds.
 */
void security_key_ctaphid_receiver_init(struct security_key_ctaphid_receiver *receiver,
					uint8_t *buffer, size_t size, uint32_t timeout_ms);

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
			     int64_t now_ms);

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
security_key_ctaphid_check_timeout(struct security_key_ctaphid_receiver *receiver, int64_t now_ms);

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
					      int64_t *deadline_ms);

/**
 * @brief End the request being run: the receiver accepts a new one.
 *
 * @param receiver Receiver.
 */
void security_key_ctaphid_receiver_finish(struct security_key_ctaphid_receiver *receiver);

/**
 * @brief Drop any request, reassembled or run: the interface stopped.
 *
 * @param receiver Receiver.
 */
void security_key_ctaphid_receiver_reset(struct security_key_ctaphid_receiver *receiver);

/**
 * @brief Number of reports of a message.
 *
 * @param length Length of the message, at most SECURITY_KEY_CTAPHID_MESSAGE_SIZE_MAX.
 *
 * @return Number of reports, at least 1.
 */
size_t security_key_ctaphid_report_count(size_t length);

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
				      size_t length, size_t index, uint8_t *report);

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
					      uint8_t *response);

/**
 * @brief Next channel to allocate, after a channel.
 *
 * @param channel Last channel allocated, or the reserved channel before the first one.
 *
 * @return The channel after it, never the reserved nor the broadcast channel.
 */
uint32_t security_key_ctaphid_next_channel(uint32_t channel);

#endif /* TESSERA_SECURITY_KEY_CTAPHID_H_ */
