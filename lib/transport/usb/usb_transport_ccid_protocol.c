/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: the CCID protocol of the token interface.
 *
 * See usb_transport_ccid_protocol.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include "usb_transport_ccid_protocol.h"

/** bClockStatus of RDR_to_PC_SlotStatus: the clock of the card runs. */
#define USB_TRANSPORT_CCID_CLOCK_RUNNING 0x00U

/** bChainParameter of RDR_to_PC_DataBlock: the response is complete in one message. */
#define USB_TRANSPORT_CCID_CHAIN_NONE 0x00U

/** Slot of the reader: the only one. */
#define USB_TRANSPORT_CCID_SLOT_INDEX 0U

/**
 * Protocol parameters of T=1, the data of RDR_to_PC_Parameters. They follow from the ATR of the
 * token; the card is virtual, so they never change.
 */
static const uint8_t usb_transport_ccid_parameters_t1[USB_TRANSPORT_CCID_PARAMETERS_T1_SIZE] = {
	0x11, /* bmFindexDindex: Fi 372 and Di 1, the defaults without TA1. */
	0x10, /* bmTCCKST1: LRC checksum, direct convention. */
	0x00, /* bGuardTimeT1: no extra guard time, without TC1. */
	0x45, /* bmWaitingIntegersT1: BWI 4 and CWI 5, as TB3. */
	0x00, /* bClockStop: the clock is never stopped. */
	0xFE, /* bIFSC: 254 bytes, as TA3. */
	0x00, /* bNadValue: node address 0. */
};

/**
 * @brief Prepare a receiver on a buffer.
 *
 * @param receiver Receiver.
 * @param buffer   Buffer of the messages, of at least USB_TRANSPORT_CCID_BULK_PACKET_SIZE bytes.
 * @param size     Size of the buffer.
 */
void usb_transport_ccid_receiver_init(struct usb_transport_ccid_receiver *receiver, uint8_t *buffer,
				      size_t size)
{
	receiver->buffer = buffer;
	receiver->size = size;
	usb_transport_ccid_receiver_reset(receiver);
}

/**
 * @brief Forget the message being received: the next packet starts a new one.
 *
 * @param receiver Receiver.
 */
void usb_transport_ccid_receiver_reset(struct usb_transport_ccid_receiver *receiver)
{
	receiver->received = 0U;
	receiver->expected = 0U;
	receiver->started = false;
}

/**
 * @brief Add a packet of the bulk OUT endpoint to the message.
 *
 * The message ends when its length reaches the header and dwLength, since the host sends no
 * zero-length packet after a message whose length is a multiple of the packet size, or with a
 * short packet. A message longer than the buffer is drained to its end. After any result other
 * than USB_TRANSPORT_CCID_RECEIVE_MORE, the next packet starts a new message.
 *
 * @param receiver Receiver.
 * @param packet   Data of the packet.
 * @param length   Length of the packet, at most USB_TRANSPORT_CCID_BULK_PACKET_SIZE: shorter is a
 *                 short packet, which ends the transfer of the host.
 *
 * @return Outcome of the packet.
 */
enum usb_transport_ccid_receive_result
usb_transport_ccid_receiver_add(struct usb_transport_ccid_receiver *receiver, const uint8_t *packet,
				size_t length)
{
	const bool short_packet = (length < USB_TRANSPORT_CCID_BULK_PACKET_SIZE);
	enum usb_transport_ccid_receive_result result;

	if (!receiver->started) {
		if (length < USB_TRANSPORT_CCID_HEADER_SIZE) {
			return USB_TRANSPORT_CCID_RECEIVE_IGNORED;
		}
		receiver->started = true;
		receiver->expected = (uint64_t)USB_TRANSPORT_CCID_HEADER_SIZE +
				     sys_get_le32(&packet[USB_TRANSPORT_CCID_OFFSET_LENGTH]);
	}

	/* Only what fits in the buffer is kept: the header always does. */
	if (receiver->received < receiver->size) {
		const size_t room = receiver->size - (size_t)receiver->received;

		(void)memcpy(&receiver->buffer[receiver->received], packet, MIN(length, room));
	}
	receiver->received += length;

	if (receiver->expected > receiver->size) {
		/* Longer than the buffer: drained to its end, or to the end of the transfer. */
		result = ((receiver->received >= receiver->expected) || short_packet)
				 ? USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH
				 : USB_TRANSPORT_CCID_RECEIVE_MORE;
	} else if (receiver->received == receiver->expected) {
		result = USB_TRANSPORT_CCID_RECEIVE_COMPLETE;
	} else if ((receiver->received > receiver->expected) || short_packet) {
		/* More data than announced, or a transfer that ends before its data. */
		result = USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH;
	} else {
		result = USB_TRANSPORT_CCID_RECEIVE_MORE;
	}

	if (result != USB_TRANSPORT_CCID_RECEIVE_MORE) {
		usb_transport_ccid_receiver_reset(receiver);
	}

	return result;
}

/**
 * @brief Status of the card of the slot (bmICCStatus).
 *
 * @param slot Slot.
 *
 * @return USB_TRANSPORT_CCID_ICC_ACTIVE, USB_TRANSPORT_CCID_ICC_INACTIVE or
 *         USB_TRANSPORT_CCID_ICC_ABSENT.
 */
uint8_t usb_transport_ccid_slot_icc_status(const struct usb_transport_ccid_slot *slot)
{
	if (!slot->present) {
		return USB_TRANSPORT_CCID_ICC_ABSENT;
	}

	return slot->powered ? USB_TRANSPORT_CCID_ICC_ACTIVE : USB_TRANSPORT_CCID_ICC_INACTIVE;
}

/**
 * @brief Change the presence of the card: the token became available or unavailable.
 *
 * A card that leaves is no longer powered.
 *
 * @param slot    Slot.
 * @param present The card is present.
 *
 * @return true if the presence changed.
 */
bool usb_transport_ccid_slot_set_present(struct usb_transport_ccid_slot *slot, bool present)
{
	if (slot->present == present) {
		return false;
	}

	slot->present = present;
	if (!present) {
		slot->powered = false;
	}

	return true;
}

/**
 * @brief Length of the data of a message, from its header (dwLength).
 *
 * @param message Header of the message.
 *
 * @return Length of the data after the header.
 */
uint32_t usb_transport_ccid_data_length(const uint8_t *message)
{
	return sys_get_le32(&message[USB_TRANSPORT_CCID_OFFSET_LENGTH]);
}

/**
 * @brief Type of the response to a command message.
 *
 * @param command Message type of the command, known or not.
 *
 * @return Message type of its response.
 */
static uint8_t usb_transport_ccid_response_type(uint8_t command)
{
	switch (command) {
	case USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON:
	case USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK:
	case USB_TRANSPORT_CCID_COMMAND_SECURE:
		return USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK;
	case USB_TRANSPORT_CCID_COMMAND_GET_PARAMETERS:
	case USB_TRANSPORT_CCID_COMMAND_RESET_PARAMETERS:
	case USB_TRANSPORT_CCID_COMMAND_SET_PARAMETERS:
		return USB_TRANSPORT_CCID_RESPONSE_PARAMETERS;
	case USB_TRANSPORT_CCID_COMMAND_ESCAPE:
		return USB_TRANSPORT_CCID_RESPONSE_ESCAPE;
	case USB_TRANSPORT_CCID_COMMAND_SET_DATA_RATE:
		return USB_TRANSPORT_CCID_RESPONSE_DATA_RATE;
	default:
		/* Power off, slot status, abort, and the commands unknown to the reader. */
		return USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS;
	}
}

/**
 * @brief Write the header of a response, for a command message.
 *
 * @param response    Buffer of the response.
 * @param type        Message type of the response.
 * @param message     Header of the command: its slot and sequence number are copied.
 * @param status      bStatus: status of the card and of the command.
 * @param error       bError.
 * @param specific    Last byte of the header, specific to the message type.
 * @param data_length Length of the data that follows the header.
 *
 * @return Length of the response, its data included.
 */
static size_t usb_transport_ccid_write_header(uint8_t *response, uint8_t type,
					      const uint8_t *message, uint8_t status, uint8_t error,
					      uint8_t specific, size_t data_length)
{
	response[USB_TRANSPORT_CCID_OFFSET_TYPE] = type;
	sys_put_le32((uint32_t)data_length, &response[USB_TRANSPORT_CCID_OFFSET_LENGTH]);
	response[USB_TRANSPORT_CCID_OFFSET_SLOT] = message[USB_TRANSPORT_CCID_OFFSET_SLOT];
	response[USB_TRANSPORT_CCID_OFFSET_SEQUENCE] = message[USB_TRANSPORT_CCID_OFFSET_SEQUENCE];
	response[USB_TRANSPORT_CCID_OFFSET_STATUS] = status;
	response[USB_TRANSPORT_CCID_OFFSET_ERROR] = error;
	response[USB_TRANSPORT_CCID_OFFSET_SPECIFIC] = specific;

	return USB_TRANSPORT_CCID_HEADER_SIZE + data_length;
}

/**
 * @brief Write the failed response to a command, without data.
 *
 * @param response   Buffer of the response.
 * @param message    Header of the command.
 * @param icc_status bmICCStatus.
 * @param error      bError: the reason of the failure.
 *
 * @return Length of the response.
 */
static size_t usb_transport_ccid_write_failure(uint8_t *response, const uint8_t *message,
					       uint8_t icc_status, uint8_t error)
{
	return usb_transport_ccid_write_header(
		response, usb_transport_ccid_response_type(message[USB_TRANSPORT_CCID_OFFSET_TYPE]),
		message, icc_status | USB_TRANSPORT_CCID_COMMAND_FAILED, error, 0U, 0U);
}

/**
 * @brief Write the status of the slot (RDR_to_PC_SlotStatus), processed without error.
 *
 * @param slot     Slot.
 * @param message  Header of the command.
 * @param response Buffer of the response.
 *
 * @return Length of the response.
 */
static size_t usb_transport_ccid_write_slot_status(const struct usb_transport_ccid_slot *slot,
						   const uint8_t *message, uint8_t *response)
{
	return usb_transport_ccid_write_header(
		response, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS, message,
		usb_transport_ccid_slot_icc_status(slot) | USB_TRANSPORT_CCID_COMMAND_PROCESSED, 0U,
		USB_TRANSPORT_CCID_CLOCK_RUNNING, 0U);
}

/**
 * @brief Write the protocol parameters of T=1 (RDR_to_PC_Parameters), processed without error.
 *
 * @param slot     Slot.
 * @param message  Header of the command.
 * @param response Buffer of the response.
 *
 * @return Length of the response.
 */
static size_t usb_transport_ccid_write_parameters(const struct usb_transport_ccid_slot *slot,
						  const uint8_t *message, uint8_t *response)
{
	(void)memcpy(&response[USB_TRANSPORT_CCID_HEADER_SIZE], usb_transport_ccid_parameters_t1,
		     sizeof(usb_transport_ccid_parameters_t1));

	return usb_transport_ccid_write_header(
		response, USB_TRANSPORT_CCID_RESPONSE_PARAMETERS, message,
		usb_transport_ccid_slot_icc_status(slot) | USB_TRANSPORT_CCID_COMMAND_PROCESSED, 0U,
		USB_TRANSPORT_CCID_PROTOCOL_T1, sizeof(usb_transport_ccid_parameters_t1));
}

/**
 * @brief Write a data block (RDR_to_PC_DataBlock) of an active card, processed without error.
 *
 * @param message  Header of the command.
 * @param data     Data of the block: the ATR or a response APDU.
 * @param length   Length of the data.
 * @param response Buffer of the response.
 *
 * @return Length of the response.
 */
static size_t usb_transport_ccid_write_data_block(const uint8_t *message, const uint8_t *data,
						  size_t length, uint8_t *response)
{
	const size_t copied = MIN(length, (size_t)TOKEN_ANSWER_SIZE_MAX);

	if (copied > 0U) {
		(void)memcpy(&response[USB_TRANSPORT_CCID_HEADER_SIZE], data, copied);
	}

	return usb_transport_ccid_write_header(
		response, USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, message,
		USB_TRANSPORT_CCID_ICC_ACTIVE | USB_TRANSPORT_CCID_COMMAND_PROCESSED, 0U,
		USB_TRANSPORT_CCID_CHAIN_NONE, copied);
}

/**
 * @brief Decide the response to SetParameters.
 *
 * The parameters of the card are fixed: a request for T=1 is answered with them, whatever it
 * asks for.
 *
 * @param slot     Slot.
 * @param message  Command message.
 * @param response Buffer of the response.
 *
 * @return Length of the response.
 */
static size_t usb_transport_ccid_set_parameters(const struct usb_transport_ccid_slot *slot,
						const uint8_t *message, uint8_t *response)
{
	const uint8_t icc_status = usb_transport_ccid_slot_icc_status(slot);

	if (!slot->present) {
		return usb_transport_ccid_write_failure(response, message, icc_status,
							USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
	}

	if (message[USB_TRANSPORT_CCID_OFFSET_PROTOCOL] != USB_TRANSPORT_CCID_PROTOCOL_T1) {
		return usb_transport_ccid_write_failure(response, message, icc_status,
							USB_TRANSPORT_CCID_ERROR_BAD_PROTOCOL);
	}

	if (usb_transport_ccid_data_length(message) != USB_TRANSPORT_CCID_PARAMETERS_T1_SIZE) {
		return usb_transport_ccid_write_failure(response, message, icc_status,
							USB_TRANSPORT_CCID_ERROR_BAD_LENGTH);
	}

	return usb_transport_ccid_write_parameters(slot, message, response);
}

/**
 * @brief Decide the response to a command message.
 *
 * Writes the response of a command that the reader answers itself, or tells which operation of
 * the token the command needs.
 *
 * @param slot            Slot.
 * @param message         Complete command message from the receiver: its header, then the
 *                        dwLength bytes of its data.
 * @param response        Buffer of USB_TRANSPORT_CCID_RESPONSE_SIZE_MAX bytes for the response.
 * @param response_length Length of the response written, 0 for an operation of the token.
 *
 * @return What the class does next.
 */
enum usb_transport_ccid_action usb_transport_ccid_slot_handle(struct usb_transport_ccid_slot *slot,
							      const uint8_t *message,
							      uint8_t *response,
							      size_t *response_length)
{
	const uint8_t icc_status = usb_transport_ccid_slot_icc_status(slot);
	enum usb_transport_ccid_action action = USB_TRANSPORT_CCID_ACTION_ANSWER;
	size_t length = 0U;

	if (message[USB_TRANSPORT_CCID_OFFSET_SLOT] != USB_TRANSPORT_CCID_SLOT_INDEX) {
		*response_length = usb_transport_ccid_write_failure(
			response, message, USB_TRANSPORT_CCID_ICC_ABSENT,
			USB_TRANSPORT_CCID_ERROR_BAD_SLOT);
		return USB_TRANSPORT_CCID_ACTION_ANSWER;
	}

	switch (message[USB_TRANSPORT_CCID_OFFSET_TYPE]) {
	case USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON:
		if (slot->present) {
			action = USB_TRANSPORT_CCID_ACTION_POWER_ON;
		} else {
			length = usb_transport_ccid_write_failure(
				response, message, icc_status, USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
		}
		break;
	case USB_TRANSPORT_CCID_COMMAND_ICC_POWER_OFF:
		if (slot->powered) {
			action = USB_TRANSPORT_CCID_ACTION_POWER_OFF;
		} else {
			length = usb_transport_ccid_write_slot_status(slot, message, response);
		}
		break;
	case USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS:
	case USB_TRANSPORT_CCID_COMMAND_ABORT:
		length = usb_transport_ccid_write_slot_status(slot, message, response);
		break;
	case USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK:
		if (sys_get_le16(&message[USB_TRANSPORT_CCID_OFFSET_LEVEL]) != 0U) {
			length = usb_transport_ccid_write_failure(
				response, message, icc_status, USB_TRANSPORT_CCID_ERROR_BAD_LEVEL);
		} else if (slot->powered) {
			action = USB_TRANSPORT_CCID_ACTION_TRANSMIT;
		} else {
			length = usb_transport_ccid_write_failure(
				response, message, icc_status, USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
		}
		break;
	case USB_TRANSPORT_CCID_COMMAND_GET_PARAMETERS:
	case USB_TRANSPORT_CCID_COMMAND_RESET_PARAMETERS:
		if (slot->present) {
			length = usb_transport_ccid_write_parameters(slot, message, response);
		} else {
			length = usb_transport_ccid_write_failure(
				response, message, icc_status, USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
		}
		break;
	case USB_TRANSPORT_CCID_COMMAND_SET_PARAMETERS:
		length = usb_transport_ccid_set_parameters(slot, message, response);
		break;
	default:
		length = usb_transport_ccid_write_failure(response, message, icc_status,
							  USB_TRANSPORT_CCID_ERROR_NOT_SUPPORTED);
		break;
	}

	*response_length = length;

	return action;
}

/**
 * @brief Write the error response to a message whose length does not match dwLength.
 *
 * @param slot     Slot.
 * @param message  Header of the message.
 * @param response Buffer of USB_TRANSPORT_CCID_RESPONSE_SIZE_MAX bytes for the response.
 *
 * @return Length of the response.
 */
size_t usb_transport_ccid_slot_reject_length(const struct usb_transport_ccid_slot *slot,
					     const uint8_t *message, uint8_t *response)
{
	return usb_transport_ccid_write_failure(response, message,
						usb_transport_ccid_slot_icc_status(slot),
						USB_TRANSPORT_CCID_ERROR_BAD_LENGTH);
}

/**
 * @brief Write the response to a command after its operation of the token.
 *
 * Powering on with success makes the card active, and powering off makes it inactive. A token
 * that refuses an operation leaves the card mute and not powered.
 *
 * @param slot          Slot.
 * @param message       Header of the command message.
 * @param result        Result of the operation: 0, or a negative error of the token.
 * @param answer        Answer of the token: the ATR, or the response APDU.
 * @param answer_length Length of the answer.
 * @param response      Buffer of USB_TRANSPORT_CCID_RESPONSE_SIZE_MAX bytes for the response.
 *
 * @return Length of the response.
 */
size_t usb_transport_ccid_slot_finish(struct usb_transport_ccid_slot *slot, const uint8_t *message,
				      int result, const uint8_t *answer, size_t answer_length,
				      uint8_t *response)
{
	switch (message[USB_TRANSPORT_CCID_OFFSET_TYPE]) {
	case USB_TRANSPORT_CCID_COMMAND_ICC_POWER_OFF:
		slot->powered = false;
		return usb_transport_ccid_write_slot_status(slot, message, response);
	case USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON:
		slot->powered = (result == 0);
		break;
	default:
		/* XfrBlock: a token that refuses the command has lost the session. */
		if (result != 0) {
			slot->powered = false;
		}
		break;
	}

	if (result != 0) {
		return usb_transport_ccid_write_failure(response, message,
							usb_transport_ccid_slot_icc_status(slot),
							USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
	}

	return usb_transport_ccid_write_data_block(message, answer, answer_length, response);
}

/**
 * @brief Write the time extension of a command whose operation takes long.
 *
 * A data block of the command, without data, with the status time extension: the host waits once
 * more for the response.
 *
 * @param slot     Slot.
 * @param message  Header of the command message.
 * @param response Buffer of at least USB_TRANSPORT_CCID_HEADER_SIZE bytes for the response.
 *
 * @return Length of the response.
 */
size_t usb_transport_ccid_slot_write_time_extension(const struct usb_transport_ccid_slot *slot,
						    const uint8_t *message, uint8_t *response)
{
	return usb_transport_ccid_write_header(
		response, USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, message,
		usb_transport_ccid_slot_icc_status(slot) |
			USB_TRANSPORT_CCID_COMMAND_TIME_EXTENSION,
		USB_TRANSPORT_CCID_TIME_EXTENSION_MULTIPLIER, USB_TRANSPORT_CCID_CHAIN_NONE, 0U);
}

/**
 * @brief Write the notification of a change of the card (RDR_to_PC_NotifySlotChange).
 *
 * @param slot         Slot.
 * @param notification Buffer of USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE_SIZE bytes.
 */
void usb_transport_ccid_slot_write_change(const struct usb_transport_ccid_slot *slot,
					  uint8_t *notification)
{
	notification[0] = USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE;
	notification[1] = USB_TRANSPORT_CCID_SLOT_CHANGED |
			  (slot->present ? USB_TRANSPORT_CCID_SLOT_PRESENT : 0U);
}
