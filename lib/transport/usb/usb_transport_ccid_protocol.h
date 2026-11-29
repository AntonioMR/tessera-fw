/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport, module-internal: the CCID protocol of the token interface.
 *
 * The CCID interface is a smart card reader with one slot, whose card is the token (USB CCID
 * specification, revision 1.1). The host sends a command message on the bulk OUT endpoint, and
 * the reader answers each one with a response message on the bulk IN endpoint. Every message
 * starts with a 10-byte header: message type, length of the data (dwLength, little endian), slot,
 * sequence number, and three bytes that depend on the message.
 *
 * The reader exchanges whole APDUs with the host (short APDU level): the data of XfrBlock is a
 * command APDU, and the data of its response is the response APDU.
 *
 * Pure functions, without state of their own: the receiver puts a message together from the
 * packets of the bulk OUT endpoint, and the slot functions decide the response to each command.
 * The class (usb_transport_ccid.c) moves the packets and runs the operations of the token.
 */

#ifndef TESSERA_USB_TRANSPORT_CCID_PROTOCOL_H_
#define TESSERA_USB_TRANSPORT_CCID_PROTOCOL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <tessera/token.h>

/** Size of the header of every CCID message. */
#define USB_TRANSPORT_CCID_HEADER_SIZE 10U

/** Longest command message: the header and the longest command APDU. */
#define USB_TRANSPORT_CCID_COMMAND_SIZE_MAX                                                        \
	(USB_TRANSPORT_CCID_HEADER_SIZE + TOKEN_COMMAND_SIZE_MAX)

/** Longest response message: the header and the longest answer of the token. */
#define USB_TRANSPORT_CCID_RESPONSE_SIZE_MAX                                                       \
	(USB_TRANSPORT_CCID_HEADER_SIZE + TOKEN_ANSWER_SIZE_MAX)

/** Packet size of the bulk endpoints at full speed. */
#define USB_TRANSPORT_CCID_BULK_PACKET_SIZE 64U

/** Size of the RDR_to_PC_NotifySlotChange message of one slot. */
#define USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE_SIZE 2U

/**
 * @name Offsets in the header of a message
 * @{
 */
/** bMessageType. */
#define USB_TRANSPORT_CCID_OFFSET_TYPE     0U
/** dwLength: length of the data after the header, little endian. */
#define USB_TRANSPORT_CCID_OFFSET_LENGTH   1U
/** bSlot. */
#define USB_TRANSPORT_CCID_OFFSET_SLOT     5U
/** bSeq: sequence number, copied from the command into its response. */
#define USB_TRANSPORT_CCID_OFFSET_SEQUENCE 6U
/** bStatus of a response; bPowerSelect, bBWI or bProtocolNum of a command. */
#define USB_TRANSPORT_CCID_OFFSET_STATUS   7U
/** bError of a response; first byte of wLevelParameter of XfrBlock. */
#define USB_TRANSPORT_CCID_OFFSET_ERROR    8U
/** Last byte of the header: bChainParameter, bClockStatus or bProtocolNum of a response. */
#define USB_TRANSPORT_CCID_OFFSET_SPECIFIC 9U
/** bProtocolNum of SetParameters. */
#define USB_TRANSPORT_CCID_OFFSET_PROTOCOL 7U
/** wLevelParameter of XfrBlock, little endian. */
#define USB_TRANSPORT_CCID_OFFSET_LEVEL    8U
/** @} */

/**
 * @name Command messages, from the host (PC_to_RDR)
 * @{
 */
/** PC_to_RDR_SetParameters: set the protocol parameters of the card. */
#define USB_TRANSPORT_CCID_COMMAND_SET_PARAMETERS   0x61U
/** PC_to_RDR_IccPowerOn: power the card on; answered with its ATR. */
#define USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON     0x62U
/** PC_to_RDR_IccPowerOff: power the card off. */
#define USB_TRANSPORT_CCID_COMMAND_ICC_POWER_OFF    0x63U
/** PC_to_RDR_GetSlotStatus: status of the slot and of its card. */
#define USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS  0x65U
/** PC_to_RDR_Secure: PIN entry on the reader. Not supported. */
#define USB_TRANSPORT_CCID_COMMAND_SECURE           0x69U
/** PC_to_RDR_T0APDU: parameters of T=0. Not supported. */
#define USB_TRANSPORT_CCID_COMMAND_T0_APDU          0x6AU
/** PC_to_RDR_Escape: command specific to the reader. Not supported. */
#define USB_TRANSPORT_CCID_COMMAND_ESCAPE           0x6BU
/** PC_to_RDR_GetParameters: the protocol parameters of the card. */
#define USB_TRANSPORT_CCID_COMMAND_GET_PARAMETERS   0x6CU
/** PC_to_RDR_ResetParameters: back to the default protocol parameters. */
#define USB_TRANSPORT_CCID_COMMAND_RESET_PARAMETERS 0x6DU
/** PC_to_RDR_IccClock: stop or restart the clock of the card. Not supported. */
#define USB_TRANSPORT_CCID_COMMAND_ICC_CLOCK        0x6EU
/** PC_to_RDR_XfrBlock: a command APDU for the card; answered with its response APDU. */
#define USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK        0x6FU
/** PC_to_RDR_Mechanical: mechanical function of the reader. Not supported. */
#define USB_TRANSPORT_CCID_COMMAND_MECHANICAL       0x71U
/** PC_to_RDR_Abort: end of the abort sequence of a command. */
#define USB_TRANSPORT_CCID_COMMAND_ABORT            0x72U
/** PC_to_RDR_SetDataRateAndClockFrequency. Not supported. */
#define USB_TRANSPORT_CCID_COMMAND_SET_DATA_RATE    0x73U
/** @} */

/**
 * @name Response messages, from the reader (RDR_to_PC)
 * @{
 */
/** RDR_to_PC_DataBlock: the ATR, a response APDU, or a time extension. */
#define USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK  0x80U
/** RDR_to_PC_SlotStatus: status of the slot and of its card. */
#define USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS 0x81U
/** RDR_to_PC_Parameters: the protocol parameters of the card. */
#define USB_TRANSPORT_CCID_RESPONSE_PARAMETERS  0x82U
/** RDR_to_PC_Escape: response to PC_to_RDR_Escape. */
#define USB_TRANSPORT_CCID_RESPONSE_ESCAPE      0x83U
/** RDR_to_PC_DataRateAndClockFrequency: response to PC_to_RDR_SetDataRateAndClockFrequency. */
#define USB_TRANSPORT_CCID_RESPONSE_DATA_RATE   0x84U
/** On the interrupt IN endpoint: the card of a slot was inserted or removed. */
#define USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE   0x50U
/** @} */

/**
 * @name bStatus of a response
 * @{
 */
/** bmICCStatus: a card is present and active (powered on). */
#define USB_TRANSPORT_CCID_ICC_ACTIVE             0x00U
/** bmICCStatus: a card is present and inactive (not powered on). */
#define USB_TRANSPORT_CCID_ICC_INACTIVE           0x01U
/** bmICCStatus: no card is present. */
#define USB_TRANSPORT_CCID_ICC_ABSENT             0x02U
/** bmCommandStatus: processed without error. */
#define USB_TRANSPORT_CCID_COMMAND_PROCESSED      0x00U
/** bmCommandStatus: failed, the reason in bError. */
#define USB_TRANSPORT_CCID_COMMAND_FAILED         0x40U
/** bmCommandStatus: time extension requested, bError holds the multiplier. */
#define USB_TRANSPORT_CCID_COMMAND_TIME_EXTENSION 0x80U
/** @} */

/**
 * @name bError of a failed response
 *
 * A positive value up to the header size is the offset of the field that is wrong.
 * @{
 */
/** The command is not supported. */
#define USB_TRANSPORT_CCID_ERROR_NOT_SUPPORTED 0x00U
/** dwLength is wrong: the message is longer than the reader takes, or the data is cut. */
#define USB_TRANSPORT_CCID_ERROR_BAD_LENGTH    USB_TRANSPORT_CCID_OFFSET_LENGTH
/** The slot does not exist. */
#define USB_TRANSPORT_CCID_ERROR_BAD_SLOT      USB_TRANSPORT_CCID_OFFSET_SLOT
/** The protocol of SetParameters is not offered. */
#define USB_TRANSPORT_CCID_ERROR_BAD_PROTOCOL  USB_TRANSPORT_CCID_OFFSET_PROTOCOL
/** wLevelParameter of XfrBlock is not 0: no chaining of the CCID messages. */
#define USB_TRANSPORT_CCID_ERROR_BAD_LEVEL     USB_TRANSPORT_CCID_OFFSET_LEVEL
/** The card does not answer: no card, a card not powered on, or a token that refused. */
#define USB_TRANSPORT_CCID_ERROR_ICC_MUTE      0xFEU
/** @} */

/** Time extension multiplier of the reader: one more waiting time of the host. */
#define USB_TRANSPORT_CCID_TIME_EXTENSION_MULTIPLIER 1U

/** Protocol number of T=1, the only protocol of the card. */
#define USB_TRANSPORT_CCID_PROTOCOL_T1 1U

/** Size of the protocol data structure of T=1, the data of RDR_to_PC_Parameters. */
#define USB_TRANSPORT_CCID_PARAMETERS_T1_SIZE 7U

/** bmSlotICCState of NotifySlotChange: a card is present in slot 0. */
#define USB_TRANSPORT_CCID_SLOT_PRESENT 0x01U

/** bmSlotICCState of NotifySlotChange: the presence of slot 0 changed. */
#define USB_TRANSPORT_CCID_SLOT_CHANGED 0x02U

/**
 * @name Values of the CCID class descriptor
 * @{
 */
/** Release of the CCID specification: 1.10. */
#define USB_TRANSPORT_CCID_RELEASE         0x0110U
/** Class descriptor type of a smart card device. */
#define USB_TRANSPORT_CCID_DESCRIPTOR_TYPE 0x21U
/** Supported voltages: 5 V, 3 V and 1.8 V, all accepted since the card is virtual. */
#define USB_TRANSPORT_CCID_VOLTAGES        0x07U
/** Supported protocols: T=1 only. */
#define USB_TRANSPORT_CCID_PROTOCOLS       BIT(USB_TRANSPORT_CCID_PROTOCOL_T1)
/** Clock of the card, in kHz: a fixed 4 MHz. */
#define USB_TRANSPORT_CCID_CLOCK_KHZ       4000U
/** Data rate of the card, in bit/s: the clock divided by 372, the default rate. */
#define USB_TRANSPORT_CCID_DATA_RATE       10752U
/** Largest information field of T=1 that the reader takes. */
#define USB_TRANSPORT_CCID_MAX_IFSD        254U
/**
 * Features of the reader: the parameters from the ATR, the activation of the card, its voltage,
 * clock and data rate, and the parameter negotiation are automatic, and the reader exchanges
 * short APDUs. The host sends neither SetParameters nor a PPS.
 */
#define USB_TRANSPORT_CCID_FEATURES        0x0002007EU
/** bClassGetResponse and bClassEnvelope: the class byte of the APDU is echoed. */
#define USB_TRANSPORT_CCID_CLASS_ECHO      0xFFU
/** One busy slot at most. */
#define USB_TRANSPORT_CCID_BUSY_SLOTS      1U
/** @} */

/** Class-specific descriptor of a smart card device (CCID). */
struct usb_transport_ccid_descriptor {
	/** Size of the descriptor: 54 bytes. */
	uint8_t bLength;
	/** USB_TRANSPORT_CCID_DESCRIPTOR_TYPE. */
	uint8_t bDescriptorType;
	/** Release of the CCID specification. */
	uint16_t bcdCCID;
	/** Index of the last slot: 0 for one slot. */
	uint8_t bMaxSlotIndex;
	/** Supported voltages. */
	uint8_t bVoltageSupport;
	/** Supported protocols, one bit per protocol number. */
	uint32_t dwProtocols;
	/** Default clock, in kHz. */
	uint32_t dwDefaultClock;
	/** Largest clock, in kHz. */
	uint32_t dwMaximumClock;
	/** Clocks listed by GET_CLOCK_FREQUENCIES: none. */
	uint8_t bNumClockSupported;
	/** Default data rate, in bit/s. */
	uint32_t dwDataRate;
	/** Largest data rate, in bit/s. */
	uint32_t dwMaxDataRate;
	/** Data rates listed by GET_DATA_RATES: none. */
	uint8_t bNumDataRatesSupported;
	/** Largest information field of T=1. */
	uint32_t dwMaxIFSD;
	/** Synchronous protocols: none. */
	uint32_t dwSynchProtocols;
	/** Mechanical features: none. */
	uint32_t dwMechanical;
	/** Features of the reader. */
	uint32_t dwFeatures;
	/** Longest message, header included. */
	uint32_t dwMaxCCIDMessageLength;
	/** Class byte of the GET RESPONSE that the reader sends itself. */
	uint8_t bClassGetResponse;
	/** Class byte of the ENVELOPE that the reader sends itself. */
	uint8_t bClassEnvelope;
	/** Display of the reader: none. */
	uint16_t wLcdLayout;
	/** PIN pad of the reader: none. */
	uint8_t bPINSupport;
	/** Slots that can be busy at the same time. */
	uint8_t bMaxCCIDBusySlots;
} __packed;

/** Size of the CCID class descriptor. */
#define USB_TRANSPORT_CCID_DESCRIPTOR_SIZE 54U

BUILD_ASSERT(sizeof(struct usb_transport_ccid_descriptor) == USB_TRANSPORT_CCID_DESCRIPTOR_SIZE,
	     "The CCID class descriptor has 54 bytes");

/** Outcome of a packet given to the receiver. */
enum usb_transport_ccid_receive_result {
	/** The message needs more packets. */
	USB_TRANSPORT_CCID_RECEIVE_MORE,
	/** The message is complete in the buffer of the receiver. */
	USB_TRANSPORT_CCID_RECEIVE_COMPLETE,
	/**
	 * The message has ended, but its length does not match dwLength, or it is longer than the
	 * buffer: its data was dropped and its header is in the buffer, for the error response.
	 */
	USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH,
	/** Nothing to answer: a zero-length packet, or a first packet shorter than a header. */
	USB_TRANSPORT_CCID_RECEIVE_IGNORED,
};

/** Receiver of the command messages, from the packets of the bulk OUT endpoint. */
struct usb_transport_ccid_receiver {
	/** Buffer of the message: the header, then the data. */
	uint8_t *buffer;
	/** Size of the buffer. */
	size_t size;
	/** Bytes received for the message, also those dropped. */
	uint64_t received;
	/** Length of the message announced by its header, the header included. */
	uint64_t expected;
	/** A first packet has been received. */
	bool started;
};

/** Slot of the reader, as the host sees it. */
struct usb_transport_ccid_slot {
	/** A card is present: the token is available. */
	bool present;
	/** The host powered the card on, and has not powered it off since. */
	bool powered;
};

/** What the class does with a command, after usb_transport_ccid_slot_handle(). */
enum usb_transport_ccid_action {
	/** Send the response, which is written. */
	USB_TRANSPORT_CCID_ACTION_ANSWER,
	/** Power the card of the token on, then usb_transport_ccid_slot_finish(). */
	USB_TRANSPORT_CCID_ACTION_POWER_ON,
	/** Power the card of the token off, then usb_transport_ccid_slot_finish(). */
	USB_TRANSPORT_CCID_ACTION_POWER_OFF,
	/**
	 * Send the command APDU, the data of the message, to the token, then
	 * usb_transport_ccid_slot_finish().
	 */
	USB_TRANSPORT_CCID_ACTION_TRANSMIT,
};

/**
 * @brief Prepare a receiver on a buffer.
 *
 * @param receiver Receiver.
 * @param buffer   Buffer of the messages, of at least USB_TRANSPORT_CCID_BULK_PACKET_SIZE bytes.
 * @param size     Size of the buffer.
 */
void usb_transport_ccid_receiver_init(struct usb_transport_ccid_receiver *receiver, uint8_t *buffer,
				      size_t size);

/**
 * @brief Forget the message being received: the next packet starts a new one.
 *
 * @param receiver Receiver.
 */
void usb_transport_ccid_receiver_reset(struct usb_transport_ccid_receiver *receiver);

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
				size_t length);

/**
 * @brief Status of the card of the slot (bmICCStatus).
 *
 * @param slot Slot.
 *
 * @return USB_TRANSPORT_CCID_ICC_ACTIVE, USB_TRANSPORT_CCID_ICC_INACTIVE or
 *         USB_TRANSPORT_CCID_ICC_ABSENT.
 */
uint8_t usb_transport_ccid_slot_icc_status(const struct usb_transport_ccid_slot *slot);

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
bool usb_transport_ccid_slot_set_present(struct usb_transport_ccid_slot *slot, bool present);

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
							      size_t *response_length);

/**
 * @brief Length of the data of a message, from its header (dwLength).
 *
 * @param message Header of the message.
 *
 * @return Length of the data after the header.
 */
uint32_t usb_transport_ccid_data_length(const uint8_t *message);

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
					     const uint8_t *message, uint8_t *response);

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
				      uint8_t *response);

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
						    const uint8_t *message, uint8_t *response);

/**
 * @brief Write the notification of a change of the card (RDR_to_PC_NotifySlotChange).
 *
 * @param slot         Slot.
 * @param notification Buffer of USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE_SIZE bytes.
 */
void usb_transport_ccid_slot_write_change(const struct usb_transport_ccid_slot *slot,
					  uint8_t *notification);

#endif /* TESSERA_USB_TRANSPORT_CCID_PROTOCOL_H_ */
