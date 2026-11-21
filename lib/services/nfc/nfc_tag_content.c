/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service: image of the tag content.
 *
 * See nfc_tag_content.h.
 *
 * References: NFC Forum Type 5 Tag Technical Specification 1.0 (capability container and TLV
 * blocks) and NFC Data Exchange Format (NDEF) Technical Specification 1.0 (record layout).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include "nfc_tag_content.h"

/** Size of the capability container. */
#define NFC_TAG_CONTENT_CC_SIZE 4U

/** CC byte 0: NDEF magic number, 1-byte block addresses. */
#define NFC_TAG_CONTENT_CC_MAGIC_NUMBER 0xe1U

/** NDEF magic number of a T5T with 2-byte block addresses, not used by this layout. */
#define NFC_TAG_CONTENT_CC_MAGIC_NUMBER_EXTENDED 0xe2U

/**
 * CC byte 1: mapping version 1.0 (bits 7-4), read access always (3-2), write access never (1-0).
 */
#define NFC_TAG_CONTENT_CC_VERSION_AND_ACCESS 0x43U

/** CC byte 2: size of the T5T area, in units of 8 bytes. */
#define NFC_TAG_CONTENT_CC_AREA_SIZE ((NFC_TAG_CONTENT_SIZE - NFC_TAG_CONTENT_CC_SIZE) / 8U)

/** CC byte 3: Read Multiple Blocks supported. */
#define NFC_TAG_CONTENT_CC_FEATURES 0x01U

/** Offset of the first byte after the T5T area. */
#define NFC_TAG_CONTENT_AREA_END (NFC_TAG_CONTENT_CC_SIZE + (8U * NFC_TAG_CONTENT_CC_AREA_SIZE))

/** Type of the TLV block that holds the NDEF message. */
#define NFC_TAG_CONTENT_TLV_NDEF_MESSAGE 0x03U
/** Type of the terminator TLV block. */
#define NFC_TAG_CONTENT_TLV_TERMINATOR   0xfeU

/** First byte of a 3-byte TLV length field, used for lengths from 255. */
#define NFC_TAG_CONTENT_TLV_LONG_LENGTH 0xffU

/** Size of the type and length fields of a TLV block with a 1-byte length. */
#define NFC_TAG_CONTENT_TLV_SHORT_HEADER_SIZE 2U
/** Size of the type and length fields of a TLV block with a 3-byte length. */
#define NFC_TAG_CONTENT_TLV_LONG_HEADER_SIZE  4U

/** NDEF record header: Message Begin flag. */
#define NFC_TAG_CONTENT_RECORD_MESSAGE_BEGIN  BIT(7)
/** NDEF record header: Message End flag. */
#define NFC_TAG_CONTENT_RECORD_MESSAGE_END    BIT(6)
/** NDEF record header: Short Record flag, a 1-byte payload length. */
#define NFC_TAG_CONTENT_RECORD_SHORT_RECORD   BIT(4)
/** NDEF record header: type name format of a media type (RFC 2046). */
#define NFC_TAG_CONTENT_RECORD_TNF_MEDIA_TYPE 0x02U

/** Largest payload of a short record: its payload length field has 1 byte. */
#define NFC_TAG_CONTENT_RECORD_SHORT_PAYLOAD_MAX 255U

/** Record type: the media type of a vCard. */
static const char nfc_tag_content_record_type[] = "text/vcard";

/** Length of the record type, without the string terminator. */
#define NFC_TAG_CONTENT_RECORD_TYPE_LENGTH (sizeof(nfc_tag_content_record_type) - 1U)

/** Size of the header of a short record: flags, type length, 1-byte payload length and type. */
#define NFC_TAG_CONTENT_RECORD_SHORT_HEADER_SIZE (3U + NFC_TAG_CONTENT_RECORD_TYPE_LENGTH)
/** Size of the header of a long record: flags, type length, 4-byte payload length and type. */
#define NFC_TAG_CONTENT_RECORD_LONG_HEADER_SIZE  (6U + NFC_TAG_CONTENT_RECORD_TYPE_LENGTH)

/** Capability container, the first 4 bytes of the tag content. */
static const uint8_t nfc_tag_content_capability_container[NFC_TAG_CONTENT_CC_SIZE] = {
	NFC_TAG_CONTENT_CC_MAGIC_NUMBER,
	NFC_TAG_CONTENT_CC_VERSION_AND_ACCESS,
	NFC_TAG_CONTENT_CC_AREA_SIZE,
	NFC_TAG_CONTENT_CC_FEATURES,
};

BUILD_ASSERT(NFC_TAG_CONTENT_CC_AREA_SIZE <= UINT8_MAX, "T5T area too large for a 4-byte CC");

/* The longest vCard, with a 3-byte TLV length, a long record and the terminator TLV. */
BUILD_ASSERT((NFC_TAG_CONTENT_CC_SIZE + NFC_TAG_CONTENT_TLV_LONG_HEADER_SIZE +
	      NFC_TAG_CONTENT_RECORD_LONG_HEADER_SIZE + NFC_TAG_CONTENT_VCARD_SIZE_MAX + 1U) ==
		     NFC_TAG_CONTENT_AREA_END,
	     "NFC_TAG_CONTENT_VCARD_SIZE_MAX does not fill the T5T area");

BUILD_ASSERT(NFC_TAG_CONTENT_EMPTY_HEADER_SIZE ==
		     (NFC_TAG_CONTENT_CC_SIZE + NFC_TAG_CONTENT_TLV_SHORT_HEADER_SIZE + 1U),
	     "NFC_TAG_CONTENT_EMPTY_HEADER_SIZE does not match the empty layout");

/**
 * @brief First byte of the record header.
 *
 * @param short_record true for a short record.
 *
 * @return Message begin, message end, the short record flag if requested, and TNF media type.
 */
static uint8_t nfc_tag_content_record_flags(bool short_record)
{
	uint8_t flags = NFC_TAG_CONTENT_RECORD_MESSAGE_BEGIN | NFC_TAG_CONTENT_RECORD_MESSAGE_END |
			NFC_TAG_CONTENT_RECORD_TNF_MEDIA_TYPE;

	if (short_record) {
		flags |= NFC_TAG_CONTENT_RECORD_SHORT_RECORD;
	}

	return flags;
}

/**
 * @brief Write the type and length fields of the NDEF message TLV.
 *
 * @param[out] buffer Destination, NFC_TAG_CONTENT_TLV_LONG_HEADER_SIZE bytes at least.
 * @param message_length Length of the NDEF message.
 *
 * @return Number of bytes written.
 */
static size_t nfc_tag_content_put_tlv_header(uint8_t *buffer, size_t message_length)
{
	buffer[0] = NFC_TAG_CONTENT_TLV_NDEF_MESSAGE;

	if (message_length < NFC_TAG_CONTENT_TLV_LONG_LENGTH) {
		buffer[1] = (uint8_t)message_length;
		return NFC_TAG_CONTENT_TLV_SHORT_HEADER_SIZE;
	}

	buffer[1] = NFC_TAG_CONTENT_TLV_LONG_LENGTH;
	sys_put_be16((uint16_t)message_length, &buffer[2]);

	return NFC_TAG_CONTENT_TLV_LONG_HEADER_SIZE;
}

/**
 * @brief Write the header of the vCard record.
 *
 * @param[out] buffer Destination, NFC_TAG_CONTENT_RECORD_LONG_HEADER_SIZE bytes at least.
 * @param payload_length Length of the vCard, 1 or more.
 *
 * @return Number of bytes written.
 */
static size_t nfc_tag_content_put_record_header(uint8_t *buffer, size_t payload_length)
{
	const bool short_record = payload_length <= NFC_TAG_CONTENT_RECORD_SHORT_PAYLOAD_MAX;
	size_t size;

	buffer[0] = nfc_tag_content_record_flags(short_record);
	buffer[1] = (uint8_t)NFC_TAG_CONTENT_RECORD_TYPE_LENGTH;

	if (short_record) {
		buffer[2] = (uint8_t)payload_length;
		size = NFC_TAG_CONTENT_RECORD_SHORT_HEADER_SIZE;
	} else {
		sys_put_be32((uint32_t)payload_length, &buffer[2]);
		size = NFC_TAG_CONTENT_RECORD_LONG_HEADER_SIZE;
	}

	(void)memcpy(&buffer[size - NFC_TAG_CONTENT_RECORD_TYPE_LENGTH],
		     nfc_tag_content_record_type, NFC_TAG_CONTENT_RECORD_TYPE_LENGTH);

	return size;
}

/**
 * @brief Build the image of the tag content for a vCard.
 *
 * @param vcard vCard, the payload of the NDEF record. May be NULL if length is 0.
 * @param length Length of the vCard in bytes, 0 to NFC_TAG_CONTENT_VCARD_SIZE_MAX. 0 gives an
 *               empty NDEF message.
 * @param[out] image Image of the tag content, NFC_TAG_CONTENT_SIZE bytes.
 *
 * @retval 0         Success.
 * @retval -EINVAL   vcard is NULL with a length other than 0.
 * @retval -EMSGSIZE The vCard is longer than NFC_TAG_CONTENT_VCARD_SIZE_MAX. image is unchanged.
 */
int nfc_tag_content_build(const uint8_t *vcard, size_t length, uint8_t *image)
{
	size_t message_length = 0U;
	size_t offset;

	if ((vcard == NULL) && (length != 0U)) {
		return -EINVAL;
	}
	if (length > NFC_TAG_CONTENT_VCARD_SIZE_MAX) {
		return -EMSGSIZE;
	}

	if (length != 0U) {
		message_length = length + ((length <= NFC_TAG_CONTENT_RECORD_SHORT_PAYLOAD_MAX)
						   ? NFC_TAG_CONTENT_RECORD_SHORT_HEADER_SIZE
						   : NFC_TAG_CONTENT_RECORD_LONG_HEADER_SIZE);
	}

	(void)memset(image, 0, NFC_TAG_CONTENT_SIZE);
	(void)memcpy(image, nfc_tag_content_capability_container, NFC_TAG_CONTENT_CC_SIZE);
	offset = NFC_TAG_CONTENT_CC_SIZE;
	offset += nfc_tag_content_put_tlv_header(&image[offset], message_length);

	if (length != 0U) {
		offset += nfc_tag_content_put_record_header(&image[offset], length);
		(void)memcpy(&image[offset], vcard, length);
		offset += length;
	}

	image[offset] = NFC_TAG_CONTENT_TLV_TERMINATOR;

	return 0;
}

/**
 * @brief Check the vCard record that fills an NDEF message.
 *
 * @param record First byte of the record.
 * @param message_length Length of the NDEF message, 1 or more.
 * @param[out] header_size Size of the record header: the offset of the payload in the record.
 *
 * @retval 0        The message is one vCard record, as nfc_tag_content_build() writes it.
 * @retval -EBADMSG Any other content.
 */
static int nfc_tag_content_check_record(const uint8_t *record, size_t message_length,
					size_t *header_size)
{
	const bool short_record = (record[0] & NFC_TAG_CONTENT_RECORD_SHORT_RECORD) != 0U;
	size_t payload_length;

	*header_size = short_record ? NFC_TAG_CONTENT_RECORD_SHORT_HEADER_SIZE
				    : NFC_TAG_CONTENT_RECORD_LONG_HEADER_SIZE;

	/* The payload holds one byte at least: an empty vCard is an empty message. */
	if (message_length <= *header_size) {
		return -EBADMSG;
	}
	if ((record[0] != nfc_tag_content_record_flags(short_record)) ||
	    (record[1] != NFC_TAG_CONTENT_RECORD_TYPE_LENGTH)) {
		return -EBADMSG;
	}

	payload_length = short_record ? record[2] : sys_get_be32(&record[2]);

	if ((payload_length != (message_length - *header_size)) ||
	    (short_record != (payload_length <= NFC_TAG_CONTENT_RECORD_SHORT_PAYLOAD_MAX))) {
		return -EBADMSG;
	}
	if (memcmp(&record[*header_size - NFC_TAG_CONTENT_RECORD_TYPE_LENGTH],
		   nfc_tag_content_record_type, NFC_TAG_CONTENT_RECORD_TYPE_LENGTH) != 0) {
		return -EBADMSG;
	}

	return 0;
}

/**
 * @brief Find the vCard in an image of the tag content.
 *
 * Accepts only the layout that nfc_tag_content_build() produces, so that every byte of the
 * header is checked before it is used. The bytes after the terminator TLV are not checked.
 *
 * @param image Image of the tag content, NFC_TAG_CONTENT_SIZE bytes read from the tag.
 * @param[out] offset Offset of the vCard in the image.
 * @param[out] length Length of the vCard in bytes. 0 for an empty NDEF message.
 *
 * @retval 0        Success.
 * @retval -ENODATA The image has no capability container: its first byte is not an NDEF magic
 *                  number (E1 or E2), as on a factory-new tag.
 * @retval -EBADMSG The image does not have the layout of nfc_tag_content_build().
 */
int nfc_tag_content_parse(const uint8_t *image, size_t *offset, size_t *length)
{
	size_t message_offset;
	size_t message_length;
	size_t header_size;
	int result;

	if ((image[0] != NFC_TAG_CONTENT_CC_MAGIC_NUMBER) &&
	    (image[0] != NFC_TAG_CONTENT_CC_MAGIC_NUMBER_EXTENDED)) {
		return -ENODATA;
	}
	if ((memcmp(image, nfc_tag_content_capability_container, NFC_TAG_CONTENT_CC_SIZE) != 0) ||
	    (image[NFC_TAG_CONTENT_CC_SIZE] != NFC_TAG_CONTENT_TLV_NDEF_MESSAGE)) {
		return -EBADMSG;
	}

	if (image[NFC_TAG_CONTENT_CC_SIZE + 1U] != NFC_TAG_CONTENT_TLV_LONG_LENGTH) {
		message_length = image[NFC_TAG_CONTENT_CC_SIZE + 1U];
		message_offset = NFC_TAG_CONTENT_CC_SIZE + NFC_TAG_CONTENT_TLV_SHORT_HEADER_SIZE;
	} else {
		message_length = sys_get_be16(&image[NFC_TAG_CONTENT_CC_SIZE + 2U]);
		message_offset = NFC_TAG_CONTENT_CC_SIZE + NFC_TAG_CONTENT_TLV_LONG_HEADER_SIZE;
		/* A 3-byte length field holds lengths from 255 only. */
		if (message_length < NFC_TAG_CONTENT_TLV_LONG_LENGTH) {
			return -EBADMSG;
		}
	}

	/* The message and the terminator TLV end inside the T5T area. */
	if ((message_length >= (NFC_TAG_CONTENT_AREA_END - message_offset)) ||
	    (image[message_offset + message_length] != NFC_TAG_CONTENT_TLV_TERMINATOR)) {
		return -EBADMSG;
	}

	if (message_length == 0U) {
		*offset = message_offset;
		*length = 0U;
		return 0;
	}

	result = nfc_tag_content_check_record(&image[message_offset], message_length, &header_size);
	if (result != 0) {
		return result;
	}

	*offset = message_offset + header_size;
	*length = message_length - header_size;

	return 0;
}
