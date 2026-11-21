/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service, internal: the image of the tag content, an NFC Forum Type 5 Tag (T5T)
 * holding the vCard in one NDEF record.
 *
 * The layout is the same on the three ST25DV variants. It uses the first NFC_TAG_CONTENT_SIZE
 * bytes of the user memory, the whole memory of the smallest variant:
 *
 * | Offset | Content                                                                    |
 * |--------|----------------------------------------------------------------------------|
 * | 0      | Capability container (CC): E1 43 3F 01                                     |
 * | 4      | NDEF message TLV: 03, length (1 byte, or FF and 2 bytes from 255), message |
 * |        | Terminator TLV: FE                                                         |
 * |        | 00 up to NFC_TAG_CONTENT_SIZE                                              |
 *
 * Capability container:
 * - E1: NDEF magic number with 1-byte block addresses. Every reader can read the tag with the
 *   basic Read Single and Read Multiple Blocks commands, which reach the first 256 blocks.
 * - 43: mapping version 1.0, read access always, write access never. The tag configuration
 *   forbids RF writes, so readers show the tag as read-only.
 * - 3F: T5T area of 63 x 8 = 504 bytes, the 512 bytes of the smallest variant less the CC.
 * - 01: Read Multiple Blocks supported. Lock Block and special frames are not announced.
 *
 * The message holds one record: TNF media type, type "text/vcard" and the vCard as payload, in a
 * short record (SR) up to 255 bytes of payload. A vCard of length 0 gives an empty message: the
 * tag is formatted but holds no vCard.
 */

#ifndef TESSERA_NFC_TAG_CONTENT_H_
#define TESSERA_NFC_TAG_CONTENT_H_

#include <stddef.h>
#include <stdint.h>

/** Size of the tag content image, from offset 0 of the user memory. */
#define NFC_TAG_CONTENT_SIZE 512U

/** Largest vCard: what fits in the T5T area with the TLV and record headers. */
#define NFC_TAG_CONTENT_VCARD_SIZE_MAX 483U

/**
 * Size of the header of an empty tag content: the CC, an empty NDEF message TLV and the
 * terminator TLV. The image of an empty tag content holds zeros after it.
 */
#define NFC_TAG_CONTENT_EMPTY_HEADER_SIZE 7U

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
int nfc_tag_content_build(const uint8_t *vcard, size_t length, uint8_t *image);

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
int nfc_tag_content_parse(const uint8_t *image, size_t *offset, size_t *length);

#endif /* TESSERA_NFC_TAG_CONTENT_H_ */
