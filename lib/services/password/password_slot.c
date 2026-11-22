/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service: the password area and the records of the slots.
 *
 * See password_slot.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <tessera/password.h>

#include "password_layout.h"
#include "password_slot.h"

/** Version of the format of the password area. */
#define PASSWORD_SLOT_FORMAT_VERSION 0U

/** Area header: offset of the format version. */
#define PASSWORD_SLOT_AREA_FIELD_VERSION 0U

/** Area header: offset of the first reserved byte. */
#define PASSWORD_SLOT_AREA_FIELD_RESERVED 1U

/** Record: offset of the flags. */
#define PASSWORD_SLOT_FIELD_FLAGS 0U

/** Record: offset of the size of the password. */
#define PASSWORD_SLOT_FIELD_SIZE 1U

/** Record: offset of the number of characters. */
#define PASSWORD_SLOT_FIELD_CHARACTER_COUNT 2U

/** Record: offset of the number of characters left out without the trusted phone. */
#define PASSWORD_SLOT_FIELD_OMITTED_COUNT 3U

/** Record: offset of the size of the prefix. */
#define PASSWORD_SLOT_FIELD_PREFIX_SIZE 4U

/** Record: offset of the keyboard layout. */
#define PASSWORD_SLOT_FIELD_LAYOUT 5U

/** Record: offset of the first reserved byte. */
#define PASSWORD_SLOT_FIELD_RESERVED 6U

/** Flag: a password is stored. */
#define PASSWORD_SLOT_FLAG_STORED BIT(0)

/** Flag: Enter after the complete password. */
#define PASSWORD_SLOT_FLAG_ENTER BIT(1)

/** Mask of a UTF-8 continuation byte, 10xxxxxx. */
#define PASSWORD_SLOT_CONTINUATION_MASK 0xc0U

/** Value of a UTF-8 continuation byte under PASSWORD_SLOT_CONTINUATION_MASK. */
#define PASSWORD_SLOT_CONTINUATION_BYTE 0x80U

BUILD_ASSERT(PASSWORD_SLOT_RECORD_OFFSET(PASSWORD_SLOT_COUNT) <=
		     PASSWORD_SLOT_AREA_OFFSET + PASSWORD_SLOT_AREA_SIZE,
	     "The records of the slots must fit in the password area");
BUILD_ASSERT(PASSWORD_SLOT_PASSWORD_SIZE_MAX ==
		     (PASSWORD_CHARACTERS_MAX * PASSWORD_SLOT_CHARACTER_SIZE_MAX),
	     "A password of the most characters, each of the largest size, must fit");
BUILD_ASSERT(PASSWORD_SLOT_PASSWORD_SIZE_MAX <= UINT8_MAX,
	     "The size of a password must fit in its field of one byte");

/**
 * @brief Tell whether bytes are all zero.
 *
 * @param bytes Bytes.
 * @param size Number of bytes.
 *
 * @retval true  Every byte is zero.
 * @retval false At least one byte is not zero.
 */
static bool password_slot_is_zero(const uint8_t *bytes, size_t size)
{
	for (size_t index = 0U; index < size; index++) {
		if (bytes[index] != 0U) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Tell whether a size in bytes fits a number of characters of the layouts.
 *
 * @param size Size in bytes.
 * @param character_count Number of characters.
 *
 * @retval true  Each character takes 1 to PASSWORD_SLOT_CHARACTER_SIZE_MAX bytes.
 * @retval false The size is too small or too large for the characters.
 */
static bool password_slot_size_fits(size_t size, size_t character_count)
{
	return (size >= character_count) &&
	       (size <= (character_count * PASSWORD_SLOT_CHARACTER_SIZE_MAX));
}

/**
 * @brief Size in bytes of the first characters of a well-formed UTF-8 text.
 *
 * @param text Text, well-formed UTF-8.
 * @param size Size of the text in bytes.
 * @param character_count Number of characters, at most the number of characters of the text.
 *
 * @return Size of the first character_count characters, in bytes.
 *
 * @internal
 * Every byte of well-formed UTF-8 that is not a continuation byte starts a character, so the
 * prefix ends at the start of character number character_count, or at the end of the text.
 * @endinternal
 */
static size_t password_slot_prefix_size(const uint8_t *text, size_t size, size_t character_count)
{
	size_t characters = 0U;

	for (size_t offset = 0U; offset < size; offset++) {
		if ((text[offset] & PASSWORD_SLOT_CONTINUATION_MASK) ==
		    PASSWORD_SLOT_CONTINUATION_BYTE) {
			continue;
		}
		if (characters == character_count) {
			return offset;
		}
		characters++;
	}

	return size;
}

/**
 * @brief Build the area header.
 *
 * @param[out] header Area header, PASSWORD_SLOT_AREA_HEADER_SIZE bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL No output.
 */
int password_slot_encode_area_header(uint8_t *header)
{
	if (header == NULL) {
		return -EINVAL;
	}

	memset(header, 0, PASSWORD_SLOT_AREA_HEADER_SIZE);
	header[PASSWORD_SLOT_AREA_FIELD_VERSION] = PASSWORD_SLOT_FORMAT_VERSION;
	return 0;
}

/**
 * @brief Check the area header.
 *
 * @param header Area header, PASSWORD_SLOT_AREA_HEADER_SIZE bytes.
 *
 * @retval 0        An area of this format.
 * @retval -EINVAL  No header.
 * @retval -EBADMSG Not an area header of this format: unknown version, or reserved bytes other
 *                  than zero.
 */
int password_slot_check_area_header(const uint8_t *header)
{
	if (header == NULL) {
		return -EINVAL;
	}

	if ((header[PASSWORD_SLOT_AREA_FIELD_VERSION] != PASSWORD_SLOT_FORMAT_VERSION) ||
	    !password_slot_is_zero(&header[PASSWORD_SLOT_AREA_FIELD_RESERVED],
				   PASSWORD_SLOT_AREA_HEADER_SIZE -
					   PASSWORD_SLOT_AREA_FIELD_RESERVED)) {
		return -EBADMSG;
	}

	return 0;
}

/**
 * @brief Build the record of a slot from a password and its settings.
 *
 * The password is checked first, and the record is written only when it is valid.
 *
 * @param password Password in UTF-8.
 * @param size Size of the password in bytes.
 * @param settings Settings of the slot. Their layout must type every character of the password.
 * @param[out] record Record, PASSWORD_SLOT_RECORD_SIZE bytes. Unchanged on error.
 * @param[out] error_position On -EILSEQ or -ENOTSUP, the position of the character that fails,
 *                            from 0. Unchanged otherwise. May be NULL.
 *
 * @retval 0         Success.
 * @retval -EINVAL   No such layout in the settings, no password, or no record.
 * @retval -ENODATA  An empty password.
 * @retval -EMSGSIZE More than PASSWORD_CHARACTERS_MAX characters.
 * @retval -EILSEQ   The password is not well-formed UTF-8.
 * @retval -ENOTSUP  The layout does not type a character of the password.
 * @retval -ERANGE   The settings leave out as many characters as the password has, or more.
 */
int password_slot_encode_record(const uint8_t *password, size_t size,
				struct password_slot_settings settings, uint8_t *record,
				size_t *error_position)
{
	size_t character_count = 0U;
	int result;

	if (((size_t)settings.layout >= PASSWORD_LAYOUT_COUNT) || (password == NULL) ||
	    (record == NULL)) {
		return -EINVAL;
	}
	if (size == 0U) {
		return -ENODATA;
	}
	if (size > PASSWORD_SLOT_PASSWORD_SIZE_MAX) {
		return -EMSGSIZE;
	}

	result = password_layout_check(settings.layout, password, size, &character_count);
	if (result != 0) {
		if (error_position != NULL) {
			*error_position = character_count;
		}
		return result;
	}
	if (character_count > PASSWORD_CHARACTERS_MAX) {
		return -EMSGSIZE;
	}
	if (settings.omitted_count >= character_count) {
		return -ERANGE;
	}

	memset(record, 0, PASSWORD_SLOT_RECORD_SIZE);
	record[PASSWORD_SLOT_FIELD_FLAGS] =
		PASSWORD_SLOT_FLAG_STORED | (settings.enter ? PASSWORD_SLOT_FLAG_ENTER : 0U);
	record[PASSWORD_SLOT_FIELD_SIZE] = (uint8_t)size;
	record[PASSWORD_SLOT_FIELD_CHARACTER_COUNT] = (uint8_t)character_count;
	record[PASSWORD_SLOT_FIELD_OMITTED_COUNT] = settings.omitted_count;
	record[PASSWORD_SLOT_FIELD_PREFIX_SIZE] = (uint8_t)password_slot_prefix_size(
		password, size, character_count - settings.omitted_count);
	record[PASSWORD_SLOT_FIELD_LAYOUT] = (uint8_t)settings.layout;
	memcpy(&record[PASSWORD_SLOT_RECORD_HEADER_SIZE], password, size);
	return 0;
}

/**
 * @brief Read and check the header of the record of a slot.
 *
 * @param bytes First PASSWORD_SLOT_RECORD_HEADER_SIZE bytes of the record.
 * @param[out] header Header.
 *
 * @retval 0        Success, for a stored password or an empty slot.
 * @retval -EINVAL  No bytes or no output.
 * @retval -EBADMSG Not the header of a record: unknown flags or layout, a size or a number of
 *                  characters out of range or not consistent with each other, or reserved bytes
 *                  other than zero.
 */
int password_slot_decode_header(const uint8_t *bytes, struct password_slot_header *header)
{
	if ((bytes == NULL) || (header == NULL)) {
		return -EINVAL;
	}

	if (password_slot_is_zero(bytes, PASSWORD_SLOT_RECORD_HEADER_SIZE)) {
		*header = (struct password_slot_header){0};
		return 0;
	}

	uint8_t flags = bytes[PASSWORD_SLOT_FIELD_FLAGS];
	uint8_t size = bytes[PASSWORD_SLOT_FIELD_SIZE];
	uint8_t character_count = bytes[PASSWORD_SLOT_FIELD_CHARACTER_COUNT];
	uint8_t omitted_count = bytes[PASSWORD_SLOT_FIELD_OMITTED_COUNT];
	uint8_t prefix_size = bytes[PASSWORD_SLOT_FIELD_PREFIX_SIZE];
	uint8_t layout = bytes[PASSWORD_SLOT_FIELD_LAYOUT];

	if (((flags & PASSWORD_SLOT_FLAG_STORED) == 0U) ||
	    ((flags & ~(PASSWORD_SLOT_FLAG_STORED | PASSWORD_SLOT_FLAG_ENTER)) != 0U) ||
	    (layout >= PASSWORD_LAYOUT_COUNT) || (character_count == 0U) ||
	    (character_count > PASSWORD_CHARACTERS_MAX) || (omitted_count >= character_count) ||
	    (size > PASSWORD_SLOT_PASSWORD_SIZE_MAX) || (prefix_size > size) ||
	    !password_slot_size_fits(size, character_count) ||
	    !password_slot_size_fits(prefix_size, character_count - omitted_count) ||
	    !password_slot_size_fits(size - prefix_size, omitted_count) ||
	    !password_slot_is_zero(&bytes[PASSWORD_SLOT_FIELD_RESERVED],
				   PASSWORD_SLOT_RECORD_HEADER_SIZE -
					   PASSWORD_SLOT_FIELD_RESERVED)) {
		return -EBADMSG;
	}

	*header = (struct password_slot_header){
		.stored = true,
		.settings.layout = (enum password_layout)layout,
		.settings.omitted_count = omitted_count,
		.settings.enter = (flags & PASSWORD_SLOT_FLAG_ENTER) != 0U,
		.size = size,
		.character_count = character_count,
		.prefix_size = prefix_size,
	};
	return 0;
}

/**
 * @brief Select what to type from a slot.
 *
 * @param header Header of the record of the slot.
 * @param complete The trusted phone is connected: the complete password may be typed.
 * @param[out] selection The bytes to read from the start of the password, their number of
 *                       characters, their keyboard layout, and whether Enter follows them.
 *
 * @retval 0       Success: the complete password with its Enter setting, or the prefix without
 *                 Enter.
 * @retval -EINVAL No header or no output.
 * @retval -ENOENT The slot holds no password.
 * @retval -EACCES The trusted phone is not connected, and the slot leaves out no character: its
 *                 password is typed only while the trusted phone is connected.
 */
int password_slot_select(const struct password_slot_header *header, bool complete,
			 struct password_slot_selection *selection)
{
	if ((header == NULL) || (selection == NULL)) {
		return -EINVAL;
	}
	if (!header->stored) {
		return -ENOENT;
	}

	if (complete) {
		*selection = (struct password_slot_selection){
			.size = header->size,
			.character_count = header->character_count,
			.layout = header->settings.layout,
			.enter = header->settings.enter,
		};
		return 0;
	}

	if (header->settings.omitted_count == 0U) {
		return -EACCES;
	}

	*selection = (struct password_slot_selection){
		.size = header->prefix_size,
		.character_count = header->character_count - header->settings.omitted_count,
		.layout = header->settings.layout,
		.enter = false,
	};
	return 0;
}

/**
 * @brief Check the bytes read for a selection before typing them.
 *
 * @param selection Selection the bytes were read for.
 * @param text Bytes read from the start of the password, selection->size of them.
 *
 * @retval 0        The bytes hold selection->character_count characters that the layout of the
 *                  selection types.
 * @retval -EINVAL  No selection, a selection with no such layout, or no text.
 * @retval -EBADMSG Not the characters of the selection: malformed UTF-8, another number of
 *                  characters, or a character that the layout does not type.
 */
int password_slot_check_selection(const struct password_slot_selection *selection,
				  const uint8_t *text)
{
	size_t character_count = 0U;

	if ((selection == NULL) || ((size_t)selection->layout >= PASSWORD_LAYOUT_COUNT) ||
	    (text == NULL)) {
		return -EINVAL;
	}

	if ((password_layout_check(selection->layout, text, selection->size, &character_count) !=
	     0) ||
	    (character_count != selection->character_count)) {
		return -EBADMSG;
	}

	return 0;
}
