/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service, internal: the password area and the records of the slots.
 *
 * The passwords are kept in the first PASSWORD_SLOT_AREA_SIZE bytes of data zone
 * PASSWORD_SLOT_DATA_ZONE of the secure element. A zone of zeros is a valid area with empty
 * slots.
 *
 * | Offset | Size | Content                                                             |
 * |--------|------|---------------------------------------------------------------------|
 * | 0      | 8    | Area header: format version (0), 7 reserved bytes                   |
 * | 8      | 136  | Record of slot 0                                                    |
 * | 144    | 136  | Record of slot 1                                                    |
 * | 280    | 136  | Record of slot 2                                                    |
 * | 416    | 136  | Record of slot 3                                                    |
 * | 552    | 24   | Reserved, zeros                                                     |
 *
 * Record of a slot, all zeros when the slot is empty:
 *
 * | Offset | Size | Content                                                             |
 * |--------|------|---------------------------------------------------------------------|
 * | 0      | 1    | Flags: bit 0 stored, bit 1 Enter after the complete password        |
 * | 1      | 1    | Size of the password in bytes, 1 to 128                             |
 * | 2      | 1    | Number of characters, 1 to PASSWORD_CHARACTERS_MAX                  |
 * | 3      | 1    | Characters left out without the trusted phone, below the number     |
 * | 4      | 1    | Size of the prefix: the bytes of the characters that are not left   |
 * |        |      | out, typed without the trusted phone                                |
 * | 5      | 1    | Keyboard layout, enum password_layout                               |
 * | 6      | 2    | Reserved, zeros                                                     |
 * | 8      | 128  | Password in UTF-8, then zeros                                       |
 *
 * Every character of the layouts is in Latin-1, so it takes one or two bytes in UTF-8 and a
 * password of PASSWORD_CHARACTERS_MAX characters fits in 128 bytes. The size of the prefix lets
 * the service read only the bytes it types: without the trusted phone, the characters left out
 * never leave the secure element. A record is written whole, in one atomic write.
 */

#ifndef TESSERA_PASSWORD_SLOT_H_
#define TESSERA_PASSWORD_SLOT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/password.h>

/** Data zone of the secure element that holds the password area. */
#define PASSWORD_SLOT_DATA_ZONE 1U

/** Offset of the password area in its data zone. */
#define PASSWORD_SLOT_AREA_OFFSET 0U

/** Size reserved for the password area. */
#define PASSWORD_SLOT_AREA_SIZE 576U

/** Size of the area header. */
#define PASSWORD_SLOT_AREA_HEADER_SIZE 8U

/** Size of the header of a record. */
#define PASSWORD_SLOT_RECORD_HEADER_SIZE 8U

/** Largest UTF-8 encoding of a character of the layouts: Latin-1 takes at most 2 bytes. */
#define PASSWORD_SLOT_CHARACTER_SIZE_MAX 2U

/** Largest password, in bytes. */
#define PASSWORD_SLOT_PASSWORD_SIZE_MAX PASSWORD_SIZE_MAX

/** Size of the record of a slot. */
#define PASSWORD_SLOT_RECORD_SIZE                                                                  \
	(PASSWORD_SLOT_RECORD_HEADER_SIZE + PASSWORD_SLOT_PASSWORD_SIZE_MAX)

/**
 * @brief Offset of the record of a slot in the data zone.
 *
 * @param slot Slot, 0 to PASSWORD_SLOT_COUNT - 1.
 */
#define PASSWORD_SLOT_RECORD_OFFSET(slot)                                                          \
	(PASSWORD_SLOT_AREA_OFFSET + PASSWORD_SLOT_AREA_HEADER_SIZE +                              \
	 ((slot) * PASSWORD_SLOT_RECORD_SIZE))

/**
 * @brief Offset of the password of a slot in the data zone.
 *
 * @param slot Slot, 0 to PASSWORD_SLOT_COUNT - 1.
 */
#define PASSWORD_SLOT_PASSWORD_OFFSET(slot)                                                        \
	(PASSWORD_SLOT_RECORD_OFFSET(slot) + PASSWORD_SLOT_RECORD_HEADER_SIZE)

/** Header of the record of a slot. */
struct password_slot_header {
	/** A password is stored. The other members are 0 when it is not. */
	bool stored;
	/** Settings written with the password. */
	struct password_slot_settings settings;
	/** Size of the password in bytes. */
	uint8_t size;
	/** Number of characters of the password. */
	uint8_t character_count;
	/** Size in bytes of the characters typed without the trusted phone. */
	uint8_t prefix_size;
};

/** What to type from a slot: the first bytes of its password. */
struct password_slot_selection {
	/** Bytes to read from the start of the password. */
	uint8_t size;
	/** Number of characters in these bytes. */
	uint8_t character_count;
	/** Keyboard layout of the host. */
	enum password_layout layout;
	/** Press Enter after them. */
	bool enter;
};

/**
 * @brief Build the area header.
 *
 * @param[out] header Area header, PASSWORD_SLOT_AREA_HEADER_SIZE bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL No output.
 */
int password_slot_encode_area_header(uint8_t *header);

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
int password_slot_check_area_header(const uint8_t *header);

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
				size_t *error_position);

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
int password_slot_decode_header(const uint8_t *bytes, struct password_slot_header *header);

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
			 struct password_slot_selection *selection);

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
				  const uint8_t *text);

#endif /* TESSERA_PASSWORD_SLOT_H_ */
