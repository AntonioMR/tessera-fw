/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the discoverable credentials in the FIDO area.
 *
 * See security_key_resident.h. Each search reads the records one by one: no copy of the FIDO area
 * stays in RAM.
 *
 * Reference: CTAP 2.1, sections 6.1.2 (a discoverable credential replaces the one of the same
 * relying party and user) and 6.8.7 (truncation of relying party identifiers); WebAuthn level 2,
 * section 6.4.1 (string truncation).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include "security_key_credential.h"
#include "security_key_resident.h"
#include "security_key_store.h"

/** Offset of the state. */
#define SECURITY_KEY_RESIDENT_STATE_OFFSET 0U

/** Offset of the flags. */
#define SECURITY_KEY_RESIDENT_FLAGS_OFFSET 1U

/** Offset of the sequence number. */
#define SECURITY_KEY_RESIDENT_SEQUENCE_OFFSET 2U

/** Offset of the credential ID. */
#define SECURITY_KEY_RESIDENT_ID_OFFSET 6U

/** Offset of rpIdHash. */
#define SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_HASH_OFFSET                                         \
	(SECURITY_KEY_RESIDENT_ID_OFFSET + SECURITY_KEY_CREDENTIAL_ID_SIZE)

/** Offset of the length of user.id. */
#define SECURITY_KEY_RESIDENT_USER_ID_OFFSET                                                       \
	(SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_HASH_OFFSET +                                      \
	 SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE)

/** Offset of the length of rp.id. */
#define SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_OFFSET                                              \
	(SECURITY_KEY_RESIDENT_USER_ID_OFFSET + 1U + SECURITY_KEY_CTAP_USER_ID_SIZE_MAX)

/** Offset of the length of user.name. */
#define SECURITY_KEY_RESIDENT_USER_NAME_OFFSET                                                     \
	(SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_OFFSET + 1U +                                      \
	 SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_SIZE_MAX)

/** Offset of the length of user.displayName. */
#define SECURITY_KEY_RESIDENT_USER_DISPLAY_NAME_OFFSET                                             \
	(SECURITY_KEY_RESIDENT_USER_NAME_OFFSET + 1U + SECURITY_KEY_RESIDENT_NAME_SIZE_MAX)

/** Size of a record that the layout fills. */
#define SECURITY_KEY_RESIDENT_RECORD_SIZE                                                          \
	(SECURITY_KEY_RESIDENT_USER_DISPLAY_NAME_OFFSET + 1U + SECURITY_KEY_RESIDENT_NAME_SIZE_MAX)

/** Mask of the two high bits of a UTF-8 byte. */
#define SECURITY_KEY_RESIDENT_UTF8_HIGH_BITS 0xC0U

/** The two high bits of a UTF-8 continuation byte. */
#define SECURITY_KEY_RESIDENT_UTF8_CONTINUATION 0x80U

/** Separator of the protocol of a relying party identifier. */
#define SECURITY_KEY_RESIDENT_PROTOCOL_SEPARATOR ':'

BUILD_ASSERT(SECURITY_KEY_RESIDENT_RECORD_SIZE == SECURITY_KEY_STORE_RECORD_SIZE,
	     "The layout fills a record of the FIDO area");
BUILD_ASSERT(SECURITY_KEY_STORE_RECORD_COUNT <= UINT8_MAX, "An index fits in a byte");

/** U+2026, the ellipsis that replaces the middle of a truncated relying party identifier. */
static const uint8_t security_key_resident_ellipsis[] = {0xE2, 0x80, 0xA6};

/**
 * @brief Write a field: its length, then its bytes, zeros after them.
 *
 * @param[out] field The field in the record: its length byte first.
 * @param data Bytes.
 * @param size Number of bytes, at most size_max.
 * @param size_max Room of the field.
 */
static void security_key_resident_put_field(uint8_t *field, const uint8_t *data, size_t size,
					    size_t size_max)
{
	field[0] = (uint8_t)size;
	(void)memset(&field[1], 0, size_max);
	if (size != 0U) {
		(void)memcpy(&field[1], data, size);
	}
}

/**
 * @brief Read a field: its length, then its bytes.
 *
 * @param field The field in the record: its length byte first.
 * @param[out] data Bytes.
 * @param[out] size Number of bytes.
 * @param size_max Room of the field.
 *
 * @retval true  A length within the room.
 * @retval false A length out of range.
 */
static bool security_key_resident_get_field(const uint8_t *field, uint8_t *data, size_t *size,
					    size_t size_max)
{
	if (field[0] > size_max) {
		return false;
	}
	*size = field[0];
	(void)memcpy(data, &field[1], size_max);

	return true;
}

/**
 * @brief Write the bytes of a record.
 *
 * @param resident Discoverable credential.
 * @param[out] bytes Bytes, SECURITY_KEY_STORE_RECORD_SIZE.
 */
void security_key_resident_encode(const struct security_key_resident *resident, uint8_t *bytes)
{
	bytes[SECURITY_KEY_RESIDENT_STATE_OFFSET] = SECURITY_KEY_RESIDENT_USED;
	bytes[SECURITY_KEY_RESIDENT_FLAGS_OFFSET] = resident->flags;
	sys_put_be32(resident->sequence, &bytes[SECURITY_KEY_RESIDENT_SEQUENCE_OFFSET]);
	(void)memcpy(&bytes[SECURITY_KEY_RESIDENT_ID_OFFSET], resident->id, sizeof(resident->id));
	(void)memcpy(&bytes[SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_HASH_OFFSET],
		     resident->relying_party_id_hash, sizeof(resident->relying_party_id_hash));
	security_key_resident_put_field(&bytes[SECURITY_KEY_RESIDENT_USER_ID_OFFSET],
					resident->user_id, resident->user_id_size,
					sizeof(resident->user_id));
	security_key_resident_put_field(&bytes[SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_OFFSET],
					resident->relying_party_id, resident->relying_party_id_size,
					sizeof(resident->relying_party_id));
	security_key_resident_put_field(&bytes[SECURITY_KEY_RESIDENT_USER_NAME_OFFSET],
					resident->user_name, resident->user_name_size,
					sizeof(resident->user_name));
	security_key_resident_put_field(
		&bytes[SECURITY_KEY_RESIDENT_USER_DISPLAY_NAME_OFFSET], resident->user_display_name,
		resident->user_display_name_size, sizeof(resident->user_display_name));
}

/**
 * @brief Tell whether bytes are all 0.
 *
 * @param bytes Bytes.
 * @param size Number of bytes.
 *
 * @retval true  All 0.
 * @retval false Another value.
 */
static bool security_key_resident_is_zero(const uint8_t *bytes, size_t size)
{
	uint8_t any = 0U;

	for (size_t index = 0U; index < size; index++) {
		any |= bytes[index];
	}

	return any == 0U;
}

/**
 * @brief Read a record from its bytes.
 *
 * @param bytes Bytes, SECURITY_KEY_STORE_RECORD_SIZE.
 * @param[out] resident Discoverable credential.
 *
 * @retval 0        A discoverable credential.
 * @retval -ENOENT  A free record.
 * @retval -EBADMSG Another state, or a length out of range.
 */
int security_key_resident_decode(const uint8_t *bytes, struct security_key_resident *resident)
{
	(void)memset(resident, 0, sizeof(*resident));

	if (bytes[SECURITY_KEY_RESIDENT_STATE_OFFSET] == SECURITY_KEY_RESIDENT_FREE) {
		return security_key_resident_is_zero(bytes, SECURITY_KEY_STORE_RECORD_SIZE)
			       ? -ENOENT
			       : -EBADMSG;
	}
	if (bytes[SECURITY_KEY_RESIDENT_STATE_OFFSET] != SECURITY_KEY_RESIDENT_USED) {
		return -EBADMSG;
	}

	resident->flags = bytes[SECURITY_KEY_RESIDENT_FLAGS_OFFSET];
	resident->sequence = sys_get_be32(&bytes[SECURITY_KEY_RESIDENT_SEQUENCE_OFFSET]);
	(void)memcpy(resident->id, &bytes[SECURITY_KEY_RESIDENT_ID_OFFSET], sizeof(resident->id));
	(void)memcpy(resident->relying_party_id_hash,
		     &bytes[SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_HASH_OFFSET],
		     sizeof(resident->relying_party_id_hash));

	if (!security_key_resident_get_field(&bytes[SECURITY_KEY_RESIDENT_USER_ID_OFFSET],
					     resident->user_id, &resident->user_id_size,
					     sizeof(resident->user_id)) ||
	    !security_key_resident_get_field(&bytes[SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_OFFSET],
					     resident->relying_party_id,
					     &resident->relying_party_id_size,
					     sizeof(resident->relying_party_id)) ||
	    !security_key_resident_get_field(&bytes[SECURITY_KEY_RESIDENT_USER_NAME_OFFSET],
					     resident->user_name, &resident->user_name_size,
					     sizeof(resident->user_name)) ||
	    !security_key_resident_get_field(&bytes[SECURITY_KEY_RESIDENT_USER_DISPLAY_NAME_OFFSET],
					     resident->user_display_name,
					     &resident->user_display_name_size,
					     sizeof(resident->user_display_name))) {
		(void)memset(resident, 0, sizeof(*resident));
		return -EBADMSG;
	}

	return 0;
}

/**
 * @brief Size of a text truncated to a size, without splitting a UTF-8 character.
 *
 * @param text Text.
 * @param size Size of the text.
 * @param size_max Most bytes kept.
 *
 * @return Bytes kept.
 */
size_t security_key_resident_truncate_text(const uint8_t *text, size_t size, size_t size_max)
{
	size_t kept = size_max;

	if (size <= size_max) {
		return size;
	}

	/* The byte after the cut must start a character. */
	while ((kept > 0U) && ((text[kept] & SECURITY_KEY_RESIDENT_UTF8_HIGH_BITS) ==
			       SECURITY_KEY_RESIDENT_UTF8_CONTINUATION)) {
		kept--;
	}

	return kept;
}

/**
 * @brief Set the user names of a credential, truncated.
 *
 * @param resident Discoverable credential.
 * @param name user.name; NULL data for none.
 * @param display_name user.displayName; NULL data for none.
 */
void security_key_resident_set_names(struct security_key_resident *resident,
				     const struct security_key_ctap_bytes *name,
				     const struct security_key_ctap_bytes *display_name)
{
	(void)memset(resident->user_name, 0, sizeof(resident->user_name));
	(void)memset(resident->user_display_name, 0, sizeof(resident->user_display_name));
	resident->user_name_size = 0U;
	resident->user_display_name_size = 0U;

	if (name->data != NULL) {
		resident->user_name_size = security_key_resident_truncate_text(
			name->data, name->size, sizeof(resident->user_name));
		(void)memcpy(resident->user_name, name->data, resident->user_name_size);
	}
	if (display_name->data != NULL) {
		resident->user_display_name_size =
			security_key_resident_truncate_text(display_name->data, display_name->size,
							    sizeof(resident->user_display_name));
		(void)memcpy(resident->user_display_name, display_name->data,
			     resident->user_display_name_size);
	}
}

/**
 * @brief Set the relying party identifier of a credential, truncated as CTAP 2.1, section 6.8.7
 * asks: the protocol up to its first colon, U+2026, then the end of the identifier, in
 * SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_SIZE_MAX bytes.
 *
 * A protocol too long to leave room for the ellipsis and one byte gives the first bytes of the
 * identifier alone.
 *
 * @param resident Discoverable credential.
 * @param identifier rp.id.
 * @param size Size of rp.id.
 */
void security_key_resident_set_relying_party_id(struct security_key_resident *resident,
						const uint8_t *identifier, size_t size)
{
	const size_t room = sizeof(resident->relying_party_id);
	size_t protocol = 0U;
	size_t tail_start;
	size_t offset;

	(void)memset(resident->relying_party_id, 0, room);

	if (size <= room) {
		(void)memcpy(resident->relying_party_id, identifier, size);
		resident->relying_party_id_size = size;
		return;
	}

	for (size_t index = 0U; index < size; index++) {
		if (identifier[index] == (uint8_t)SECURITY_KEY_RESIDENT_PROTOCOL_SEPARATOR) {
			protocol = index + 1U;
			break;
		}
	}
	if ((protocol + sizeof(security_key_resident_ellipsis)) >= room) {
		resident->relying_party_id_size =
			security_key_resident_truncate_text(identifier, size, room);
		(void)memcpy(resident->relying_party_id, identifier,
			     resident->relying_party_id_size);
		return;
	}

	/* The end of the identifier, from the start of a character. */
	tail_start = size - (room - protocol - sizeof(security_key_resident_ellipsis));
	while ((tail_start < size) &&
	       ((identifier[tail_start] & SECURITY_KEY_RESIDENT_UTF8_HIGH_BITS) ==
		SECURITY_KEY_RESIDENT_UTF8_CONTINUATION)) {
		tail_start++;
	}

	(void)memcpy(resident->relying_party_id, identifier, protocol);
	offset = protocol;
	(void)memcpy(&resident->relying_party_id[offset], security_key_resident_ellipsis,
		     sizeof(security_key_resident_ellipsis));
	offset += sizeof(security_key_resident_ellipsis);
	(void)memcpy(&resident->relying_party_id[offset], &identifier[tail_start],
		     size - tail_start);
	resident->relying_party_id_size = offset + (size - tail_start);
}

/**
 * @brief Read a discoverable credential.
 *
 * @param index Index of its record.
 * @param[out] resident Discoverable credential.
 *
 * @retval 0       Read.
 * @retval -ENOENT A free record.
 * @retval other   An error of the top of this file.
 */
int security_key_resident_read(size_t index, struct security_key_resident *resident)
{
	uint8_t bytes[SECURITY_KEY_STORE_RECORD_SIZE];
	int result = security_key_store_read_record(index, bytes);

	if (result == 0) {
		result = security_key_resident_decode(bytes, resident);
	} else {
		(void)memset(resident, 0, sizeof(*resident));
	}

	return result;
}

/** What a scan of the records found. */
struct security_key_resident_scan {
	/** Index of the credential of the same user, or SECURITY_KEY_STORE_RECORD_COUNT. */
	size_t same_user;
	/** Index of the first free record, or SECURITY_KEY_STORE_RECORD_COUNT. */
	size_t free;
	/** Highest sequence number. */
	uint32_t sequence;
};

/**
 * @brief Read every record: find the credential of a relying party and a user, the first free
 * record, and the highest sequence number.
 *
 * @param relying_party_id_hash rpIdHash.
 * @param user_id user.id.
 * @param user_id_size Size of user.id.
 * @param[out] scan What the scan found.
 *
 * @return 0, or an error of the top of this file.
 */
static int security_key_resident_scan(const uint8_t *relying_party_id_hash, const uint8_t *user_id,
				      size_t user_id_size, struct security_key_resident_scan *scan)
{
	struct security_key_resident resident;

	scan->same_user = SECURITY_KEY_STORE_RECORD_COUNT;
	scan->free = SECURITY_KEY_STORE_RECORD_COUNT;
	scan->sequence = 0U;

	for (size_t index = 0U; index < SECURITY_KEY_STORE_RECORD_COUNT; index++) {
		const int result = security_key_resident_read(index, &resident);

		if (result == -ENOENT) {
			scan->free = MIN(scan->free, index);
			continue;
		}
		if (result != 0) {
			return result;
		}
		scan->sequence = MAX(scan->sequence, resident.sequence);
		if ((memcmp(resident.relying_party_id_hash, relying_party_id_hash,
			    sizeof(resident.relying_party_id_hash)) == 0) &&
		    (resident.user_id_size == user_id_size) &&
		    (memcmp(resident.user_id, user_id, user_id_size) == 0)) {
			scan->same_user = index;
		}
	}

	return 0;
}

/**
 * @brief Tell whether a credential of a relying party and a user can be saved: the credential of
 * the same user is replaced, or a record is free.
 *
 * @param relying_party_id_hash rpIdHash.
 * @param user_id user.id.
 * @param user_id_size Size of user.id.
 *
 * @retval 0       Room.
 * @retval -ENOSPC No room.
 * @retval other   An error of the top of this file.
 */
int security_key_resident_check_room(const uint8_t *relying_party_id_hash, const uint8_t *user_id,
				     size_t user_id_size)
{
	struct security_key_resident_scan scan;
	const int result =
		security_key_resident_scan(relying_party_id_hash, user_id, user_id_size, &scan);

	if (result != 0) {
		return result;
	}

	return ((scan.same_user < SECURITY_KEY_STORE_RECORD_COUNT) ||
		(scan.free < SECURITY_KEY_STORE_RECORD_COUNT))
		       ? 0
		       : -ENOSPC;
}

/**
 * @brief Save a new discoverable credential: it replaces the credential of the same relying party
 * and user, or takes a free record. Its sequence number follows the highest one.
 *
 * @param resident Discoverable credential; its sequence number is set here.
 *
 * @retval 0       Saved.
 * @retval -ENOSPC No room.
 * @retval other   An error of the top of this file.
 */
int security_key_resident_save(struct security_key_resident *resident)
{
	struct security_key_resident_scan scan;
	size_t index;
	int result = security_key_resident_scan(resident->relying_party_id_hash, resident->user_id,
						resident->user_id_size, &scan);

	if (result != 0) {
		return result;
	}

	index = (scan.same_user < SECURITY_KEY_STORE_RECORD_COUNT) ? scan.same_user : scan.free;
	if (index == SECURITY_KEY_STORE_RECORD_COUNT) {
		return -ENOSPC;
	}
	resident->sequence = scan.sequence + 1U;

	return security_key_resident_update(index, resident);
}

/**
 * @brief Write a discoverable credential back to its record, its user changed.
 *
 * @param index Index of its record.
 * @param resident Discoverable credential.
 *
 * @return 0, or an error of the top of this file.
 */
int security_key_resident_update(size_t index, const struct security_key_resident *resident)
{
	uint8_t bytes[SECURITY_KEY_STORE_RECORD_SIZE];

	security_key_resident_encode(resident, bytes);

	return security_key_store_write_record(index, bytes);
}

/**
 * @brief Delete a discoverable credential: its record becomes free.
 *
 * @param index Index of its record.
 *
 * @return 0, or an error of the top of this file.
 */
int security_key_resident_delete(size_t index)
{
	static const uint8_t free_record[SECURITY_KEY_STORE_RECORD_SIZE];

	return security_key_store_write_record(index, free_record);
}

/**
 * @brief List the discoverable credentials of a relying party, or all, the latest first.
 *
 * @param relying_party_id_hash rpIdHash, or NULL for every relying party.
 * @param protection_max Highest credProtect level listed: a credential of a higher level is left
 *        out.
 * @param[out] indices Indices of their records, SECURITY_KEY_STORE_RECORD_COUNT of room.
 * @param[out] count Number of credentials.
 *
 * @return 0, or an error of the top of this file.
 */
int security_key_resident_list(const uint8_t *relying_party_id_hash, uint32_t protection_max,
			       uint8_t *indices, size_t *count)
{
	struct security_key_resident resident;
	uint32_t sequences[SECURITY_KEY_STORE_RECORD_COUNT];

	*count = 0U;
	for (size_t index = 0U; index < SECURITY_KEY_STORE_RECORD_COUNT; index++) {
		const int result = security_key_resident_read(index, &resident);
		size_t position;

		if (result == -ENOENT) {
			continue;
		}
		if (result != 0) {
			*count = 0U;
			return result;
		}
		if (((relying_party_id_hash != NULL) &&
		     (memcmp(resident.relying_party_id_hash, relying_party_id_hash,
			     sizeof(resident.relying_party_id_hash)) != 0)) ||
		    (security_key_credential_protection(resident.id) > protection_max)) {
			continue;
		}

		/* Insertion by decreasing sequence number. */
		position = *count;
		while ((position > 0U) && (sequences[position - 1U] < resident.sequence)) {
			sequences[position] = sequences[position - 1U];
			indices[position] = indices[position - 1U];
			position--;
		}
		sequences[position] = resident.sequence;
		indices[position] = (uint8_t)index;
		(*count)++;
	}

	return 0;
}

/**
 * @brief Find a discoverable credential by its ID.
 *
 * @param id Credential ID.
 * @param size Size of the credential ID.
 * @param[out] index Index of its record.
 * @param[out] resident Discoverable credential.
 *
 * @retval 0       Found.
 * @retval -ENOENT None.
 * @retval other   An error of the top of this file.
 */
int security_key_resident_find_id(const uint8_t *id, size_t size, size_t *index,
				  struct security_key_resident *resident)
{
	if (size != SECURITY_KEY_CREDENTIAL_ID_SIZE) {
		return -ENOENT;
	}

	for (size_t candidate = 0U; candidate < SECURITY_KEY_STORE_RECORD_COUNT; candidate++) {
		const int result = security_key_resident_read(candidate, resident);

		if (result == -ENOENT) {
			continue;
		}
		if (result != 0) {
			return result;
		}
		if (memcmp(resident->id, id, SECURITY_KEY_CREDENTIAL_ID_SIZE) == 0) {
			*index = candidate;
			return 0;
		}
	}
	(void)memset(resident, 0, sizeof(*resident));

	return -ENOENT;
}
