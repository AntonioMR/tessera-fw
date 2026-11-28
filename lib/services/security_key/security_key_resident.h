/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the discoverable credentials in the FIDO area.
 *
 * A discoverable credential keeps a record of SECURITY_KEY_STORE_RECORD_SIZE bytes in the FIDO
 * area (security_key_store.h): its ID, from which its key is derived again, its relying party and
 * its user. Its key never leaves the RAM of a request.
 *
 * | Offset | Size | Content                                                               |
 * |--------|------|-----------------------------------------------------------------------|
 * | 0      | 1    | State: SECURITY_KEY_RESIDENT_FREE (a record of zeros) or ..._USED      |
 * | 1      | 1    | Flags, 0                                                              |
 * | 2      | 4    | Sequence number of the creation, big endian: the latest is the highest |
 * | 6      | 34   | Credential ID                                                         |
 * | 40     | 32   | rpIdHash                                                              |
 * | 72     | 65   | user.id: its length, then up to 64 bytes                              |
 * | 137    | 33   | rp.id: its length, then up to 32 bytes, truncated (CTAP 2.1, 6.8.7)    |
 * | 170    | 65   | user.name: its length, then up to 64 bytes                            |
 * | 235    | 65   | user.displayName: its length, then up to 64 bytes                     |
 *
 * The names are truncated to 64 bytes without splitting a character (WebAuthn level 2, section
 * 6.4.1). rp.id is kept for the enumeration of the relying parties only: the credentials of a
 * relying party are found by rpIdHash.
 *
 * Errors: those of security_key_store.h; -EBADMSG for a record that is neither free nor valid.
 */

#ifndef TESSERA_SECURITY_KEY_RESIDENT_H_
#define TESSERA_SECURITY_KEY_RESIDENT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_credential.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"
#include "security_key_store.h"

/** State of a free record. */
#define SECURITY_KEY_RESIDENT_FREE 0U

/** State of a record that holds a discoverable credential. */
#define SECURITY_KEY_RESIDENT_USED 1U

/** Longest user.name and user.displayName kept. */
#define SECURITY_KEY_RESIDENT_NAME_SIZE_MAX 64U

/** Longest rp.id kept: longer ones are truncated (CTAP 2.1, section 6.8.7). */
#define SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_SIZE_MAX 32U

/** A discoverable credential. */
struct security_key_resident {
	/** Flags, 0. */
	uint8_t flags;
	/** Sequence number of the creation. */
	uint32_t sequence;
	/** Credential ID. */
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	/** rpIdHash. */
	uint8_t relying_party_id_hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	/** user.id. */
	uint8_t user_id[SECURITY_KEY_CTAP_USER_ID_SIZE_MAX];
	/** Size of user.id. */
	size_t user_id_size;
	/** rp.id, truncated. */
	uint8_t relying_party_id[SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_SIZE_MAX];
	/** Size of rp.id. */
	size_t relying_party_id_size;
	/** user.name, truncated. */
	uint8_t user_name[SECURITY_KEY_RESIDENT_NAME_SIZE_MAX];
	/** Size of user.name: 0 for none. */
	size_t user_name_size;
	/** user.displayName, truncated. */
	uint8_t user_display_name[SECURITY_KEY_RESIDENT_NAME_SIZE_MAX];
	/** Size of user.displayName: 0 for none. */
	size_t user_display_name_size;
};

/**
 * @brief Write the bytes of a record.
 *
 * @param resident Discoverable credential.
 * @param[out] bytes Bytes, SECURITY_KEY_STORE_RECORD_SIZE.
 */
void security_key_resident_encode(const struct security_key_resident *resident, uint8_t *bytes);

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
int security_key_resident_decode(const uint8_t *bytes, struct security_key_resident *resident);

/**
 * @brief Size of a text truncated to a size, without splitting a UTF-8 character.
 *
 * @param text Text.
 * @param size Size of the text.
 * @param size_max Most bytes kept.
 *
 * @return Bytes kept.
 */
size_t security_key_resident_truncate_text(const uint8_t *text, size_t size, size_t size_max);

/**
 * @brief Set the user names of a credential, truncated.
 *
 * @param resident Discoverable credential.
 * @param name user.name; NULL data for none.
 * @param display_name user.displayName; NULL data for none.
 */
void security_key_resident_set_names(struct security_key_resident *resident,
				     const struct security_key_ctap_bytes *name,
				     const struct security_key_ctap_bytes *display_name);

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
						const uint8_t *identifier, size_t size);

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
int security_key_resident_read(size_t index, struct security_key_resident *resident);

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
				     size_t user_id_size);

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
int security_key_resident_save(struct security_key_resident *resident);

/**
 * @brief Write a discoverable credential back to its record, its user changed.
 *
 * @param index Index of its record.
 * @param resident Discoverable credential.
 *
 * @return 0, or an error of the top of this file.
 */
int security_key_resident_update(size_t index, const struct security_key_resident *resident);

/**
 * @brief Delete a discoverable credential: its record becomes free.
 *
 * @param index Index of its record.
 *
 * @return 0, or an error of the top of this file.
 */
int security_key_resident_delete(size_t index);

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
			       uint8_t *indices, size_t *count);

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
				  struct security_key_resident *resident);

#endif /* TESSERA_SECURITY_KEY_RESIDENT_H_ */
