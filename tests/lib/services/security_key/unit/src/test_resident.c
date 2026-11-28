/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: the discoverable credentials in the FIDO area, over
 * the fake FIDO area in RAM.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "fake_store.h"
#include "security_key_credential.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_resident.h"
#include "security_key_store.h"

/* Offsets of the layout of a record, from security_key_resident.h. */
#define TEST_OFFSET_STATE             0U
#define TEST_OFFSET_FLAGS             1U
#define TEST_OFFSET_SEQUENCE          2U
#define TEST_OFFSET_ID                6U
#define TEST_OFFSET_RELYING_PARTY     40U
#define TEST_OFFSET_USER_ID           72U
#define TEST_OFFSET_RELYING_PARTY_ID  137U
#define TEST_OFFSET_USER_NAME         170U
#define TEST_OFFSET_USER_DISPLAY_NAME 235U

/* U+2026 in UTF-8. */
#define TEST_ELLIPSIS "\xe2\x80\xa6"

/**
 * @brief A discoverable credential of a relying party and a user: every byte of its rpIdHash is
 * the relying party, its user.id is the user, its ID is made of both.
 *
 * @param relying_party Byte of the relying party.
 * @param user Byte of the user.
 *
 * @return The credential.
 */
static struct security_key_resident test_resident(uint8_t relying_party, uint8_t user)
{
	struct security_key_resident resident = {0};
	const struct security_key_ctap_bytes name = {.data = (const uint8_t *)"name", .size = 4U};
	const struct security_key_ctap_bytes display_name = {.data = (const uint8_t *)"Name",
							     .size = 4U};

	(void)memset(resident.id, user, sizeof(resident.id));
	resident.id[0] = relying_party;
	(void)memset(resident.relying_party_id_hash, relying_party,
		     sizeof(resident.relying_party_id_hash));
	resident.user_id[0] = user;
	resident.user_id_size = 1U;
	security_key_resident_set_names(&resident, &name, &display_name);
	security_key_resident_set_relying_party_id(&resident, (const uint8_t *)"example.com",
						   strlen("example.com"));

	return resident;
}

/**
 * @brief Save a credential and give the index of its record.
 *
 * @param relying_party Byte of the relying party.
 * @param user Byte of the user.
 *
 * @return Index of its record.
 */
static size_t test_save(uint8_t relying_party, uint8_t user)
{
	struct security_key_resident resident = test_resident(relying_party, user);
	struct security_key_resident found;
	size_t index = SECURITY_KEY_STORE_RECORD_COUNT;

	zassert_ok(security_key_resident_save(&resident));
	zassert_ok(security_key_resident_find_id(resident.id, sizeof(resident.id), &index, &found));

	return index;
}

/**
 * @brief Before each test: a FIDO area of free records.
 *
 * @param fixture Unused.
 */
static void resident_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_store_reset();
}

ZTEST_SUITE(security_key_resident, NULL, NULL, resident_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_resident, test_record_follows_the_layout)
{
	struct security_key_resident resident = test_resident(0x11U, 0x22U);
	struct security_key_resident decoded;
	uint8_t bytes[SECURITY_KEY_STORE_RECORD_SIZE];

	resident.flags = 0x05U;
	resident.sequence = 0x01020304U;
	security_key_resident_encode(&resident, bytes);

	zassert_equal(bytes[TEST_OFFSET_STATE], SECURITY_KEY_RESIDENT_USED);
	zassert_equal(bytes[TEST_OFFSET_FLAGS], 0x05U);
	zassert_equal(bytes[TEST_OFFSET_SEQUENCE], 0x01U);
	zassert_equal(bytes[TEST_OFFSET_SEQUENCE + 3U], 0x04U);
	zassert_mem_equal(&bytes[TEST_OFFSET_ID], resident.id, sizeof(resident.id));
	zassert_mem_equal(&bytes[TEST_OFFSET_RELYING_PARTY], resident.relying_party_id_hash,
			  sizeof(resident.relying_party_id_hash));
	zassert_equal(bytes[TEST_OFFSET_USER_ID], 1U);
	zassert_equal(bytes[TEST_OFFSET_USER_ID + 1U], 0x22U);
	zassert_equal(bytes[TEST_OFFSET_RELYING_PARTY_ID], strlen("example.com"));
	zassert_mem_equal(&bytes[TEST_OFFSET_RELYING_PARTY_ID + 1U], "example.com",
			  strlen("example.com"));
	zassert_equal(bytes[TEST_OFFSET_USER_NAME], 4U);
	zassert_mem_equal(&bytes[TEST_OFFSET_USER_NAME + 1U], "name", 4U);
	zassert_equal(bytes[TEST_OFFSET_USER_DISPLAY_NAME], 4U);
	zassert_mem_equal(&bytes[TEST_OFFSET_USER_DISPLAY_NAME + 1U], "Name", 4U);
	zassert_equal(bytes[SECURITY_KEY_STORE_RECORD_SIZE - 1U], 0U);

	zassert_ok(security_key_resident_decode(bytes, &decoded));
	zassert_mem_equal(&decoded, &resident, sizeof(resident));
}

ZTEST(security_key_resident, test_free_and_damaged_records_are_told_apart)
{
	static const size_t lengths[] = {TEST_OFFSET_USER_ID, TEST_OFFSET_RELYING_PARTY_ID,
					 TEST_OFFSET_USER_NAME, TEST_OFFSET_USER_DISPLAY_NAME};
	static const uint8_t too_long[] = {SECURITY_KEY_CTAP_USER_ID_SIZE_MAX + 1U,
					   SECURITY_KEY_RESIDENT_RELYING_PARTY_ID_SIZE_MAX + 1U,
					   SECURITY_KEY_RESIDENT_NAME_SIZE_MAX + 1U,
					   SECURITY_KEY_RESIDENT_NAME_SIZE_MAX + 1U};
	const struct security_key_resident valid = test_resident(0x11U, 0x22U);
	struct security_key_resident decoded;
	uint8_t bytes[SECURITY_KEY_STORE_RECORD_SIZE] = {0};

	zassert_equal(security_key_resident_decode(bytes, &decoded), -ENOENT);
	bytes[SECURITY_KEY_STORE_RECORD_SIZE - 1U] = 0x01U;
	zassert_equal(security_key_resident_decode(bytes, &decoded), -EBADMSG,
		      "a free record of other bytes than zeros");
	bytes[TEST_OFFSET_STATE] = SECURITY_KEY_RESIDENT_USED + 1U;
	zassert_equal(security_key_resident_decode(bytes, &decoded), -EBADMSG);

	for (size_t index = 0U; index < ARRAY_SIZE(lengths); index++) {
		security_key_resident_encode(&valid, bytes);
		bytes[lengths[index]] = too_long[index];
		zassert_equal(security_key_resident_decode(bytes, &decoded), -EBADMSG, "field %zu",
			      index);
	}
}

/** @verifies FR-14 */
ZTEST(security_key_resident, test_texts_are_truncated_between_characters)
{
	uint8_t text[SECURITY_KEY_RESIDENT_NAME_SIZE_MAX + 8U];
	struct security_key_resident resident = {0};
	const struct security_key_ctap_bytes absent = {0};
	const struct security_key_ctap_bytes long_name = {.data = text, .size = sizeof(text)};

	(void)memset(text, 'a', sizeof(text));
	zassert_equal(security_key_resident_truncate_text(text, 10U, 64U), 10U);
	zassert_equal(security_key_resident_truncate_text(text, sizeof(text), 64U), 64U);

	/* "é" (C3 A9) across the cut, at bytes 63 and 64: the cut goes before it. */
	text[63] = 0xc3U;
	text[64] = 0xa9U;
	zassert_equal(security_key_resident_truncate_text(text, sizeof(text), 64U), 63U);
	/* A character of three bytes ending at the cut is kept whole. */
	text[61] = 0xe2U;
	text[62] = 0x80U;
	text[63] = 0xa6U;
	text[64] = 'a';
	zassert_equal(security_key_resident_truncate_text(text, sizeof(text), 64U), 64U);

	security_key_resident_set_names(&resident, &long_name, &absent);
	zassert_equal(resident.user_name_size, SECURITY_KEY_RESIDENT_NAME_SIZE_MAX);
	zassert_equal(resident.user_display_name_size, 0U);
}

/** @verifies FR-14 */
ZTEST(security_key_resident, test_relying_party_ids_are_truncated_as_ctap_asks)
{
	static const char long_id[] = "a-very-long-relying-party.example.com";
	static const char with_protocol[] = "android:apk-key-hash:AbCdEfGhIjKlMnOpQrSt";
	static const char long_protocol[] = "veryexcessivelylargeprotocolname://example.com";
	struct security_key_resident resident = {0};
	uint8_t split[40];

	security_key_resident_set_relying_party_id(&resident, (const uint8_t *)"example.com",
						   strlen("example.com"));
	zassert_equal(resident.relying_party_id_size, strlen("example.com"));

	/* No protocol: the ellipsis, then the last 29 bytes. */
	security_key_resident_set_relying_party_id(&resident, (const uint8_t *)long_id,
						   strlen(long_id));
	zassert_equal(resident.relying_party_id_size, 32U);
	zassert_mem_equal(resident.relying_party_id, TEST_ELLIPSIS, 3U);
	zassert_mem_equal(&resident.relying_party_id[3], &long_id[strlen(long_id) - 29U], 29U);

	/* The protocol up to its first colon, the ellipsis, then the end. */
	security_key_resident_set_relying_party_id(&resident, (const uint8_t *)with_protocol,
						   strlen(with_protocol));
	zassert_equal(resident.relying_party_id_size, 32U);
	zassert_mem_equal(resident.relying_party_id, "android:" TEST_ELLIPSIS, 11U);
	zassert_mem_equal(&resident.relying_party_id[11],
			  &with_protocol[strlen(with_protocol) - 21U], 21U);

	/* A protocol without room for the ellipsis: the first 32 bytes. */
	security_key_resident_set_relying_party_id(&resident, (const uint8_t *)long_protocol,
						   strlen(long_protocol));
	zassert_equal(resident.relying_party_id_size, 32U);
	zassert_mem_equal(resident.relying_party_id, "veryexcessivelylargeprotocolname", 32U);

	/* The end starts after a character split by the cut. */
	(void)memset(split, 'b', sizeof(split));
	split[sizeof(split) - 29U] = 0x80U;
	security_key_resident_set_relying_party_id(&resident, split, sizeof(split));
	zassert_equal(resident.relying_party_id_size, 31U);
}

/** @verifies FR-14 */
ZTEST(security_key_resident, test_save_takes_a_free_record_or_replaces_the_same_user)
{
	struct security_key_resident read;

	zassert_equal(test_save(0x01U, 0x01U), 0U);
	zassert_equal(test_save(0x01U, 0x02U), 1U);
	zassert_equal(test_save(0x02U, 0x01U), 2U, "another relying party, the same user handle");
	zassert_equal(test_save(0x01U, 0x01U), 0U, "the same user: replaced");

	zassert_ok(security_key_resident_read(0U, &read));
	zassert_equal(read.sequence, 4U, "the latest sequence number");
	zassert_ok(security_key_resident_read(2U, &read));
	zassert_equal(read.sequence, 3U);
	zassert_equal(security_key_resident_read(3U, &read), -ENOENT);
}

/** @verifies FR-14 */
ZTEST(security_key_resident, test_full_area_has_room_for_the_same_user_only)
{
	struct security_key_resident resident = test_resident(0x01U, 0xf0U);

	for (size_t index = 0U; index < SECURITY_KEY_STORE_RECORD_COUNT; index++) {
		(void)test_save(0x01U, (uint8_t)index);
	}

	zassert_equal(security_key_resident_check_room(resident.relying_party_id_hash,
						       resident.user_id, resident.user_id_size),
		      -ENOSPC);
	zassert_equal(security_key_resident_save(&resident), -ENOSPC);

	resident = test_resident(0x01U, 0x03U);
	zassert_ok(security_key_resident_check_room(resident.relying_party_id_hash,
						    resident.user_id, resident.user_id_size));
	zassert_ok(security_key_resident_save(&resident));
}

/** @verifies FR-14 */
ZTEST(security_key_resident, test_list_gives_the_latest_first)
{
	uint8_t relying_party_id_hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	uint8_t indices[SECURITY_KEY_STORE_RECORD_COUNT];
	size_t count = 0U;
	const size_t first = test_save(0x01U, 0x01U);
	const size_t other = test_save(0x02U, 0x01U);
	const size_t second = test_save(0x01U, 0x02U);

	(void)memset(relying_party_id_hash, 0x01, sizeof(relying_party_id_hash));
	zassert_ok(security_key_resident_list(
		relying_party_id_hash, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED, indices, &count));
	zassert_equal(count, 2U);
	zassert_equal(indices[0], second);
	zassert_equal(indices[1], first);

	zassert_ok(security_key_resident_list(NULL, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED,
					      indices, &count));
	zassert_equal(count, 3U);
	zassert_equal(indices[0], second);
	zassert_equal(indices[1], other);
	zassert_equal(indices[2], first);

	(void)memset(relying_party_id_hash, 0x03, sizeof(relying_party_id_hash));
	zassert_ok(security_key_resident_list(
		relying_party_id_hash, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED, indices, &count));
	zassert_equal(count, 0U);
}

ZTEST(security_key_resident, test_list_leaves_out_the_protected_credentials)
{
	struct security_key_resident protected_resident = test_resident(0x01U, 0x02U);
	uint8_t indices[SECURITY_KEY_STORE_RECORD_COUNT];
	size_t count = 0U;

	(void)test_save(0x01U, 0x01U);
	protected_resident.id[SECURITY_KEY_CREDENTIAL_ID_FLAGS] =
		security_key_credential_protection_flags(SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED);
	zassert_ok(security_key_resident_save(&protected_resident));

	zassert_ok(security_key_resident_list(NULL, SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL,
					      indices, &count));
	zassert_equal(count, 1U);
	zassert_equal(indices[0], 0U);
	zassert_ok(security_key_resident_list(
		NULL, SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL_WITH_ID_LIST, indices, &count));
	zassert_equal(count, 1U);
	zassert_ok(security_key_resident_list(NULL, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED,
					      indices, &count));
	zassert_equal(count, 2U);
}

ZTEST(security_key_resident, test_credentials_are_found_updated_and_deleted)
{
	const struct security_key_resident resident = test_resident(0x01U, 0x02U);
	const struct security_key_ctap_bytes new_name = {.data = (const uint8_t *)"other",
							 .size = 5U};
	struct security_key_resident found;
	size_t index = SECURITY_KEY_STORE_RECORD_COUNT;

	(void)test_save(0x01U, 0x01U);
	(void)test_save(0x01U, 0x02U);

	zassert_ok(security_key_resident_find_id(resident.id, sizeof(resident.id), &index, &found));
	zassert_equal(index, 1U);
	zassert_equal(security_key_resident_find_id(resident.id, sizeof(resident.id) - 1U, &index,
						    &found),
		      -ENOENT);

	security_key_resident_set_names(&found, &new_name, &new_name);
	zassert_ok(security_key_resident_update(index, &found));
	zassert_ok(security_key_resident_read(index, &found));
	zassert_equal(found.user_name_size, 5U);
	zassert_mem_equal(found.user_display_name, "other", 5U);

	zassert_ok(security_key_resident_delete(index));
	zassert_equal(
		security_key_resident_find_id(resident.id, sizeof(resident.id), &index, &found),
		-ENOENT);
	zassert_equal(security_key_resident_read(1U, &found), -ENOENT);
}

ZTEST(security_key_resident, test_ids_are_compared_whole)
{
	struct security_key_resident first = test_resident(0x01U, 0x01U);
	struct security_key_resident second = test_resident(0x01U, 0x02U);
	struct security_key_resident found;
	size_t index = SECURITY_KEY_STORE_RECORD_COUNT;

	/* The IDs of a badge differ after their version and flags: here in the last byte only. */
	(void)memset(second.id, 0x01, sizeof(second.id));
	second.id[sizeof(second.id) - 1U] = 0x02U;
	(void)memset(first.id, 0x01, sizeof(first.id));
	zassert_ok(security_key_resident_save(&first));
	zassert_ok(security_key_resident_save(&second));

	zassert_ok(security_key_resident_find_id(second.id, sizeof(second.id), &index, &found));
	zassert_equal(index, 1U);
	zassert_equal(found.user_id[0], 0x02U);
}

ZTEST(security_key_resident, test_errors_of_the_area_are_given)
{
	struct security_key_resident resident = test_resident(0x01U, 0x01U);
	uint8_t indices[SECURITY_KEY_STORE_RECORD_COUNT];
	size_t count = 0U;
	size_t index = 0U;

	(void)test_save(0x01U, 0x01U);

	fake_store.write_result = -EIO;
	zassert_equal(security_key_resident_save(&resident), -EIO);
	zassert_equal(security_key_resident_delete(0U), -EIO);
	fake_store.write_result = 0;

	fake_store.read_result = -EPERM;
	zassert_equal(security_key_resident_read(0U, &resident), -EPERM);
	zassert_equal(security_key_resident_list(NULL, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED,
						 indices, &count),
		      -EPERM);
	zassert_equal(security_key_resident_check_room(resident.relying_party_id_hash,
						       resident.user_id, resident.user_id_size),
		      -EPERM);
	zassert_equal(security_key_resident_save(&resident), -EPERM);
	zassert_equal(
		security_key_resident_find_id(resident.id, sizeof(resident.id), &index, &resident),
		-EPERM);
	fake_store.read_result = 0;

	/* A damaged record stops every scan. */
	fake_store.records[3][TEST_OFFSET_STATE] = 0x7fU;
	zassert_equal(security_key_resident_list(NULL, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED,
						 indices, &count),
		      -EBADMSG);
	zassert_equal(count, 0U);
}
