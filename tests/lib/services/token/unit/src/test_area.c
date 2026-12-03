/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the format of the OpenPGP area.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/token.h>

#include "token_area.h"

/* Area of the tests. */
static uint8_t test_area[TOKEN_AREA_SIZE];

/* Salt and HMAC of the PIN records of the tests. */
static const uint8_t test_salt[TOKEN_AREA_PIN_SALT_SIZE] = {1, 2,  3,  4,  5,  6,  7,  8,
							    9, 10, 11, 12, 13, 14, 15, 16};
static uint8_t test_mac[TOKEN_AREA_PIN_MAC_SIZE];

/**
 * @brief Write the area of an operational card: PW1 of 6 bytes, PW3 of 8, no resetting code.
 */
static void test_write_operational_area(void)
{
	(void)memset(test_area, 0, sizeof(test_area));
	token_area_write_operational_header(&test_area[TOKEN_AREA_HEADER_OFFSET]);
	token_area_write_pin_record(&test_area[TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_USER)],
				    TOKEN_USER_PIN_SIZE_MIN, test_salt, test_mac);
	token_area_write_pin_record(&test_area[TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_ADMIN)],
				    TOKEN_ADMIN_PIN_SIZE_MIN, test_salt, test_mac);
}

/**
 * @brief A byte of the area.
 *
 * @param offset Offset in the area.
 *
 * @return The byte, to change.
 */
static uint8_t *test_byte(size_t offset)
{
	return &test_area[offset];
}

/**
 * @brief A byte of a PIN record.
 *
 * @param pin PIN.
 * @param offset Offset in the record.
 *
 * @return The byte, to change.
 */
static uint8_t *test_pin_byte(enum token_pin pin, size_t offset)
{
	return &test_area[TOKEN_AREA_PIN_RECORD_OFFSET(pin) + offset];
}

/**
 * @brief Before each test: the area of an operational card.
 *
 * @param fixture Unused.
 */
static void area_before(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)memset(test_mac, 0xA5, sizeof(test_mac));
	test_write_operational_area();
}

ZTEST_SUITE(token_area, NULL, NULL, area_before, NULL, NULL);

/** @verifies REG-08 */
ZTEST(token_area, test_area_of_zeros_is_the_factory_state)
{
	(void)memset(test_area, 0, sizeof(test_area));

	zassert_ok(token_area_check(test_area));
	zassert_true(token_area_is_factory(test_area));
	for (size_t pin = 0U; pin < (size_t)TOKEN_PIN_COUNT; pin++) {
		zassert_equal(token_area_pin_length(test_area, (enum token_pin)pin), 0U);
		zassert_equal(token_area_pin_retries(test_area, (enum token_pin)pin), 0U);
	}

	/* Without its version, the rest of the area does not count. */
	*test_pin_byte(TOKEN_PIN_USER, TOKEN_AREA_PIN_LENGTH_OFFSET) = 6U;
	zassert_ok(token_area_check(test_area));
	zassert_equal(token_area_pin_length(test_area, TOKEN_PIN_USER), 0U);
}

/** @verifies FR-04 */
ZTEST(token_area, test_operational_area_is_valid)
{
	zassert_ok(token_area_check(test_area));
	zassert_false(token_area_is_factory(test_area));
	zassert_equal(token_area_pin_length(test_area, TOKEN_PIN_USER), TOKEN_USER_PIN_SIZE_MIN);
	zassert_equal(token_area_pin_length(test_area, TOKEN_PIN_ADMIN), TOKEN_ADMIN_PIN_SIZE_MIN);
	zassert_equal(token_area_pin_length(test_area, TOKEN_PIN_RESETTING_CODE), 0U);
	zassert_equal(token_area_pin_retries(test_area, TOKEN_PIN_USER), TOKEN_AREA_PIN_RETRIES);
	zassert_equal(token_area_pin_retries(test_area, TOKEN_PIN_RESETTING_CODE), 0U);

	/* Every field at its largest value. */
	*test_byte(TOKEN_AREA_PW_STATUS_OFFSET) = TOKEN_AREA_PW_STATUS_MAX;
	for (size_t key = 0U; key < TOKEN_AREA_KEY_COUNT; key++) {
		*test_byte(TOKEN_AREA_USER_INTERACTION_OFFSET + key) =
			TOKEN_AREA_USER_INTERACTION_MAX;
		*test_byte(TOKEN_AREA_KEY_INFORMATION_OFFSET + key) =
			TOKEN_AREA_KEY_INFORMATION_MAX;
	}
	/* The decryption key that its key information announces. */
	*test_byte(TOKEN_AREA_DECRYPTION_KEY_OFFSET + TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET) =
		32U;
	*test_byte(TOKEN_AREA_DECRYPTION_KEY_OFFSET + TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET) =
		65U;
	(void)memset(test_byte(TOKEN_AREA_SIGNATURE_COUNTER_OFFSET), 0xFF,
		     TOKEN_AREA_SIGNATURE_COUNTER_SIZE);
	*test_pin_byte(TOKEN_PIN_USER, TOKEN_AREA_PIN_FAILURES_OFFSET) = TOKEN_AREA_PIN_RETRIES;
	*test_pin_byte(TOKEN_PIN_USER, TOKEN_AREA_PIN_LENGTH_OFFSET) = TOKEN_PIN_SIZE_MAX;
	token_area_write_pin_record(
		&test_area[TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_RESETTING_CODE)],
		TOKEN_PIN_SIZE_MAX, test_salt, test_mac);
	zassert_ok(token_area_check(test_area));
	zassert_equal(token_area_pin_retries(test_area, TOKEN_PIN_USER), 0U);
	zassert_equal(token_area_pin_retries(test_area, TOKEN_PIN_RESETTING_CODE),
		      TOKEN_AREA_PIN_RETRIES);
}

/** @verifies REG-08 */
ZTEST(token_area, test_values_out_of_range_make_the_area_invalid)
{
	/* Each change below makes the area invalid on its own. */
	static const struct {
		size_t offset;
		uint8_t value;
	} header_changes[] = {
		{TOKEN_AREA_VERSION_OFFSET, TOKEN_AREA_VERSION + 1U},
		{TOKEN_AREA_LIFE_CYCLE_OFFSET, 0U},
		{TOKEN_AREA_LIFE_CYCLE_OFFSET, TOKEN_AREA_LIFE_CYCLE_OPERATIONAL + 9U},
		{TOKEN_AREA_PW_STATUS_OFFSET, TOKEN_AREA_PW_STATUS_MAX + 1U},
		{TOKEN_AREA_USER_INTERACTION_OFFSET + 2U, TOKEN_AREA_USER_INTERACTION_MAX + 1U},
		{TOKEN_AREA_KEY_INFORMATION_OFFSET + 1U, TOKEN_AREA_KEY_INFORMATION_MAX + 1U},
		{TOKEN_AREA_HEADER_SIZE - 1U, 1U},
	};
	static const struct {
		enum token_pin pin;
		size_t offset;
		uint8_t value;
	} record_changes[] = {
		{TOKEN_PIN_USER, TOKEN_AREA_PIN_LENGTH_OFFSET, TOKEN_USER_PIN_SIZE_MIN - 1U},
		{TOKEN_PIN_USER, TOKEN_AREA_PIN_LENGTH_OFFSET, 0U},
		{TOKEN_PIN_USER, TOKEN_AREA_PIN_LENGTH_OFFSET, TOKEN_PIN_SIZE_MAX + 1U},
		{TOKEN_PIN_ADMIN, TOKEN_AREA_PIN_LENGTH_OFFSET, TOKEN_ADMIN_PIN_SIZE_MIN - 1U},
		{TOKEN_PIN_ADMIN, TOKEN_AREA_PIN_LENGTH_OFFSET, 0U},
		{TOKEN_PIN_RESETTING_CODE, TOKEN_AREA_PIN_LENGTH_OFFSET,
		 TOKEN_RESETTING_CODE_SIZE_MIN - 1U},
		{TOKEN_PIN_ADMIN, TOKEN_AREA_PIN_FAILURES_OFFSET, TOKEN_AREA_PIN_RETRIES + 1U},
		{TOKEN_PIN_USER, TOKEN_AREA_PIN_RECORD_SIZE - 1U, 1U},
		/* A resetting code that is not set has a record of zeros. */
		{TOKEN_PIN_RESETTING_CODE, TOKEN_AREA_PIN_SALT_OFFSET, 1U},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(header_changes); index++) {
		test_write_operational_area();
		*test_byte(header_changes[index].offset) = header_changes[index].value;
		zassert_equal(token_area_check(test_area), -EBADMSG, "header change %u",
			      (unsigned int)index);
	}

	for (size_t index = 0U; index < ARRAY_SIZE(record_changes); index++) {
		test_write_operational_area();
		*test_pin_byte(record_changes[index].pin, record_changes[index].offset) =
			record_changes[index].value;
		zassert_equal(token_area_check(test_area), -EBADMSG, "record change %u",
			      (unsigned int)index);
	}
}

/** @verifies REG-08 */
ZTEST(token_area, test_lengths_of_the_pins)
{
	zassert_false(token_area_pin_length_is_valid(TOKEN_PIN_USER, 0U));
	zassert_false(token_area_pin_length_is_valid(TOKEN_PIN_USER, TOKEN_USER_PIN_SIZE_MIN - 1U));
	zassert_true(token_area_pin_length_is_valid(TOKEN_PIN_USER, TOKEN_USER_PIN_SIZE_MIN));
	zassert_true(token_area_pin_length_is_valid(TOKEN_PIN_USER, TOKEN_PIN_SIZE_MAX));
	zassert_false(token_area_pin_length_is_valid(TOKEN_PIN_USER, TOKEN_PIN_SIZE_MAX + 1U));

	zassert_false(token_area_pin_length_is_valid(TOKEN_PIN_ADMIN, 0U));
	zassert_false(
		token_area_pin_length_is_valid(TOKEN_PIN_ADMIN, TOKEN_ADMIN_PIN_SIZE_MIN - 1U));
	zassert_true(token_area_pin_length_is_valid(TOKEN_PIN_ADMIN, TOKEN_ADMIN_PIN_SIZE_MIN));
	zassert_true(token_area_pin_length_is_valid(TOKEN_PIN_ADMIN, TOKEN_PIN_SIZE_MAX));
	zassert_false(token_area_pin_length_is_valid(TOKEN_PIN_ADMIN, TOKEN_PIN_SIZE_MAX + 1U));

	/* No resetting code is a valid one. */
	zassert_true(token_area_pin_length_is_valid(TOKEN_PIN_RESETTING_CODE, 0U));
	zassert_false(token_area_pin_length_is_valid(TOKEN_PIN_RESETTING_CODE,
						     TOKEN_RESETTING_CODE_SIZE_MIN - 1U));
	zassert_true(token_area_pin_length_is_valid(TOKEN_PIN_RESETTING_CODE,
						    TOKEN_RESETTING_CODE_SIZE_MIN));
	zassert_false(
		token_area_pin_length_is_valid(TOKEN_PIN_RESETTING_CODE, TOKEN_PIN_SIZE_MAX + 1U));

	zassert_false(token_area_pin_length_is_valid(TOKEN_PIN_COUNT, TOKEN_ADMIN_PIN_SIZE_MIN));
}

ZTEST(token_area, test_pin_record_and_header)
{
	uint8_t record[TOKEN_AREA_PIN_RECORD_SIZE];
	uint8_t header[TOKEN_AREA_HEADER_SIZE];

	(void)memset(record, 0xFF, sizeof(record));
	token_area_write_pin_record(record, 9U, test_salt, test_mac);
	zassert_equal(record[TOKEN_AREA_PIN_LENGTH_OFFSET], 9U);
	zassert_equal(record[TOKEN_AREA_PIN_FAILURES_OFFSET], 0U);
	zassert_mem_equal(&record[TOKEN_AREA_PIN_SALT_OFFSET], test_salt, sizeof(test_salt));
	zassert_mem_equal(&record[TOKEN_AREA_PIN_MAC_OFFSET], test_mac, sizeof(test_mac));
	for (size_t index = TOKEN_AREA_PIN_RESERVED_OFFSET; index < sizeof(record); index++) {
		zassert_equal(record[index], 0U);
	}

	/* A PIN that is not set: zeros. */
	token_area_write_pin_record(record, 0U, NULL, NULL);
	for (size_t index = 0U; index < sizeof(record); index++) {
		zassert_equal(record[index], 0U);
	}

	(void)memset(header, 0xFF, sizeof(header));
	token_area_write_operational_header(header);
	zassert_equal(header[TOKEN_AREA_VERSION_OFFSET], TOKEN_AREA_VERSION);
	zassert_equal(header[TOKEN_AREA_LIFE_CYCLE_OFFSET], TOKEN_AREA_LIFE_CYCLE_OPERATIONAL);
	for (size_t index = TOKEN_AREA_PW_STATUS_OFFSET; index < sizeof(header); index++) {
		zassert_equal(header[index], 0U);
	}
}

/** @verifies FR-04 */
ZTEST(token_area, test_fields_of_the_data_objects_are_checked)
{
	/* Each change below makes the area invalid on its own. */
	static const struct {
		size_t offset;
		uint8_t value;
	} changes[] = {
		/* Lengths above the largest value. */
		{TOKEN_AREA_ATTRIBUTES_OFFSET, TOKEN_AREA_ATTRIBUTES_SIZE_MAX + 1U},
		{TOKEN_AREA_NAME_OFFSET, TOKEN_AREA_NAME_SIZE_MAX + 1U},
		{TOKEN_AREA_LANGUAGE_OFFSET, TOKEN_AREA_LANGUAGE_SIZE_MAX + 1U},
		{TOKEN_AREA_SEX_OFFSET, TOKEN_AREA_SEX_SIZE_MAX + 1U},
		{TOKEN_AREA_URL_OFFSET, TOKEN_AREA_SPECIAL_SIZE_MAX + 1U},
		{TOKEN_AREA_PRIVATE_USE_OFFSET + (3U * TOKEN_AREA_SPECIAL_FIELD_SIZE),
		 TOKEN_AREA_SPECIAL_SIZE_MAX + 1U},
		/* A byte after the value of a field. */
		{TOKEN_AREA_LOGIN_DATA_OFFSET + TOKEN_AREA_SPECIAL_SIZE_MAX, 1U},
		/* Reserved bytes. */
		{TOKEN_AREA_ATTRIBUTES_RESERVED_OFFSET, 1U},
		{TOKEN_AREA_CARDHOLDER_RESERVED_OFFSET, 1U},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(changes); index++) {
		test_write_operational_area();
		*test_byte(changes[index].offset) = changes[index].value;
		zassert_equal(token_area_check(test_area), -EBADMSG, "change %u",
			      (unsigned int)index);
	}

	/* A value of the largest length, and the fields that are not checked. */
	test_write_operational_area();
	*test_byte(TOKEN_AREA_URL_OFFSET) = TOKEN_AREA_SPECIAL_SIZE_MAX;
	(void)memset(test_byte(TOKEN_AREA_URL_OFFSET + 1U), 'u', TOKEN_AREA_SPECIAL_SIZE_MAX);
	(void)memset(test_byte(TOKEN_AREA_FINGERPRINTS_OFFSET), 0xF1, 60U);
	zassert_ok(token_area_check(test_area));
}

/**
 * @brief Write the area of an operational card with an imported decryption key.
 *
 * @param private_length Length of the private key.
 * @param public_length Length of the public key.
 */
static void test_write_decryption_key(uint8_t private_length, uint8_t public_length)
{
	uint8_t *record = test_byte(TOKEN_AREA_DECRYPTION_KEY_OFFSET);

	test_write_operational_area();
	*test_byte(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET + 1U) =
		TOKEN_AREA_KEY_IMPORTED;
	record[TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET] = private_length;
	record[TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET] = public_length;
	(void)memset(&record[TOKEN_AREA_DECRYPTION_NONCE_OFFSET], 0xAA,
		     TOKEN_AREA_DECRYPTION_NONCE_SIZE);
	(void)memset(&record[TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET], 0xC1, private_length);
	(void)memset(&record[TOKEN_AREA_DECRYPTION_TAG_OFFSET], 0x7A,
		     TOKEN_AREA_DECRYPTION_TAG_SIZE);
	(void)memset(&record[TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET], 0x04, public_length);
}

/** @verifies FR-04 */
ZTEST(token_area, test_record_of_the_decryption_key_is_checked)
{
	/* Each change below makes the area invalid on its own, with a key of NIST P-256. */
	static const struct {
		size_t offset;
		uint8_t value;
	} changes[] = {
		/* Lengths of no curve. */
		{TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET, 33U},
		{TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET, 66U},
		/* A byte after a value. */
		{TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET + 32U, 1U},
		{TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET + TOKEN_AREA_PRIVATE_KEY_SIZE_MAX - 1U,
		 1U},
		{TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET + 65U, 1U},
		{TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET + TOKEN_AREA_PUBLIC_KEY_SIZE_MAX - 1U, 1U},
		/* Reserved bytes. */
		{TOKEN_AREA_DECRYPTION_RESERVED_OFFSET, 1U},
		{TOKEN_AREA_DECRYPTION_KEY_SIZE - 1U, 1U},
	};
	/* Lengths of the private and public keys of each curve. */
	static const uint8_t curves[][2] = {{32U, 65U}, {48U, 97U}, {66U, 133U}, {32U, 32U}};

	for (size_t index = 0U; index < ARRAY_SIZE(changes); index++) {
		test_write_decryption_key(32U, 65U);
		*test_byte(TOKEN_AREA_DECRYPTION_KEY_OFFSET + changes[index].offset) =
			changes[index].value;
		zassert_equal(token_area_check(test_area), -EBADMSG, "change %u",
			      (unsigned int)index);
	}

	for (size_t index = 0U; index < ARRAY_SIZE(curves); index++) {
		test_write_decryption_key(curves[index][0], curves[index][1]);
		zassert_ok(token_area_check(test_area), "curve %u", (unsigned int)index);
	}

	/* Without a key the record is not read: a write or an erase cut by a power loss. */
	test_write_decryption_key(33U, 64U);
	*test_byte(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET + 1U) =
		TOKEN_AREA_KEY_ABSENT;
	zassert_ok(token_area_check(test_area));
}

/** @verifies REG-08 */
ZTEST(token_area, test_life_cycle_states_of_the_area)
{
	uint8_t *const life_cycle =
		test_byte(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_LIFE_CYCLE_OFFSET);

	/* Operational: neither terminated nor terminating. */
	zassert_false(token_area_is_terminated(test_area));
	zassert_false(token_area_is_terminating(test_area));

	/* Terminating: the header is checked, the rest may be partly erased. */
	*life_cycle = TOKEN_AREA_LIFE_CYCLE_TERMINATING;
	(void)memset(test_pin_byte(TOKEN_PIN_USER, 0U), 0, TOKEN_AREA_PIN_RECORD_SIZE);
	zassert_ok(token_area_check(test_area));
	zassert_true(token_area_is_terminated(test_area));
	zassert_true(token_area_is_terminating(test_area));
	zassert_false(token_area_is_factory(test_area));
	*test_byte(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_HEADER_RESERVED_OFFSET) = 1U;
	zassert_equal(token_area_check(test_area), -EBADMSG);

	/* Terminated: its header, then zeros only. */
	(void)memset(test_area, 0, sizeof(test_area));
	token_area_write_terminated_header(&test_area[TOKEN_AREA_HEADER_OFFSET]);
	zassert_equal(test_area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_VERSION_OFFSET],
		      TOKEN_AREA_VERSION);
	zassert_equal(*life_cycle, TOKEN_AREA_LIFE_CYCLE_TERMINATED);
	zassert_ok(token_area_check(test_area));
	zassert_true(token_area_is_terminated(test_area));
	zassert_false(token_area_is_terminating(test_area));
	zassert_false(token_area_is_factory(test_area));

	*test_byte(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET) =
		TOKEN_AREA_KEY_GENERATED;
	zassert_equal(token_area_check(test_area), -EBADMSG);
	*test_byte(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET) = 0U;
	*test_byte(TOKEN_AREA_SIZE - 1U) = 1U;
	zassert_equal(token_area_check(test_area), -EBADMSG);
	*test_byte(TOKEN_AREA_SIZE - 1U) = 0U;
	*test_byte(TOKEN_AREA_HEADER_SIZE) = 1U;
	zassert_equal(token_area_check(test_area), -EBADMSG);
	*test_byte(TOKEN_AREA_HEADER_SIZE) = 0U;
	*test_byte(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_VERSION_OFFSET) = TOKEN_AREA_VERSION + 1U;
	zassert_equal(token_area_check(test_area), -EBADMSG);

	/* An unknown state. */
	test_write_operational_area();
	*life_cycle = TOKEN_AREA_LIFE_CYCLE_TERMINATED + 1U;
	zassert_equal(token_area_check(test_area), -EBADMSG);
	zassert_false(token_area_is_terminated(test_area));
}
