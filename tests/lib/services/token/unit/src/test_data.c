/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the data objects of the OpenPGP card, as GET DATA reads them
 * and as PUT DATA writes them, on the bytes of the OpenPGP area.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/token.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_data.h"
#include "token_openpgp.h"

/* Bit of the first tag byte of a constructed DO. */
#define TEST_TAG_CONSTRUCTED 0x20U

/* Low bits of the first tag byte of a tag of two bytes. */
#define TEST_TAG_TWO_BYTES 0x1FU

/* Area of the tests. */
static uint8_t test_area[TOKEN_AREA_SIZE];

/* Value read by token_data_read(). */
static uint8_t test_value[TOKEN_APDU_DATA_SIZE_MAX];

/* Length of test_value. */
static size_t test_length;

/* Algorithm attributes of the factory: ECDSA and ECDH on NIST P-256. */
static const uint8_t test_ecdsa_p256[] = {0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
static const uint8_t test_ecdh_p256[] = {0x12, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};

/* A DO found in a TLV list. */
struct test_tlv {
	/* Value. */
	const uint8_t *value;
	/* Length of the value. */
	size_t length;
};

/**
 * @brief Read the tag and the length at the start of a TLV.
 *
 * @param bytes TLV.
 * @param[out] tag Tag.
 * @param[out] length Length of the value.
 *
 * @return Size of the tag and the length.
 */
static size_t test_tlv_header(const uint8_t *bytes, uint16_t *tag, size_t *length)
{
	size_t offset = 1U;

	*tag = bytes[0];
	if ((bytes[0] & TEST_TAG_TWO_BYTES) == TEST_TAG_TWO_BYTES) {
		*tag = (uint16_t)((*tag << 8) | bytes[1]);
		offset++;
	}

	if (bytes[offset] == 0x81U) {
		*length = bytes[offset + 1U];
		return offset + 2U;
	}

	zassert_true(bytes[offset] < 0x80U, "length 0x%02x", bytes[offset]);
	*length = bytes[offset];

	return offset + 1U;
}

/**
 * @brief Find a DO in a list of TLVs, not in their children.
 *
 * @param bytes List.
 * @param size Size of the list.
 * @param tag Tag to find.
 *
 * @return The DO; its value is NULL when absent.
 */
static struct test_tlv test_find(const uint8_t *bytes, size_t size, uint16_t tag)
{
	size_t offset = 0U;

	while (offset < size) {
		uint16_t found;
		size_t length;
		const size_t header = test_tlv_header(&bytes[offset], &found, &length);

		zassert_true(offset + header + length <= size, "TLV 0x%04x beyond its list", found);
		if (found == tag) {
			return (struct test_tlv){&bytes[offset + header], length};
		}
		offset += header + length;
	}

	return (struct test_tlv){NULL, 0U};
}

/**
 * @brief Read a DO of the test area.
 *
 * @param tag Tag.
 */
static void test_read(uint16_t tag)
{
	zassert_ok(token_data_read(tag, test_area, token_openpgp_aid(), test_value,
				   sizeof(test_value), &test_length),
		   "DO 0x%04x", tag);
}

/**
 * @brief Write a DO into the test area, as PUT DATA does.
 *
 * @param tag Tag.
 * @param data Value.
 * @param length Length of the value.
 *
 * @return Status word of the check.
 */
static uint16_t test_write(uint16_t tag, const void *data, size_t length)
{
	struct token_data_update update;
	const uint16_t status_word =
		token_data_prepare_update(tag, test_area, data, length, &update);

	if (status_word == TOKEN_APDU_STATUS_SUCCESS) {
		zassert_true(update.offset + update.length <= sizeof(test_area));
		(void)memcpy(&test_area[update.offset], update.bytes, update.length);
		zassert_ok(token_area_check(test_area), "DO 0x%04x breaks the area", tag);
	}

	return status_word;
}

/**
 * @brief Before each test: the area of an operational card, PW1 of 6 bytes and PW3 of 8.
 *
 * @param fixture Unused.
 */
static void data_before(void *fixture)
{
	static const uint8_t salt[TOKEN_AREA_PIN_SALT_SIZE] = {1};
	static const uint8_t mac[TOKEN_AREA_PIN_MAC_SIZE] = {2};

	ARG_UNUSED(fixture);

	(void)memset(test_area, 0, sizeof(test_area));
	token_area_write_operational_header(&test_area[TOKEN_AREA_HEADER_OFFSET]);
	token_area_write_pin_record(&test_area[TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_USER)], 6U,
				    salt, mac);
	token_area_write_pin_record(&test_area[TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_ADMIN)], 8U,
				    salt, mac);
	(void)memset(test_value, 0, sizeof(test_value));
	test_length = 0U;
}

ZTEST_SUITE(token_data, NULL, NULL, data_before, NULL, NULL);

/** @verifies FR-04 */
ZTEST(token_data, test_application_related_data_of_the_factory_state)
{
	static const uint8_t general_features[] = {0x81, 0x01, 0x20};
	static const uint8_t pw_status[] = {0x00, 0x7F, 0x7F, 0x7F, 0x03, 0x00, 0x03};
	static const uint8_t key_information[] = {0x01, 0x00, 0x02, 0x00, 0x03, 0x00};
	static const uint8_t extended_capabilities[] = {0x7C, 0x00, 0x00, 0xFF, 0x03,
							0x00, 0x00, 0x7F, 0x00, 0x00};
	static const uint8_t button_off[] = {0x00, 0x20};
	static const uint8_t zeros[60] = {0};
	struct test_tlv application;
	struct test_tlv discretionary;
	struct test_tlv tlv;
	uint16_t tag;
	size_t length;
	size_t header;

	(void)memset(test_area, 0, sizeof(test_area));
	test_read(TOKEN_DATA_TAG_APPLICATION);

	/* 6E with its own tag and length, of 255 bytes with the factory attributes. */
	header = test_tlv_header(test_value, &tag, &length);
	zassert_equal(tag, TOKEN_DATA_TAG_APPLICATION);
	zassert_equal(header + length, test_length);
	zassert_equal(test_length, 255U);
	application = (struct test_tlv){&test_value[header], length};

	tlv = test_find(application.value, application.length, TOKEN_DATA_TAG_AID);
	zassert_equal(tlv.length, TOKEN_OPENPGP_AID_SIZE);
	zassert_mem_equal(tlv.value, token_openpgp_aid(), TOKEN_OPENPGP_AID_SIZE);
	tlv = test_find(application.value, application.length, TOKEN_DATA_TAG_HISTORICAL_BYTES);
	zassert_equal(tlv.length, TOKEN_APDU_HISTORICAL_BYTES_SIZE);
	zassert_mem_equal(tlv.value, token_apdu_historical_bytes(),
			  TOKEN_APDU_HISTORICAL_BYTES_SIZE);
	tlv = test_find(application.value, application.length, TOKEN_DATA_TAG_GENERAL_FEATURES);
	zassert_equal(tlv.length, sizeof(general_features));
	zassert_mem_equal(tlv.value, general_features, sizeof(general_features));

	discretionary =
		test_find(application.value, application.length, TOKEN_DATA_TAG_DISCRETIONARY);
	zassert_not_null(discretionary.value);
	tlv = test_find(discretionary.value, discretionary.length,
			TOKEN_DATA_TAG_EXTENDED_CAPABILITIES);
	zassert_mem_equal(tlv.value, extended_capabilities, sizeof(extended_capabilities));
	tlv = test_find(discretionary.value, discretionary.length, 0x00C1U);
	zassert_equal(tlv.length, sizeof(test_ecdsa_p256));
	zassert_mem_equal(tlv.value, test_ecdsa_p256, sizeof(test_ecdsa_p256));
	tlv = test_find(discretionary.value, discretionary.length, 0x00C2U);
	zassert_mem_equal(tlv.value, test_ecdh_p256, sizeof(test_ecdh_p256));
	tlv = test_find(discretionary.value, discretionary.length, 0x00C3U);
	zassert_mem_equal(tlv.value, test_ecdsa_p256, sizeof(test_ecdsa_p256));
	tlv = test_find(discretionary.value, discretionary.length, TOKEN_DATA_TAG_PW_STATUS);
	zassert_equal(tlv.length, sizeof(pw_status));
	zassert_mem_equal(tlv.value, pw_status, sizeof(pw_status));
	tlv = test_find(discretionary.value, discretionary.length, TOKEN_DATA_TAG_FINGERPRINTS);
	zassert_equal(tlv.length, 60U);
	zassert_mem_equal(tlv.value, zeros, 60U);
	tlv = test_find(discretionary.value, discretionary.length, TOKEN_DATA_TAG_CA_FINGERPRINTS);
	zassert_equal(tlv.length, 60U);
	tlv = test_find(discretionary.value, discretionary.length, TOKEN_DATA_TAG_GENERATION_TIMES);
	zassert_equal(tlv.length, 12U);
	tlv = test_find(discretionary.value, discretionary.length, TOKEN_DATA_TAG_KEY_INFORMATION);
	zassert_mem_equal(tlv.value, key_information, sizeof(key_information));
	for (uint16_t flag = 0x00D6U; flag <= 0x00D8U; flag++) {
		tlv = test_find(discretionary.value, discretionary.length, flag);
		zassert_equal(tlv.length, sizeof(button_off));
		zassert_mem_equal(tlv.value, button_off, sizeof(button_off));
	}
}

/** @verifies FR-04 */
ZTEST(token_data, test_algorithm_information_lists_the_curves)
{
	static const uint8_t ecdh_curve25519[] = {0x12, 0x2B, 0x06, 0x01, 0x04, 0x01,
						  0x97, 0x55, 0x01, 0x05, 0x01};
	uint16_t tag;
	size_t length;
	size_t header;
	size_t offset;
	size_t entries[3] = {0};
	bool curve25519 = false;

	test_read(TOKEN_DATA_TAG_ALGORITHM_INFORMATION);
	zassert_equal(test_length, 96U);
	header = test_tlv_header(test_value, &tag, &length);
	zassert_equal(tag, TOKEN_DATA_TAG_ALGORITHM_INFORMATION);
	zassert_equal(header + length, test_length);

	/* Three curves for each ECDSA key, four for the ECDH key. */
	for (offset = header; offset < test_length; offset += header + length) {
		header = test_tlv_header(&test_value[offset], &tag, &length);
		zassert_true((tag >= 0x00C1U) && (tag <= 0x00C3U), "tag 0x%04x", tag);
		entries[tag - 0x00C1U]++;
		if ((length == sizeof(ecdh_curve25519)) &&
		    (memcmp(&test_value[offset + header], ecdh_curve25519, length) == 0)) {
			zassert_equal(tag, 0x00C2U);
			curve25519 = true;
		}
	}
	zassert_equal(entries[0], 3U);
	zassert_equal(entries[1], 4U);
	zassert_equal(entries[2], 3U);
	zassert_true(curve25519);
}

/** @verifies REG-08 */
ZTEST(token_data, test_pw_status_gives_the_retries)
{
	static const uint8_t expected[] = {0x01, 0x7F, 0x7F, 0x7F, 0x02, 0x00, 0x01};

	test_area[TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_USER) + TOKEN_AREA_PIN_FAILURES_OFFSET] =
		1U;
	test_area[TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_ADMIN) + TOKEN_AREA_PIN_FAILURES_OFFSET] =
		2U;
	zassert_equal(test_write(TOKEN_DATA_TAG_PW_STATUS, "\x01", 1U), TOKEN_APDU_STATUS_SUCCESS);

	test_read(TOKEN_DATA_TAG_PW_STATUS);
	zassert_equal(test_length, sizeof(expected));
	zassert_mem_equal(test_value, expected, sizeof(expected));
}

/** @verifies FR-04 */
ZTEST(token_data, test_cardholder_related_data)
{
	static const uint8_t expected[] = {0x65, 0x15, 0x5B, 0x08, 'D',  'o',  'e',  '<',
					   '<',  'J',  'o',  'e',  0x5F, 0x2D, 0x04, 'e',
					   's',  'e',  'n',  0x5F, 0x35, 0x01, '9'};
	static const uint8_t empty[] = {0x65, 0x08, 0x5B, 0x00, 0x5F, 0x2D, 0x00, 0x5F, 0x35, 0x00};

	test_read(TOKEN_DATA_TAG_CARDHOLDER);
	zassert_equal(test_length, sizeof(empty));
	zassert_mem_equal(test_value, empty, sizeof(empty));

	zassert_equal(test_write(TOKEN_DATA_TAG_NAME, "Doe<<Joe", 8U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_write(TOKEN_DATA_TAG_LANGUAGE, "esen", 4U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_write(TOKEN_DATA_TAG_SEX, "9", 1U), TOKEN_APDU_STATUS_SUCCESS);

	test_read(TOKEN_DATA_TAG_CARDHOLDER);
	zassert_equal(test_length, sizeof(expected));
	zassert_mem_equal(test_value, expected, sizeof(expected));
	test_read(TOKEN_DATA_TAG_NAME);
	zassert_equal(test_length, 8U);
	zassert_mem_equal(test_value, "Doe<<Joe", 8U);

	/* A shorter name replaces the whole field: no byte of the longer one stays. */
	zassert_equal(test_write(TOKEN_DATA_TAG_NAME, "Ann", 3U), TOKEN_APDU_STATUS_SUCCESS);
	test_read(TOKEN_DATA_TAG_NAME);
	zassert_equal(test_length, 3U);

	/* Empty data erase it. */
	zassert_equal(test_write(TOKEN_DATA_TAG_NAME, NULL, 0U), TOKEN_APDU_STATUS_SUCCESS);
	test_read(TOKEN_DATA_TAG_NAME);
	zassert_equal(test_length, 0U);
}

/** @verifies FR-04 */
ZTEST(token_data, test_fingerprints_times_and_key_information)
{
	uint8_t fingerprint[TOKEN_AREA_FINGERPRINT_SIZE];
	static const uint8_t time[TOKEN_AREA_GENERATION_TIME_SIZE] = {0x6A, 0x00, 0x00, 0x01};
	static const uint8_t key_information[] = {0x01, 0x01, 0x02, 0x02, 0x03, 0x00};

	(void)memset(fingerprint, 0xC8, sizeof(fingerprint));
	zassert_equal(test_write(0x00C8U, fingerprint, sizeof(fingerprint)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_write(0x00D0U, time, sizeof(time)), TOKEN_APDU_STATUS_SUCCESS);

	/* C5 gives the three fingerprints in order: the second one is the decryption key. */
	test_read(TOKEN_DATA_TAG_FINGERPRINTS);
	zassert_equal(test_length, 60U);
	zassert_mem_equal(&test_value[20], fingerprint, sizeof(fingerprint));
	zassert_equal(test_value[0], 0U);
	test_read(TOKEN_DATA_TAG_GENERATION_TIMES);
	zassert_mem_equal(&test_value[8], time, sizeof(time));
	test_read(0x00C8U);
	zassert_mem_equal(test_value, fingerprint, sizeof(fingerprint));

	/* Empty data set them to zeros again. */
	zassert_equal(test_write(0x00C8U, NULL, 0U), TOKEN_APDU_STATUS_SUCCESS);
	test_read(0x00C8U);
	zassert_equal(test_length, TOKEN_AREA_FINGERPRINT_SIZE);
	zassert_equal(test_value[0], 0U);

	test_area[TOKEN_AREA_KEY_INFORMATION_OFFSET] = 1U;
	test_area[TOKEN_AREA_KEY_INFORMATION_OFFSET + 1U] = 2U;
	test_read(TOKEN_DATA_TAG_KEY_INFORMATION);
	zassert_mem_equal(test_value, key_information, sizeof(key_information));
}

/** @verifies FR-04 */
ZTEST(token_data, test_signature_counter_and_general_features)
{
	static const uint8_t counter[] = {0x7A, 0x05, 0x93, 0x03, 0x00, 0x01, 0x02};
	static const uint8_t general_features[] = {0x7F, 0x74, 0x03, 0x81, 0x01, 0x20};

	test_area[TOKEN_AREA_SIGNATURE_COUNTER_OFFSET + 1U] = 0x01U;
	test_area[TOKEN_AREA_SIGNATURE_COUNTER_OFFSET + 2U] = 0x02U;
	test_read(TOKEN_DATA_TAG_SECURITY_SUPPORT);
	zassert_equal(test_length, sizeof(counter));
	zassert_mem_equal(test_value, counter, sizeof(counter));

	test_read(TOKEN_DATA_TAG_GENERAL_FEATURES);
	zassert_equal(test_length, sizeof(general_features));
	zassert_mem_equal(test_value, general_features, sizeof(general_features));
}

/** @verifies FR-04 */
ZTEST(token_data, test_stored_attributes_replace_the_factory_ones)
{
	static const uint8_t ecdsa_p384[] = {0x13, 0x2B, 0x81, 0x04, 0x00, 0x22};
	uint8_t *field =
		&test_area[TOKEN_AREA_ATTRIBUTES_OFFSET + TOKEN_AREA_ATTRIBUTES_FIELD_SIZE * 2U];

	field[0] = sizeof(ecdsa_p384);
	(void)memcpy(&field[1], ecdsa_p384, sizeof(ecdsa_p384));

	test_read(TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION);
	zassert_equal(test_length, sizeof(ecdsa_p384));
	zassert_mem_equal(test_value, ecdsa_p384, sizeof(ecdsa_p384));
	test_read(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE);
	zassert_mem_equal(test_value, test_ecdsa_p256, sizeof(test_ecdsa_p256));
}

/** @verifies FR-04 */
ZTEST(token_data, test_attributes_and_curves_of_the_keys)
{
	static const uint8_t ecdsa_p521[] = {0x13, 0x2B, 0x81, 0x04, 0x00, 0x23};
	static const uint8_t ecdh_p384[] = {0x12, 0x2B, 0x81, 0x04, 0x00, 0x22};
	static const uint8_t ecdh_curve25519[] = {0x12, 0x2B, 0x06, 0x01, 0x04, 0x01,
						  0x97, 0x55, 0x01, 0x05, 0x01};
	uint8_t *decryption_field =
		&test_area[TOKEN_AREA_ATTRIBUTES_OFFSET + TOKEN_AREA_ATTRIBUTES_FIELD_SIZE];
	uint8_t attributes[TOKEN_AREA_ATTRIBUTES_SIZE_MAX];

	/* Each key takes the entries of its algorithm, and nothing else. */
	zassert_true(token_data_attributes_are_supported(0U, ecdsa_p521, sizeof(ecdsa_p521)));
	zassert_true(
		token_data_attributes_are_supported(2U, test_ecdsa_p256, sizeof(test_ecdsa_p256)));
	zassert_true(
		token_data_attributes_are_supported(1U, ecdh_curve25519, sizeof(ecdh_curve25519)));
	zassert_false(token_data_attributes_are_supported(0U, ecdh_p384, sizeof(ecdh_p384)));
	zassert_false(token_data_attributes_are_supported(1U, ecdsa_p521, sizeof(ecdsa_p521)));
	zassert_false(
		token_data_attributes_are_supported(2U, ecdh_curve25519, sizeof(ecdh_curve25519)));
	zassert_false(token_data_attributes_are_supported(0U, test_ecdsa_p256,
							  sizeof(test_ecdsa_p256) - 1U));
	zassert_false(token_data_attributes_are_supported(0U, NULL, 0U));

	/* The factory attributes: NIST P-256. */
	zassert_equal(token_data_key_attributes(test_area, 1U, attributes), sizeof(test_ecdh_p256));
	zassert_mem_equal(attributes, test_ecdh_p256, sizeof(test_ecdh_p256));
	for (uint8_t key = 0U; key < TOKEN_AREA_KEY_COUNT; key++) {
		zassert_equal(token_data_key_curve(test_area, key), TOKEN_DATA_CURVE_P256);
	}

	/* The attributes of the area. */
	decryption_field[0] = sizeof(ecdh_curve25519);
	(void)memcpy(&decryption_field[1], ecdh_curve25519, sizeof(ecdh_curve25519));
	zassert_equal(token_data_key_attributes(test_area, 1U, attributes),
		      sizeof(ecdh_curve25519));
	zassert_mem_equal(attributes, ecdh_curve25519, sizeof(ecdh_curve25519));
	zassert_equal(token_data_key_curve(test_area, 1U), TOKEN_DATA_CURVE_CURVE25519);

	decryption_field[0] = sizeof(ecdh_p384);
	(void)memcpy(&decryption_field[1], ecdh_p384, sizeof(ecdh_p384));
	(void)memset(&decryption_field[1U + sizeof(ecdh_p384)], 0,
		     TOKEN_AREA_ATTRIBUTES_SIZE_MAX - sizeof(ecdh_p384));
	zassert_equal(token_data_key_curve(test_area, 1U), TOKEN_DATA_CURVE_P384);

	test_area[TOKEN_AREA_ATTRIBUTES_OFFSET] = sizeof(ecdsa_p521);
	(void)memcpy(&test_area[TOKEN_AREA_ATTRIBUTES_OFFSET + 1U], ecdsa_p521, sizeof(ecdsa_p521));
	zassert_equal(token_data_key_curve(test_area, 0U), TOKEN_DATA_CURVE_P521);

	/* Attributes that no key takes, which a valid area never holds. */
	decryption_field[1] = 0x16U;
	zassert_equal(token_data_key_curve(test_area, 1U), TOKEN_DATA_CURVE_P256);
}

/** @verifies SW-06 */
ZTEST(token_data, test_values_outside_their_limits_are_refused)
{
	char long_value[TOKEN_AREA_SPECIAL_SIZE_MAX + 1U];

	(void)memset(long_value, 'x', sizeof(long_value));

	/* Lengths. */
	zassert_equal(test_write(TOKEN_DATA_TAG_NAME, long_value, TOKEN_AREA_NAME_SIZE_MAX),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_write(TOKEN_DATA_TAG_NAME, long_value, TOKEN_AREA_NAME_SIZE_MAX + 1U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_write(TOKEN_DATA_TAG_LANGUAGE, "e", 1U), TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_write(TOKEN_DATA_TAG_LANGUAGE, "enesdefri", 9U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_write(TOKEN_DATA_TAG_SEX, "12", 2U), TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_write(TOKEN_DATA_TAG_URL, long_value, TOKEN_AREA_SPECIAL_SIZE_MAX),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_write(TOKEN_DATA_TAG_URL, long_value, sizeof(long_value)),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_write(0x0104U, long_value, sizeof(long_value)),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_write(0x00C7U, long_value, TOKEN_AREA_FINGERPRINT_SIZE - 1U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_write(0x00CEU, long_value, TOKEN_AREA_GENERATION_TIME_SIZE + 1U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);

	/* PW status: its first byte, alone or with the lengths, which do not change. */
	zassert_equal(test_write(TOKEN_DATA_TAG_PW_STATUS, "\x02", 1U),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_write(TOKEN_DATA_TAG_PW_STATUS, "\x01\x7F", 2U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_write(TOKEN_DATA_TAG_PW_STATUS, "\x01\x7F\x7F\x7E", 4U),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_write(TOKEN_DATA_TAG_PW_STATUS, "\x01\x7F\x7F\x7F", 4U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_area[TOKEN_AREA_PW_STATUS_OFFSET], 1U);

	/* Tags that PUT DATA does not write in the area. */
	zassert_equal(test_write(TOKEN_DATA_TAG_APPLICATION, "x", 1U),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_write(TOKEN_DATA_TAG_CERTIFICATE, "x", 1U),
		      TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(test_write(0x1234U, "x", 1U), TOKEN_APDU_STATUS_DATA_NOT_FOUND);
}

/** @verifies FR-04 */
ZTEST(token_data, test_user_interaction_flags)
{
	static const uint8_t on[] = {0x01, 0x20};

	zassert_equal(test_write(0x00D6U, on, sizeof(on)), TOKEN_APDU_STATUS_SUCCESS);
	test_read(0x00D6U);
	zassert_mem_equal(test_value, on, sizeof(on));

	zassert_equal(test_write(0x00D7U, "\x03\x20", 2U), TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_write(0x00D7U, "\x01\x21", 2U), TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_write(0x00D7U, "\x01", 1U), TOKEN_APDU_STATUS_WRONG_LENGTH);

	/* On until a factory reset: no PUT DATA changes it. */
	zassert_equal(test_write(0x00D8U, "\x02\x20", 2U), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_write(0x00D8U, "\x00\x20", 2U),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_write(0x00D8U, "\x02\x20", 2U),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	test_read(0x00D8U);
	zassert_equal(test_value[0], 0x02U);
}

ZTEST(token_data, test_access_conditions)
{
	zassert_equal(token_data_read_access(0x0101U), TOKEN_DATA_ACCESS_ALWAYS);
	zassert_equal(token_data_write_access(0x0101U), TOKEN_DATA_ACCESS_USER_PIN);
	zassert_equal(token_data_read_access(0x0102U), TOKEN_DATA_ACCESS_ALWAYS);
	zassert_equal(token_data_write_access(0x0102U), TOKEN_DATA_ACCESS_ADMIN_PIN);
	zassert_equal(token_data_read_access(0x0103U), TOKEN_DATA_ACCESS_USER_PIN);
	zassert_equal(token_data_write_access(0x0103U), TOKEN_DATA_ACCESS_USER_PIN);
	zassert_equal(token_data_read_access(0x0104U), TOKEN_DATA_ACCESS_ADMIN_PIN);
	zassert_equal(token_data_write_access(0x0104U), TOKEN_DATA_ACCESS_ADMIN_PIN);
	zassert_equal(token_data_read_access(TOKEN_DATA_TAG_APPLICATION), TOKEN_DATA_ACCESS_ALWAYS);
	zassert_equal(token_data_write_access(TOKEN_DATA_TAG_APPLICATION), TOKEN_DATA_ACCESS_NEVER);
	zassert_equal(token_data_read_access(TOKEN_DATA_TAG_CERTIFICATE), TOKEN_DATA_ACCESS_ALWAYS);
	zassert_equal(token_data_write_access(0x00D3U), TOKEN_DATA_ACCESS_NEVER);
	zassert_equal(token_data_read_access(0x00D3U), TOKEN_DATA_ACCESS_NEVER);
	zassert_equal(token_data_read_access(0x7F66U), TOKEN_DATA_ACCESS_NEVER);
}

ZTEST(token_data, test_reads_do_not_overflow)
{
	zassert_equal(token_data_read(TOKEN_DATA_TAG_APPLICATION, test_area, token_openpgp_aid(),
				      test_value, 254U, &test_length),
		      -ENOBUFS);
	zassert_equal(test_length, 0U);
	zassert_equal(token_data_read(0x7F66U, test_area, token_openpgp_aid(), test_value,
				      sizeof(test_value), &test_length),
		      -ENOENT);
}
