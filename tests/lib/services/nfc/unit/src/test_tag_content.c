/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the NFC content service: image of the tag content.
 *
 * Reference vectors: the CC and TLV bytes follow the NFC Forum Type 5 Tag specification 1.0, with
 * the layout of nfc_tag_content.h. The NDEF bytes were checked against an independent encoder,
 * ndeflib 0.3.3: ndef.message_encoder([ndef.Record("text/vcard", "", payload)]).
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "nfc_tag_content.h"

/* Capability container of the layout. */
#define NFC_TEST_CC 0xe1, 0x43, 0x3f, 0x01

/* Record type "text/vcard". */
#define NFC_TEST_RECORD_TYPE 0x74, 0x65, 0x78, 0x74, 0x2f, 0x76, 0x63, 0x61, 0x72, 0x64

/* Terminator TLV. */
#define NFC_TEST_TERMINATOR 0xfe

/* Offset of the first byte after the T5T area of 504 bytes. */
#define NFC_TEST_AREA_END 508U

/* Largest header in the vectors: CC, 3-byte TLV length and long record header. */
#define NFC_TEST_HEADER_SIZE_MAX 24U

/** A vCard 3.0 with the content of FR-03, for a fictitious person. */
static const char nfc_test_vcard[] = "BEGIN:VCARD\r\n"
				     "VERSION:3.0\r\n"
				     "N:Doe;Jane;;;\r\n"
				     "FN:Jane Doe\r\n"
				     "TEL;TYPE=CELL:+34600000000\r\n"
				     "URL:https://www.linkedin.com/in/jane-doe\r\n"
				     "END:VCARD\r\n";

/** Reference vector: the bytes before the payload, for a payload of the test pattern. */
struct nfc_test_vector {
	/** Length of the payload. */
	size_t length;
	/** CC, NDEF message TLV header and record header. */
	uint8_t header[NFC_TEST_HEADER_SIZE_MAX];
	/** Size of the header. */
	size_t header_size;
};

/** Vectors at the length limits: TLV length field (255) and short record (255 bytes). */
static const struct nfc_test_vector nfc_test_vectors[] = {
	{1, {NFC_TEST_CC, 0x03, 0x0e, 0xd2, 0x0a, 0x01, NFC_TEST_RECORD_TYPE}, 19},
	{241, {NFC_TEST_CC, 0x03, 0xfe, 0xd2, 0x0a, 0xf1, NFC_TEST_RECORD_TYPE}, 19},
	{242, {NFC_TEST_CC, 0x03, 0xff, 0x00, 0xff, 0xd2, 0x0a, 0xf2, NFC_TEST_RECORD_TYPE}, 21},
	{255, {NFC_TEST_CC, 0x03, 0xff, 0x01, 0x0c, 0xd2, 0x0a, 0xff, NFC_TEST_RECORD_TYPE}, 21},
	{256,
	 {NFC_TEST_CC, 0x03, 0xff, 0x01, 0x10, 0xc2, 0x0a, 0x00, 0x00, 0x01, 0x00,
	  NFC_TEST_RECORD_TYPE},
	 24},
	{483,
	 {NFC_TEST_CC, 0x03, 0xff, 0x01, 0xf3, 0xc2, 0x0a, 0x00, 0x00, 0x01, 0xe3,
	  NFC_TEST_RECORD_TYPE},
	 24},
};

/* Image built by the code under test, and image expected. */
static uint8_t nfc_test_image[NFC_TAG_CONTENT_SIZE];
static uint8_t nfc_test_expected[NFC_TAG_CONTENT_SIZE];

/* Payload of the test pattern. */
static uint8_t nfc_test_payload[NFC_TAG_CONTENT_VCARD_SIZE_MAX + 1U];

/**
 * @brief Fill a buffer with printable ASCII characters, ' ' to '~' and again.
 *
 * @param[out] buffer Buffer to fill.
 * @param length Length of the buffer.
 */
static void nfc_test_fill_pattern(uint8_t *buffer, size_t length)
{
	for (size_t index = 0; index < length; index++) {
		buffer[index] = (uint8_t)(0x20U + (index % 0x5fU));
	}
}

/**
 * @brief Build an expected image: header, payload, terminator TLV and zeros.
 *
 * @param header Bytes before the payload.
 * @param header_size Size of the header.
 * @param payload Payload of the record.
 * @param length Length of the payload.
 * @param[out] image Expected image, NFC_TAG_CONTENT_SIZE bytes.
 */
static void nfc_test_build_expected(const uint8_t *header, size_t header_size,
				    const uint8_t *payload, size_t length, uint8_t *image)
{
	(void)memset(image, 0, NFC_TAG_CONTENT_SIZE);
	(void)memcpy(image, header, header_size);
	(void)memcpy(&image[header_size], payload, length);
	image[header_size + length] = NFC_TEST_TERMINATOR;
}

/**
 * @brief Suite setup before each test: the test pattern in the payload buffer.
 *
 * @param fixture Unused.
 */
static void nfc_test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	nfc_test_fill_pattern(nfc_test_payload, sizeof(nfc_test_payload));
}

ZTEST_SUITE(nfc_tag_content, NULL, NULL, nfc_test_before, NULL, NULL);

/** @verifies COM-02 */
ZTEST(nfc_tag_content, test_empty_vcard_gives_an_empty_ndef_message)
{
	static const uint8_t header[] = {NFC_TEST_CC, 0x03, 0x00};

	zassert_equal(sizeof(header) + 1U, NFC_TAG_CONTENT_EMPTY_HEADER_SIZE);

	(void)memset(nfc_test_image, 0xaa, sizeof(nfc_test_image));
	zassert_ok(nfc_tag_content_build(NULL, 0, nfc_test_image));

	nfc_test_build_expected(header, sizeof(header), NULL, 0, nfc_test_expected);
	zassert_mem_equal(nfc_test_image, nfc_test_expected, NFC_TAG_CONTENT_SIZE);
}

/** @verifies FR-03, COM-02 */
ZTEST(nfc_tag_content, test_vcard_is_one_media_type_record)
{
	static const uint8_t header[] = {NFC_TEST_CC,         0x03, 0x94, 0xd2, 0x0a, 0x87,
					 NFC_TEST_RECORD_TYPE};
	const size_t length = sizeof(nfc_test_vcard) - 1U;

	zassert_equal(length, 135);
	zassert_ok(nfc_tag_content_build((const uint8_t *)nfc_test_vcard, length, nfc_test_image));

	nfc_test_build_expected(header, sizeof(header), (const uint8_t *)nfc_test_vcard, length,
				nfc_test_expected);
	zassert_mem_equal(nfc_test_image, nfc_test_expected, NFC_TAG_CONTENT_SIZE);
}

/** @verifies COM-02 */
ZTEST(nfc_tag_content, test_headers_match_the_reference_vectors_at_the_length_limits)
{
	for (size_t index = 0; index < ARRAY_SIZE(nfc_test_vectors); index++) {
		const struct nfc_test_vector *vector = &nfc_test_vectors[index];

		zassert_ok(nfc_tag_content_build(nfc_test_payload, vector->length, nfc_test_image),
			   "length %zu", vector->length);

		nfc_test_build_expected(vector->header, vector->header_size, nfc_test_payload,
					vector->length, nfc_test_expected);
		zassert_mem_equal(nfc_test_image, nfc_test_expected, NFC_TAG_CONTENT_SIZE,
				  "length %zu", vector->length);
	}
}

ZTEST(nfc_tag_content, test_longest_vcard_ends_at_the_end_of_the_area)
{
	const struct nfc_test_vector *longest = &nfc_test_vectors[ARRAY_SIZE(nfc_test_vectors) - 1];

	zassert_equal(longest->length, NFC_TAG_CONTENT_VCARD_SIZE_MAX);
	zassert_equal(longest->header_size + longest->length + 1U, NFC_TEST_AREA_END);
}

ZTEST(nfc_tag_content, test_vcard_longer_than_the_area_is_rejected)
{
	(void)memset(nfc_test_image, 0xaa, sizeof(nfc_test_image));
	(void)memset(nfc_test_expected, 0xaa, sizeof(nfc_test_expected));

	zassert_equal(nfc_tag_content_build(nfc_test_payload, NFC_TAG_CONTENT_VCARD_SIZE_MAX + 1U,
					    nfc_test_image),
		      -EMSGSIZE);
	zassert_mem_equal(nfc_test_image, nfc_test_expected, NFC_TAG_CONTENT_SIZE);
}

ZTEST(nfc_tag_content, test_missing_vcard_with_a_length_is_rejected)
{
	zassert_equal(nfc_tag_content_build(NULL, 1, nfc_test_image), -EINVAL);
}

ZTEST(nfc_tag_content, test_parse_finds_the_vcard_of_every_length)
{
	for (size_t length = 0; length <= NFC_TAG_CONTENT_VCARD_SIZE_MAX; length++) {
		size_t offset = 0;
		size_t parsed_length = SIZE_MAX;

		zassert_ok(nfc_tag_content_build(nfc_test_payload, length, nfc_test_image));
		zassert_ok(nfc_tag_content_parse(nfc_test_image, &offset, &parsed_length),
			   "length %zu", length);
		zassert_equal(parsed_length, length);
		zassert_true(offset + length < NFC_TEST_AREA_END, "length %zu", length);
		zassert_mem_equal(&nfc_test_image[offset], nfc_test_payload, length, "length %zu",
				  length);
	}
}

ZTEST(nfc_tag_content, test_parse_reports_a_tag_without_capability_container)
{
	size_t offset;
	size_t length;

	/* A factory-new tag holds zeros. */
	(void)memset(nfc_test_image, 0, sizeof(nfc_test_image));
	zassert_equal(nfc_tag_content_parse(nfc_test_image, &offset, &length), -ENODATA);

	(void)memset(nfc_test_image, 0xff, sizeof(nfc_test_image));
	zassert_equal(nfc_tag_content_parse(nfc_test_image, &offset, &length), -ENODATA);
}

ZTEST(nfc_tag_content, test_parse_rejects_another_capability_container)
{
	static const uint8_t other_layouts[][4] = {
		{0xe2, 0x43, 0x3f, 0x01}, /* 2-byte block addresses */
		{0xe1, 0x40, 0x3f, 0x01}, /* write access always */
		{0xe1, 0x43, 0x40, 0x01}, /* other T5T area size */
		{0xe1, 0x43, 0x3f, 0x00}, /* other features */
	};
	size_t offset;
	size_t length;

	for (size_t index = 0; index < ARRAY_SIZE(other_layouts); index++) {
		zassert_ok(nfc_tag_content_build(nfc_test_payload, 10, nfc_test_image));
		(void)memcpy(nfc_test_image, other_layouts[index], sizeof(other_layouts[index]));

		zassert_equal(nfc_tag_content_parse(nfc_test_image, &offset, &length), -EBADMSG,
			      "layout %zu", index);
	}
}

ZTEST(nfc_tag_content, test_parse_rejects_any_altered_header_byte)
{
	/* A short record with a 1-byte TLV length, and a long record with a 3-byte one. */
	const size_t lengths[] = {sizeof(nfc_test_vcard) - 1U, 300};

	for (size_t case_index = 0; case_index < ARRAY_SIZE(lengths); case_index++) {
		size_t payload_offset;
		size_t length;

		zassert_ok(nfc_tag_content_build(nfc_test_payload, lengths[case_index],
						 nfc_test_expected));
		zassert_ok(nfc_tag_content_parse(nfc_test_expected, &payload_offset, &length));

		/* Every byte before the payload, then the terminator TLV after it. */
		for (size_t index = 0; index <= payload_offset; index++) {
			const size_t altered =
				(index < payload_offset) ? index : (payload_offset + length);
			const int expected = (altered == 0U) ? -ENODATA : -EBADMSG;
			size_t offset;

			(void)memcpy(nfc_test_image, nfc_test_expected, sizeof(nfc_test_image));
			nfc_test_image[altered] ^= 0xffU;

			zassert_equal(nfc_tag_content_parse(nfc_test_image, &offset, &length),
				      expected, "length %zu, byte %zu", lengths[case_index],
				      altered);
		}
	}
}

ZTEST(nfc_tag_content, test_parse_rejects_layouts_the_build_never_writes)
{
	static const struct {
		const char *name;
		uint8_t header[NFC_TEST_HEADER_SIZE_MAX];
		size_t header_size;
		size_t payload_length;
	} cases[] = {
		{"3-byte TLV length below 255",
		 {NFC_TEST_CC, 0x03, 0xff, 0x00, 0x0e, 0xd2, 0x0a, 0x01, NFC_TEST_RECORD_TYPE},
		 21,
		 1},
		{"long record for a short payload",
		 {NFC_TEST_CC, 0x03, 0x11, 0xc2, 0x0a, 0x00, 0x00, 0x00, 0x01,
		  NFC_TEST_RECORD_TYPE},
		 22,
		 1},
		{"record without payload",
		 {NFC_TEST_CC, 0x03, 0x0d, 0xd2, 0x0a, 0x00, NFC_TEST_RECORD_TYPE},
		 19,
		 0},
		{"first of several records",
		 {NFC_TEST_CC, 0x03, 0x0e, 0x92, 0x0a, 0x01, NFC_TEST_RECORD_TYPE},
		 19,
		 1},
		{"other media type",
		 {NFC_TEST_CC, 0x03, 0x0e, 0xd2, 0x0a, 0x01, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x70,
		  0x6c, 0x61, 0x69, 0x6e},
		 19,
		 1},
		{"terminator after the T5T area",
		 {NFC_TEST_CC, 0x03, 0xff, 0x01, 0xf4, 0xc2, 0x0a, 0x00, 0x00, 0x01, 0xe4,
		  NFC_TEST_RECORD_TYPE},
		 24,
		 484},
	};
	size_t offset;
	size_t length;

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		nfc_test_build_expected(cases[index].header, cases[index].header_size,
					nfc_test_payload, cases[index].payload_length,
					nfc_test_image);

		zassert_equal(nfc_tag_content_parse(nfc_test_image, &offset, &length), -EBADMSG,
			      "%s", cases[index].name);
	}
}
