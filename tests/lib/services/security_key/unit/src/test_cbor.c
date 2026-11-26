/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: the CBOR writer of the CTAP responses. The vectors are
 * those of RFC 8949, appendix A.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "security_key_cbor.h"

/* Longest encoding of a vector. */
#define TEST_ENCODING_SIZE_MAX 16U

/* Buffer of the writer. */
static uint8_t test_buffer[64];

/* Writer under test. */
static struct security_key_cbor_writer test_writer;

/**
 * @brief Check the bytes written since the start.
 *
 * @param expected Expected bytes.
 * @param size Number of expected bytes.
 */
static void test_assert_written(const uint8_t *expected, size_t size)
{
	size_t length = 0U;

	zassert_ok(security_key_cbor_finish(&test_writer, &length));
	zassert_equal(length, size, "length %zu, expected %zu", length, size);
	zassert_mem_equal(test_buffer, expected, size);
}

/**
 * @brief Before each test: a writer on an empty buffer.
 *
 * @param fixture Unused.
 */
static void cbor_before(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)memset(test_buffer, 0, sizeof(test_buffer));
	security_key_cbor_writer_init(&test_writer, test_buffer, sizeof(test_buffer));
}

ZTEST_SUITE(security_key_cbor, NULL, NULL, cbor_before, NULL, NULL);

ZTEST(security_key_cbor, test_integers_take_their_shortest_form)
{
	static const struct {
		int64_t value;
		uint8_t encoding[TEST_ENCODING_SIZE_MAX];
		size_t size;
	} vectors[] = {
		{0, {0x00}, 1},
		{23, {0x17}, 1},
		{24, {0x18, 0x18}, 2},
		{100, {0x18, 0x64}, 2},
		{1000, {0x19, 0x03, 0xe8}, 3},
		{1000000, {0x1a, 0x00, 0x0f, 0x42, 0x40}, 5},
		{1000000000000, {0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00}, 9},
		{-1, {0x20}, 1},
		{-10, {0x29}, 1},
		{-100, {0x38, 0x63}, 2},
		{-1000, {0x39, 0x03, 0xe7}, 3},
		{INT64_MIN, {0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(vectors); index++) {
		security_key_cbor_writer_init(&test_writer, test_buffer, sizeof(test_buffer));
		security_key_cbor_put_integer(&test_writer, vectors[index].value);
		test_assert_written(vectors[index].encoding, vectors[index].size);
	}
}

ZTEST(security_key_cbor, test_largest_unsigned_integer_takes_eight_bytes)
{
	static const uint8_t expected[] = {0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

	security_key_cbor_put_unsigned(&test_writer, UINT64_MAX);

	test_assert_written(expected, sizeof(expected));
}

ZTEST(security_key_cbor, test_strings_and_booleans)
{
	static const uint8_t bytes[] = {0x01, 0x02, 0x03, 0x04};
	static const uint8_t expected[] = {0x44, 0x01, 0x02, 0x03, 0x04, 0x40, 0x64,
					   'I',  'E',  'T',  'F',  0x60, 0xf5, 0xf4};

	security_key_cbor_put_bytes(&test_writer, bytes, sizeof(bytes));
	security_key_cbor_put_bytes(&test_writer, NULL, 0U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&test_writer, "IETF");
	security_key_cbor_put_text(&test_writer, NULL, 0U);
	security_key_cbor_put_bool(&test_writer, true);
	security_key_cbor_put_bool(&test_writer, false);

	test_assert_written(expected, sizeof(expected));
}

ZTEST(security_key_cbor, test_arrays_and_maps_have_definite_lengths)
{
	static const uint8_t expected[] = {0x80, 0x83, 0x01, 0x02, 0x03, 0xa0, 0xa2,
					   0x01, 0x02, 0x03, 0x04, 0x98, 0x19};

	security_key_cbor_start_array(&test_writer, 0U);
	security_key_cbor_start_array(&test_writer, 3U);
	security_key_cbor_put_unsigned(&test_writer, 1U);
	security_key_cbor_put_unsigned(&test_writer, 2U);
	security_key_cbor_put_unsigned(&test_writer, 3U);
	security_key_cbor_start_map(&test_writer, 0U);
	security_key_cbor_start_map(&test_writer, 2U);
	security_key_cbor_put_unsigned(&test_writer, 1U);
	security_key_cbor_put_unsigned(&test_writer, 2U);
	security_key_cbor_put_unsigned(&test_writer, 3U);
	security_key_cbor_put_unsigned(&test_writer, 4U);
	/* The head of an array of 25 items. */
	security_key_cbor_start_array(&test_writer, 25U);

	test_assert_written(expected, sizeof(expected));
}

ZTEST(security_key_cbor, test_write_that_does_not_fit_fails_the_writing)
{
	static const uint8_t bytes[8] = {0};
	size_t length = 0U;

	security_key_cbor_writer_init(&test_writer, test_buffer, 8U);
	security_key_cbor_put_bytes(&test_writer, bytes, sizeof(bytes));
	/* Nothing more is written, even what would fit. */
	security_key_cbor_put_bool(&test_writer, true);

	zassert_equal(security_key_cbor_finish(&test_writer, &length), -ENOMEM);
	zassert_equal(test_writer.length, 1U, "only the head was written");
}

ZTEST(security_key_cbor, test_head_that_does_not_fit_fails_the_writing)
{
	size_t length = 0U;

	security_key_cbor_writer_init(&test_writer, test_buffer, 2U);
	security_key_cbor_put_unsigned(&test_writer, 1000U);

	zassert_equal(security_key_cbor_finish(&test_writer, &length), -ENOMEM);
	zassert_equal(test_writer.length, 0U);
}
