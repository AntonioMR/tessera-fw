/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the crypto service: record of the key of a private key slot.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include "crypto_key_record.h"

/** Encoded record of the tests, then extra bytes of the zone. */
static uint8_t test_buffer[CRYPTO_KEY_RECORD_SIZE_MAX + 8U];

/**
 * @brief Record of a NIST key pair, with a public key pattern.
 *
 * @param slot Slot number.
 * @param bits Size of the key pair in bits.
 *
 * @return Record.
 */
static struct crypto_key_record test_record(uint8_t slot, size_t bits)
{
	struct crypto_key_record record = {
		.slot = slot,
		.type = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
		.bits = bits,
		.public_key_length = crypto_key_record_public_key_length(bits),
	};

	for (size_t index = 0; index < record.public_key_length; index++) {
		record.public_key[index] = (uint8_t)(0x10U + index);
	}
	record.public_key[0] = 0x04;

	return record;
}

ZTEST_SUITE(crypto_key_record, NULL, NULL, NULL, NULL, NULL);

ZTEST(crypto_key_record, test_public_key_length_of_each_curve)
{
	zassert_equal(crypto_key_record_public_key_length(256U), 65U);
	zassert_equal(crypto_key_record_public_key_length(384U), 97U);
	zassert_equal(crypto_key_record_public_key_length(521U), 133U);
	zassert_equal(crypto_key_record_public_key_length(255U), 0U);
	zassert_equal(crypto_key_record_public_key_length(0U), 0U);
}

ZTEST(crypto_key_record, test_record_reads_back_on_each_curve)
{
	static const size_t sizes[] = {256U, 384U, 521U};
	struct crypto_key_record parsed;

	for (size_t index = 0; index < ARRAY_SIZE(sizes); index++) {
		const struct crypto_key_record record = test_record(3U, sizes[index]);
		size_t length;

		memset(test_buffer, 0xee, sizeof(test_buffer));
		length = crypto_key_record_encode(&record, test_buffer);

		zassert_equal(length, CRYPTO_KEY_RECORD_HEADER_SIZE + record.public_key_length);
		zassert_equal(test_buffer[0], CRYPTO_KEY_RECORD_VERSION);
		zassert_equal(test_buffer[1], 3U);

		memset(&parsed, 0, sizeof(parsed));
		zassert_ok(crypto_key_record_parse(test_buffer, sizeof(test_buffer), 3U, &parsed));
		zassert_equal(parsed.slot, record.slot);
		zassert_equal(parsed.type, record.type);
		zassert_equal(parsed.bits, record.bits);
		zassert_equal(parsed.public_key_length, record.public_key_length);
		zassert_mem_equal(parsed.public_key, record.public_key, record.public_key_length);
	}
}

ZTEST(crypto_key_record, test_zone_without_record)
{
	struct crypto_key_record parsed;

	/* A new zone, an erased record, a zone that reads 0xFF. */
	memset(test_buffer, 0x00, sizeof(test_buffer));
	zassert_equal(crypto_key_record_parse(test_buffer, sizeof(test_buffer), 1U, &parsed),
		      -ENOENT);
	memset(test_buffer, 0xff, sizeof(test_buffer));
	zassert_equal(crypto_key_record_parse(test_buffer, sizeof(test_buffer), 1U, &parsed),
		      -ENOENT);

	/* Shorter than the header. */
	test_buffer[0] = CRYPTO_KEY_RECORD_VERSION;
	zassert_equal(crypto_key_record_parse(test_buffer, CRYPTO_KEY_RECORD_HEADER_SIZE - 1U, 1U,
					      &parsed),
		      -ENOENT);
}

ZTEST(crypto_key_record, test_inconsistent_record_is_reported)
{
	const struct crypto_key_record record = test_record(2U, 384U);
	struct crypto_key_record parsed;
	size_t length;

	length = crypto_key_record_encode(&record, test_buffer);

	/* The record of another slot. */
	zassert_equal(crypto_key_record_parse(test_buffer, length, 1U, &parsed), -EILSEQ);

	/* Cut short. */
	zassert_equal(crypto_key_record_parse(test_buffer, length - 1U, 2U, &parsed), -EILSEQ);

	/* Another key type, size, length of the public key, or point representation. */
	test_buffer[2] ^= 0x01U;
	zassert_equal(crypto_key_record_parse(test_buffer, length, 2U, &parsed), -EILSEQ);
	test_buffer[2] ^= 0x01U;
	test_buffer[5] = 0xc0;
	zassert_equal(crypto_key_record_parse(test_buffer, length, 2U, &parsed), -EILSEQ);
	test_buffer[5] = (uint8_t)384U;
	test_buffer[7] = 65U;
	zassert_equal(crypto_key_record_parse(test_buffer, length, 2U, &parsed), -EILSEQ);
	test_buffer[7] = 97U;
	test_buffer[CRYPTO_KEY_RECORD_HEADER_SIZE] = 0x02;
	zassert_equal(crypto_key_record_parse(test_buffer, length, 2U, &parsed), -EILSEQ);

	test_buffer[CRYPTO_KEY_RECORD_HEADER_SIZE] = 0x04;
	zassert_ok(crypto_key_record_parse(test_buffer, length, 2U, &parsed));
}
