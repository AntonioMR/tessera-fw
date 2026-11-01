/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the STSAFE-A120 driver: host-side cryptography of the platform layer of STSELib
 * (AES-CMAC, AES-CBC, AES-ECB through PSA), with known-answer vectors.
 *
 * Vectors:
 * - AES-CMAC: NIST SP 800-38B examples (CSRC "AES_CMAC.pdf"), as in the CMAC self-test of
 *   TF-PSA-Crypto (drivers/builtin/src/cmac.c): messages of 0, 16, 20 and 64 bytes, AES-128 and
 *   AES-256 keys.
 * - AES-CBC: NIST SP 800-38A F.2.1 and F.2.2 (CBC-AES128).
 * - AES-ECB: NIST SP 800-38A F.1.1 (ECB-AES128), first block, and a two-block vector of the PSA
 *   tests of TF-PSA-Crypto (tests/suites/test_suite_psa_crypto.data).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include "core/stse_platform.h"
#include "core/stse_return_codes.h"

/** AES block size. */
#define TEST_BLOCK_SIZE 16U

/** Tag length of the C-MAC and R-MAC of the STSAFE-A120 (STSAFEA_MAC_SIZE). */
#define TEST_SESSION_TAG_SIZE 4U

/*
 * Vectors: eight bytes per line, two lines per AES block, so that they read like the NIST
 * documents. clang-format would pack the bytes across the block boundaries.
 */
/* clang-format off */

/** AES-128 key of the NIST examples (SP 800-38A, SP 800-38B). */
static const uint8_t test_aes_128_key[16] = {
	0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
	0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
};

/** AES-256 key of the NIST examples (SP 800-38B). */
static const uint8_t test_aes_256_key[32] = {
	0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
	0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
	0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
	0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
};

/** Message of the NIST examples: the four plaintext blocks of SP 800-38A. */
static const uint8_t test_message[64] = {
	0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
	0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
	0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
	0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
	0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
	0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
	0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
	0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
};

/** Message lengths of the CMAC examples, in bytes. */
static const uint16_t test_cmac_lengths[] = {0, 16, 20, 64};

/** CMAC of the message prefixes with the AES-128 key. */
static const uint8_t test_cmac_aes_128[][TEST_BLOCK_SIZE] = {
	{0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
	 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46},
	{0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
	 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c},
	{0x7d, 0x85, 0x44, 0x9e, 0xa6, 0xea, 0x19, 0xc8,
	 0x23, 0xa7, 0xbf, 0x78, 0x83, 0x7d, 0xfa, 0xde},
	{0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
	 0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe},
};

/** CMAC of the message prefixes with the AES-256 key. */
static const uint8_t test_cmac_aes_256[][TEST_BLOCK_SIZE] = {
	{0x02, 0x89, 0x62, 0xf6, 0x1b, 0x7b, 0xf8, 0x9e,
	 0xfc, 0x6b, 0x55, 0x1f, 0x46, 0x67, 0xd9, 0x83},
	{0x28, 0xa7, 0x02, 0x3f, 0x45, 0x2e, 0x8f, 0x82,
	 0xbd, 0x4b, 0xf2, 0x8d, 0x8c, 0x37, 0xc3, 0x5c},
	{0x15, 0x67, 0x27, 0xdc, 0x08, 0x78, 0x94, 0x4a,
	 0x02, 0x3c, 0x1f, 0xe0, 0x3b, 0xad, 0x6d, 0x93},
	{0xe1, 0x99, 0x21, 0x90, 0x54, 0x9f, 0x6e, 0xd5,
	 0x69, 0x6a, 0x2c, 0x05, 0x6c, 0x31, 0x54, 0x10},
};

/** Initial value of the CBC example. */
static const uint8_t test_cbc_initial_value[TEST_BLOCK_SIZE] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

/** CBC-AES128 ciphertext of the message. */
static const uint8_t test_cbc_ciphertext[64] = {
	0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
	0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
	0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee,
	0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2,
	0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b,
	0x71, 0x16, 0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16,
	0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09,
	0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7,
};

/** ECB-AES128 plaintext of two blocks: the first message block, then its ciphertext. */
static const uint8_t test_ecb_plaintext[32] = {
	0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
	0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
	0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
	0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97,
};

/** ECB-AES128 ciphertext of the two blocks. */
static const uint8_t test_ecb_ciphertext[32] = {
	0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
	0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97,
	0x22, 0x49, 0xa2, 0x63, 0x8c, 0x6f, 0x1c, 0x75,
	0x5a, 0x84, 0xf9, 0x68, 0x1a, 0x9f, 0x08, 0xc1,
};

/* clang-format on */

/**
 * @brief Count the volatile keys of the PSA key store.
 *
 * mbedtls_psa_get_stats() is an extension of the PSA core of Mbed TLS, the core of native_sim.
 *
 * @return Number of key slots that hold a volatile key.
 */
static size_t test_volatile_key_count(void)
{
	mbedtls_psa_stats_t statistics;

	mbedtls_psa_get_stats(&statistics);

	return statistics.MBEDTLS_PRIVATE(volatile_slots);
}

/**
 * @brief Compute an AES-CMAC through the platform functions, in one piece.
 *
 * @param key Key.
 * @param key_length Length of the key in bytes.
 * @param message Message.
 * @param length Length of the message in bytes.
 * @param tag_size Length of the tag in bytes.
 * @param[out] tag Tag.
 *
 * @return Status of the first platform function that failed, or STSE_OK.
 */
static stse_ReturnCode_t test_cmac_compute(const uint8_t *key, uint16_t key_length,
					   const uint8_t *message, uint16_t length,
					   uint16_t tag_size, uint8_t *tag)
{
	uint8_t tag_length = 0;
	stse_ReturnCode_t result;

	result = stse_platform_aes_cmac_init(key, key_length, tag_size);
	if (result == STSE_OK) {
		result = stse_platform_aes_cmac_append((uint8_t *)message, length);
	}
	if (result == STSE_OK) {
		result = stse_platform_aes_cmac_compute_finish(tag, &tag_length);
	}
	if ((result == STSE_OK) && (tag_length != tag_size)) {
		result = STSE_UNEXPECTED_ERROR;
	}

	return result;
}

/**
 * @brief Suite setup: initialise PSA through the platform layer.
 *
 * @return No fixture.
 */
static void *test_platform_crypto_setup(void)
{
	zassert_equal(stse_platform_crypto_init(), STSE_OK);

	return NULL;
}

/**
 * @brief After each test: end any CMAC computation that the test left in progress.
 *
 * @param fixture Unused.
 */
static void test_platform_crypto_end_cmac(void *fixture)
{
	uint8_t tag[TEST_BLOCK_SIZE];
	uint8_t tag_length;

	ARG_UNUSED(fixture);

	(void)stse_platform_aes_cmac_compute_finish(tag, &tag_length);
}

ZTEST_SUITE(stsafe_a120_platform_crypto, NULL, test_platform_crypto_setup, NULL,
	    test_platform_crypto_end_cmac, NULL);

ZTEST(stsafe_a120_platform_crypto, test_crypto_initialisation_may_be_repeated)
{
	zassert_equal(stse_platform_crypto_init(), STSE_OK);
	zassert_equal(stse_platform_crypto_init(), STSE_OK);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform_crypto, test_cmac_matches_the_nist_examples)
{
	uint8_t tag[TEST_BLOCK_SIZE];

	for (size_t index = 0; index < ARRAY_SIZE(test_cmac_lengths); index++) {
		zassert_equal(test_cmac_compute(test_aes_128_key, sizeof(test_aes_128_key),
						test_message, test_cmac_lengths[index],
						TEST_BLOCK_SIZE, tag),
			      STSE_OK, "AES-128, %u bytes", test_cmac_lengths[index]);
		zassert_mem_equal(tag, test_cmac_aes_128[index], TEST_BLOCK_SIZE,
				  "AES-128, %u bytes", test_cmac_lengths[index]);

		zassert_equal(test_cmac_compute(test_aes_256_key, sizeof(test_aes_256_key),
						test_message, test_cmac_lengths[index],
						TEST_BLOCK_SIZE, tag),
			      STSE_OK, "AES-256, %u bytes", test_cmac_lengths[index]);
		zassert_mem_equal(tag, test_cmac_aes_256[index], TEST_BLOCK_SIZE,
				  "AES-256, %u bytes", test_cmac_lengths[index]);
	}
}

ZTEST(stsafe_a120_platform_crypto, test_cmac_of_pieces_is_the_cmac_of_the_whole)
{
	/* Pieces of the 64-byte message, like the blocks that STSELib appends (0 = empty piece). */
	static const uint16_t splits[][5] = {
		{16, 16, 16, 16, 0},
		{8, 16, 24, 16, 0},
		{0, 1, 15, 47, 1},
		{64, 0, 0, 0, 0},
	};
	uint8_t tag[TEST_BLOCK_SIZE];
	uint8_t tag_length = 0;

	for (size_t split = 0; split < ARRAY_SIZE(splits); split++) {
		uint16_t offset = 0;

		zassert_equal(stse_platform_aes_cmac_init(
				      test_aes_128_key, sizeof(test_aes_128_key), TEST_BLOCK_SIZE),
			      STSE_OK);
		for (size_t piece = 0; piece < ARRAY_SIZE(splits[split]); piece++) {
			zassert_equal(
				stse_platform_aes_cmac_append((uint8_t *)&test_message[offset],
							      splits[split][piece]),
				STSE_OK, "split %zu, piece %zu", split, piece);
			offset += splits[split][piece];
		}
		zassert_equal(offset, sizeof(test_message));
		zassert_equal(stse_platform_aes_cmac_compute_finish(tag, &tag_length), STSE_OK);
		zassert_equal(tag_length, TEST_BLOCK_SIZE);
		zassert_mem_equal(tag, test_cmac_aes_128[3], TEST_BLOCK_SIZE, "split %zu", split);
	}
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform_crypto, test_cmac_tag_is_truncated_to_the_expected_length)
{
	uint8_t tag[TEST_BLOCK_SIZE];

	(void)memset(tag, 0xee, sizeof(tag));

	zassert_equal(test_cmac_compute(test_aes_128_key, sizeof(test_aes_128_key), test_message,
					16, TEST_SESSION_TAG_SIZE, tag),
		      STSE_OK);
	/* The leftmost bytes of the CMAC (SP 800-38B, section 6.2), nothing written after them. */
	zassert_mem_equal(tag, test_cmac_aes_128[1], TEST_SESSION_TAG_SIZE);
	zassert_equal(tag[TEST_SESSION_TAG_SIZE], 0xee);
}

ZTEST(stsafe_a120_platform_crypto, test_cmac_verification_accepts_the_right_tag)
{
	uint8_t tag[TEST_SESSION_TAG_SIZE];

	(void)memcpy(tag, test_cmac_aes_128[2], sizeof(tag));

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  sizeof(tag)),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_append((uint8_t *)test_message, 20), STSE_OK);
	zassert_equal(stse_platform_aes_cmac_verify_finish(tag), STSE_OK);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform_crypto, test_cmac_verification_refuses_any_wrong_bit)
{
	uint8_t tag[TEST_SESSION_TAG_SIZE];

	for (size_t bit = 0; bit < (8U * sizeof(tag)); bit++) {
		(void)memcpy(tag, test_cmac_aes_128[2], sizeof(tag));
		tag[bit / 8U] ^= (uint8_t)BIT(bit % 8U);

		zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key,
							  sizeof(test_aes_128_key), sizeof(tag)),
			      STSE_OK);
		zassert_equal(stse_platform_aes_cmac_append((uint8_t *)test_message, 20), STSE_OK);
		zassert_equal(stse_platform_aes_cmac_verify_finish(tag),
			      STSE_PLATFORM_AES_CMAC_VERIFY_ERROR, "bit %zu", bit);
	}
}

ZTEST(stsafe_a120_platform_crypto, test_cmac_without_a_start_is_refused)
{
	uint8_t tag[TEST_BLOCK_SIZE] = {0};
	uint8_t tag_length = 0;

	zassert_equal(stse_platform_aes_cmac_append((uint8_t *)test_message, 16),
		      STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);
	zassert_equal(stse_platform_aes_cmac_compute_finish(tag, &tag_length),
		      STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);
	zassert_equal(stse_platform_aes_cmac_verify_finish(tag),
		      STSE_PLATFORM_AES_CMAC_VERIFY_ERROR);
}

ZTEST(stsafe_a120_platform_crypto, test_cmac_finish_ends_the_computation)
{
	uint8_t tag[TEST_BLOCK_SIZE];
	uint8_t tag_length = 0;

	zassert_equal(test_cmac_compute(test_aes_128_key, sizeof(test_aes_128_key), test_message,
					16, TEST_BLOCK_SIZE, tag),
		      STSE_OK);

	zassert_equal(stse_platform_aes_cmac_append((uint8_t *)test_message, 16),
		      STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);
	zassert_equal(stse_platform_aes_cmac_compute_finish(tag, &tag_length),
		      STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);
}

ZTEST(stsafe_a120_platform_crypto, test_cmac_start_abandons_an_unfinished_computation)
{
	uint8_t tag[TEST_BLOCK_SIZE];
	uint8_t tag_length = 0;

	zassert_equal(stse_platform_aes_cmac_init(test_aes_256_key, sizeof(test_aes_256_key),
						  TEST_SESSION_TAG_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_append((uint8_t *)&test_message[32], 32), STSE_OK);

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_BLOCK_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_append((uint8_t *)test_message, 64), STSE_OK);
	zassert_equal(stse_platform_aes_cmac_compute_finish(tag, &tag_length), STSE_OK);
	zassert_equal(tag_length, TEST_BLOCK_SIZE);
	zassert_mem_equal(tag, test_cmac_aes_128[3], TEST_BLOCK_SIZE);
}

ZTEST(stsafe_a120_platform_crypto, test_cmac_invalid_parameters_are_refused)
{
	static const uint16_t key_lengths[] = {0, 15, 17, 24, 31, 33};
	uint8_t tag[TEST_BLOCK_SIZE];
	uint8_t tag_length = 0;

	zassert_equal(stse_platform_aes_cmac_init(NULL, sizeof(test_aes_128_key), TEST_BLOCK_SIZE),
		      STSE_PLATFORM_INVALID_PARAMETER);
	for (size_t index = 0; index < ARRAY_SIZE(key_lengths); index++) {
		zassert_equal(stse_platform_aes_cmac_init(test_aes_256_key, key_lengths[index],
							  TEST_BLOCK_SIZE),
			      STSE_PLATFORM_INVALID_PARAMETER, "key length %u", key_lengths[index]);
	}
	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key), 0),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_BLOCK_SIZE + 1U),
		      STSE_PLATFORM_INVALID_PARAMETER);

	/* A missing input or output also ends the computation. */
	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_BLOCK_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_append(NULL, 16), STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_cmac_compute_finish(tag, &tag_length),
		      STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_BLOCK_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_compute_finish(NULL, &tag_length),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_cmac_compute_finish(tag, &tag_length),
		      STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_BLOCK_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_compute_finish(tag, NULL),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_cmac_compute_finish(tag, &tag_length),
		      STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_BLOCK_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_verify_finish(NULL), STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_cmac_verify_finish(tag),
		      STSE_PLATFORM_AES_CMAC_VERIFY_ERROR);
}

ZTEST(stsafe_a120_platform_crypto, test_cmac_accepts_an_empty_piece_without_bytes)
{
	uint8_t tag[TEST_BLOCK_SIZE];
	uint8_t tag_length = 0;

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_BLOCK_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_append(NULL, 0), STSE_OK);
	zassert_equal(stse_platform_aes_cmac_compute_finish(tag, &tag_length), STSE_OK);
	zassert_mem_equal(tag, test_cmac_aes_128[0], TEST_BLOCK_SIZE);
}

ZTEST(stsafe_a120_platform_crypto, test_full_key_store_is_reported_as_an_error)
{
	psa_key_id_t keys[CONFIG_MBEDTLS_PSA_KEY_SLOT_COUNT];
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t initial_value[TEST_BLOCK_SIZE] = {0};
	uint8_t buffer[TEST_BLOCK_SIZE];
	uint16_t length;
	size_t key_count = 0;

	/* Fill the key store of the PSA core: no key can be imported for an operation. */
	psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attributes, 128U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECB_NO_PADDING);
	while ((key_count < ARRAY_SIZE(keys)) &&
	       (psa_import_key(&attributes, test_aes_128_key, sizeof(test_aes_128_key),
			       &keys[key_count]) == PSA_SUCCESS)) {
		key_count++;
	}
	psa_reset_key_attributes(&attributes);

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_SESSION_TAG_SIZE),
		      STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);
	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_cbc_enc(test_message, TEST_BLOCK_SIZE, initial_value,
						test_aes_128_key, sizeof(test_aes_128_key), buffer,
						&length),
		      STSE_PLATFORM_AES_CBC_ENCRYPT_ERROR);
	zassert_equal(stse_platform_aes_cbc_dec(test_message, TEST_BLOCK_SIZE, initial_value,
						test_aes_128_key, sizeof(test_aes_128_key), buffer,
						&length),
		      STSE_PLATFORM_AES_CBC_DECRYPT_ERROR);
	zassert_equal(stse_platform_aes_ecb_enc(test_message, TEST_BLOCK_SIZE, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_PLATFORM_AES_ECB_ENCRYPT_ERROR);
	zassert_equal(length, sizeof(buffer), "output length changed by a failure");

	for (size_t index = 0; index < key_count; index++) {
		zassert_equal(psa_destroy_key(keys[index]), PSA_SUCCESS);
	}

	zassert_equal(stse_platform_aes_ecb_enc(test_message, TEST_BLOCK_SIZE, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_OK);
	zassert_mem_equal(buffer, test_ecb_ciphertext, TEST_BLOCK_SIZE);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform_crypto, test_cbc_encryption_matches_the_nist_example)
{
	uint8_t initial_value[TEST_BLOCK_SIZE];
	uint8_t ciphertext[sizeof(test_message)];
	uint16_t ciphertext_length = sizeof(ciphertext);

	(void)memcpy(initial_value, test_cbc_initial_value, sizeof(initial_value));

	zassert_equal(stse_platform_aes_cbc_enc(test_message, sizeof(test_message), initial_value,
						test_aes_128_key, sizeof(test_aes_128_key),
						ciphertext, &ciphertext_length),
		      STSE_OK);
	zassert_equal(ciphertext_length, sizeof(test_cbc_ciphertext));
	zassert_mem_equal(ciphertext, test_cbc_ciphertext, sizeof(test_cbc_ciphertext));
	/* STSELib passes its initial value again for nothing else: it is not updated. */
	zassert_mem_equal(initial_value, test_cbc_initial_value, sizeof(initial_value));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform_crypto, test_cbc_decryption_matches_the_nist_example)
{
	uint8_t initial_value[TEST_BLOCK_SIZE];
	uint8_t plaintext[sizeof(test_cbc_ciphertext)];
	uint16_t plaintext_length = sizeof(plaintext);

	(void)memcpy(initial_value, test_cbc_initial_value, sizeof(initial_value));

	zassert_equal(stse_platform_aes_cbc_dec(test_cbc_ciphertext, sizeof(test_cbc_ciphertext),
						initial_value, test_aes_128_key,
						sizeof(test_aes_128_key), plaintext,
						&plaintext_length),
		      STSE_OK);
	zassert_equal(plaintext_length, sizeof(test_message));
	zassert_mem_equal(plaintext, test_message, sizeof(test_message));
}

ZTEST(stsafe_a120_platform_crypto, test_cbc_works_in_place)
{
	uint8_t initial_value[TEST_BLOCK_SIZE];
	uint8_t buffer[sizeof(test_message)];
	uint16_t length = sizeof(buffer);

	(void)memcpy(initial_value, test_cbc_initial_value, sizeof(initial_value));
	(void)memcpy(buffer, test_message, sizeof(buffer));

	zassert_equal(stse_platform_aes_cbc_enc(buffer, sizeof(buffer), initial_value,
						test_aes_128_key, sizeof(test_aes_128_key), buffer,
						&length),
		      STSE_OK);
	zassert_mem_equal(buffer, test_cbc_ciphertext, sizeof(buffer));

	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_cbc_dec(buffer, sizeof(buffer), initial_value,
						test_aes_128_key, sizeof(test_aes_128_key), buffer,
						&length),
		      STSE_OK);
	zassert_mem_equal(buffer, test_message, sizeof(buffer));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform_crypto, test_ecb_encryption_matches_the_nist_example)
{
	uint8_t buffer[sizeof(test_ecb_plaintext)];
	uint16_t length = TEST_BLOCK_SIZE;

	/* One block, in place: the initial value of the session encryption in STSELib. */
	(void)memcpy(buffer, test_ecb_plaintext, TEST_BLOCK_SIZE);
	zassert_equal(stse_platform_aes_ecb_enc(buffer, TEST_BLOCK_SIZE, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_OK);
	zassert_equal(length, TEST_BLOCK_SIZE);
	zassert_mem_equal(buffer, test_ecb_ciphertext, TEST_BLOCK_SIZE);

	/* Two blocks, encrypted independently. */
	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_ecb_enc(test_ecb_plaintext, sizeof(test_ecb_plaintext),
						test_aes_128_key, sizeof(test_aes_128_key), buffer,
						&length),
		      STSE_OK);
	zassert_equal(length, sizeof(test_ecb_ciphertext));
	zassert_mem_equal(buffer, test_ecb_ciphertext, sizeof(test_ecb_ciphertext));
}

ZTEST(stsafe_a120_platform_crypto, test_empty_input_gives_empty_output)
{
	uint8_t initial_value[TEST_BLOCK_SIZE] = {0};
	uint8_t buffer[TEST_BLOCK_SIZE] = {0};
	uint16_t length = sizeof(buffer);

	zassert_equal(stse_platform_aes_cbc_enc(test_message, 0, initial_value, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_OK);
	zassert_equal(length, 0);
}

ZTEST(stsafe_a120_platform_crypto, test_cipher_invalid_parameters_are_refused)
{
	uint8_t initial_value[TEST_BLOCK_SIZE] = {0};
	uint8_t buffer[sizeof(test_message)];
	uint16_t length;

	/* Not made of whole blocks. */
	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_cbc_enc(test_message, 20, initial_value, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_PLATFORM_INVALID_PARAMETER);
	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_ecb_enc(test_message, 15, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_PLATFORM_INVALID_PARAMETER);

	/* Output buffer smaller than the input. */
	length = 32;
	zassert_equal(stse_platform_aes_cbc_dec(test_cbc_ciphertext, sizeof(test_cbc_ciphertext),
						initial_value, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(length, 32);

	/* Missing initial value, key, buffers, and a key length that is not a host key. */
	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_cbc_enc(test_message, 16, NULL, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_cbc_enc(test_message, 16, initial_value, NULL,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_cbc_enc(test_message, 16, initial_value, test_aes_256_key,
						24, buffer, &length),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_cbc_enc(NULL, 16, initial_value, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_ecb_enc(test_message, 16, test_aes_128_key,
						sizeof(test_aes_128_key), NULL, &length),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_aes_ecb_enc(test_message, 16, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, NULL),
		      STSE_PLATFORM_INVALID_PARAMETER);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform_crypto, test_operations_leave_no_key_in_the_key_store)
{
	uint8_t initial_value[TEST_BLOCK_SIZE] = {0};
	uint8_t buffer[sizeof(test_message)];
	uint8_t tag[TEST_BLOCK_SIZE];
	uint8_t tag_length = 0;
	uint16_t length;
	const size_t keys_before = test_volatile_key_count();

	zassert_equal(test_cmac_compute(test_aes_128_key, sizeof(test_aes_128_key), test_message,
					16, TEST_SESSION_TAG_SIZE, tag),
		      STSE_OK);
	zassert_equal(test_volatile_key_count(), keys_before, "CMAC compute");

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_SESSION_TAG_SIZE),
		      STSE_OK);
	zassert_equal(test_volatile_key_count(), keys_before + 1U, "CMAC in progress");
	zassert_equal(stse_platform_aes_cmac_append((uint8_t *)test_message, 16), STSE_OK);
	zassert_equal(stse_platform_aes_cmac_verify_finish(tag), STSE_OK);
	zassert_equal(test_volatile_key_count(), keys_before, "CMAC verify");

	zassert_equal(stse_platform_aes_cmac_init(test_aes_128_key, sizeof(test_aes_128_key),
						  TEST_SESSION_TAG_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_aes_cmac_append(NULL, 1), STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(test_volatile_key_count(), keys_before, "CMAC failure");
	(void)stse_platform_aes_cmac_compute_finish(tag, &tag_length);

	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_cbc_enc(test_message, sizeof(test_message), initial_value,
						test_aes_128_key, sizeof(test_aes_128_key), buffer,
						&length),
		      STSE_OK);
	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_cbc_dec(buffer, sizeof(buffer), initial_value,
						test_aes_128_key, sizeof(test_aes_128_key), buffer,
						&length),
		      STSE_OK);
	length = sizeof(buffer);
	zassert_equal(stse_platform_aes_ecb_enc(test_message, TEST_BLOCK_SIZE, test_aes_128_key,
						sizeof(test_aes_128_key), buffer, &length),
		      STSE_OK);
	zassert_equal(test_volatile_key_count(), keys_before, "ciphers");
}
