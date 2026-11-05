/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 emulator: private key slots. The frames are sent directly,
 * bypassing STSELib; the signatures are checked with PSA.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include "stsafe_a120_test.h"

/* Generate Key: subject tag of a private key slot. */
#define TEST_SUBJECT_PRIVATE_KEY_SLOT 0x13U

/* Generate Key data before the OID: tag, slot, usage limit, filler, length of the OID. */
#define TEST_GENERATE_KEY_HEADER_LENGTH 8U

/* Generate Signature data before the digest: slot and length of the digest. */
#define TEST_SIGNATURE_HEADER_LENGTH 3U

/* A slot that the SPL05 profile does not have. */
#define TEST_MISSING_SLOT 5U

/* Curve identifiers (OIDs) of NIST P-256, P-384 and P-521, and of Edwards25519. */
static const uint8_t test_p256_oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
static const uint8_t test_p384_oid[] = {0x2b, 0x81, 0x04, 0x00, 0x22};
static const uint8_t test_p521_oid[] = {0x2b, 0x81, 0x04, 0x00, 0x23};
static const uint8_t test_ed25519_oid[] = {0x2b, 0x65, 0x70};

/** A curve of the tests. */
struct test_curve {
	/** Curve of the emulator. */
	enum stsafe_a120_emulator_curve curve;
	/** Curve identifier. */
	const uint8_t *oid;
	/** Length of the curve identifier. */
	size_t oid_length;
	/** Size of the curve in bits. */
	size_t bits;
	/** Size of one coordinate, and of R and S. */
	size_t coordinate_size;
};

/* NIST P-256, P-384 and P-521. */
static const struct test_curve test_curves[] = {
	{STSAFE_A120_EMULATOR_CURVE_NIST_P256, test_p256_oid, sizeof(test_p256_oid), 256U, 32U},
	{STSAFE_A120_EMULATOR_CURVE_NIST_P384, test_p384_oid, sizeof(test_p384_oid), 384U, 48U},
	{STSAFE_A120_EMULATOR_CURVE_NIST_P521, test_p521_oid, sizeof(test_p521_oid), 521U, 66U},
};

/** Last response of the emulator. */
static struct stsafe_a120_test_response test_response;

/**
 * @brief Send Generate Key for a private key slot and read the response.
 *
 * @param slot Slot number.
 * @param usage_limit Usage limit.
 * @param oid Curve identifier.
 * @param oid_length Length of the curve identifier.
 */
static void test_generate_key(uint8_t slot, uint16_t usage_limit, const uint8_t *oid,
			      size_t oid_length)
{
	uint8_t data[TEST_GENERATE_KEY_HEADER_LENGTH + 16U] = {TEST_SUBJECT_PRIVATE_KEY_SLOT, slot};

	sys_put_be16(usage_limit, &data[2]);
	sys_put_be16((uint16_t)oid_length, &data[6]);
	memcpy(&data[TEST_GENERATE_KEY_HEADER_LENGTH], oid, oid_length);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, data,
					    TEST_GENERATE_KEY_HEADER_LENGTH + oid_length,
					    &test_response));
}

/**
 * @brief Send Generate Signature with a private key slot and read the response.
 *
 * @param slot Slot number.
 * @param digest Digest to sign.
 * @param digest_length Length of the digest.
 */
static void test_sign(uint8_t slot, const uint8_t *digest, size_t digest_length)
{
	uint8_t data[TEST_SIGNATURE_HEADER_LENGTH + 64U] = {slot};

	sys_put_be16((uint16_t)digest_length, &data[1]);
	memcpy(&data[TEST_SIGNATURE_HEADER_LENGTH], digest, digest_length);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE, data,
					    TEST_SIGNATURE_HEADER_LENGTH + digest_length,
					    &test_response));
}

/**
 * @brief Check the status of the last response, and that an error response has no data.
 *
 * @param status Expected status.
 */
static void test_assert_status(uint8_t status)
{
	zassert_equal(test_response.status, status, "status 0x%02x", test_response.status);
	zassert_true(test_response.crc_is_valid, "wrong CRC");
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		zassert_equal(test_response.length, 0, "data in an error response");
	}
}

/**
 * @brief Verify an ECDSA signature with a public key, as a host would.
 *
 * @param public_key Uncompressed point.
 * @param public_key_length Length of the public key.
 * @param bits Size of the curve in bits.
 * @param digest Signed digest.
 * @param digest_length Length of the digest.
 * @param signature R, then S.
 * @param signature_length Length of the signature.
 *
 * @return Status of psa_verify_hash().
 */
static psa_status_t test_verify(const uint8_t *public_key, size_t public_key_length, size_t bits,
				const uint8_t *digest, size_t digest_length,
				const uint8_t *signature, size_t signature_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	psa_status_t status;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
	zassert_equal(psa_import_key(&attributes, public_key, public_key_length, &key),
		      PSA_SUCCESS);
	psa_reset_key_attributes(&attributes);

	status = psa_verify_hash(key, PSA_ALG_ECDSA_ANY, digest, digest_length, signature,
				 signature_length);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);

	return status;
}

/**
 * @brief Take R and S out of a Generate Signature response, each after its length.
 *
 * @param coordinate_size Size of R and of S.
 * @param[out] signature R, then S.
 */
static void test_take_signature(size_t coordinate_size, uint8_t *signature)
{
	zassert_equal(test_response.length, 2U * (2U + coordinate_size));
	zassert_equal(sys_get_be16(&test_response.data[0]), coordinate_size);
	zassert_equal(sys_get_be16(&test_response.data[2U + coordinate_size]), coordinate_size);
	memcpy(signature, &test_response.data[2], coordinate_size);
	memcpy(&signature[coordinate_size], &test_response.data[4U + coordinate_size],
	       coordinate_size);
}

ZTEST(stsafe_a120_emulator_keys, test_private_key_table_lists_the_spl05_slots)
{
	/* Slot 0: the device key, P-256: signature only. Slots 1 to 4: generation (free) and
	 * signature, flags changeable. Slot 255: generation and key establishment.
	 */
	const uint8_t expected[] = {
		6,    0x00, 0xff, 0xff, /* Six slots, filler, global usage limit */
		0x00, 0x01, 0x00, 0x04, 0x00, 0x08, 0x2a, 0x86, 0x48,
		0xce, 0x3d, 0x03, 0x01, 0x07, 0x01, 0x00, 0x80, 0x14, /* Slot 1, empty */
		0x02, 0x00, 0x80, 0x14,                               /* */
		0x03, 0x00, 0x80, 0x14,                               /* */
		0x04, 0x00, 0x80, 0x14,                               /* */
		0xff, 0x00, 0x80, 0x11,                               /* Ephemeral slot, empty */
	};
	const uint8_t query = STSAFE_A120_EMULATOR_QUERY_PRIVATE_KEY_TABLE;

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_QUERY, &query, 1,
					    &test_response));

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(expected));
	zassert_mem_equal(test_response.data, expected, sizeof(expected));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_keys, test_generated_key_pair_signs_on_each_curve)
{
	uint8_t digest[64];
	uint8_t public_key[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	struct stsafe_a120_emulator_private_key_slot content;
	size_t public_key_length;

	for (size_t index = 0; index < ARRAY_SIZE(test_curves); index++) {
		const struct test_curve *curve = &test_curves[index];
		const uint8_t slot = (uint8_t)(1U + index);
		/* A digest of the size of the curve, at most 64 bytes (SHA-512). */
		const size_t digest_length = MIN(curve->coordinate_size, sizeof(digest));

		test_generate_key(slot, 0x1234U, curve->oid, curve->oid_length);
		test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

		/* 0x04, then X and Y, each after its length: the public key of the slot. */
		zassert_ok(stsafe_a120_emulator_get_public_key(stsafe_a120_test_emulator, slot,
							       public_key, sizeof(public_key),
							       &public_key_length));
		zassert_equal(public_key_length, 1U + (2U * curve->coordinate_size));
		zassert_equal(test_response.length, 1U + (2U * (2U + curve->coordinate_size)));
		zassert_equal(test_response.data[0], 0x04);
		zassert_equal(sys_get_be16(&test_response.data[1]), curve->coordinate_size);
		zassert_mem_equal(&test_response.data[3], &public_key[1], curve->coordinate_size);
		zassert_mem_equal(&test_response.data[5U + curve->coordinate_size],
				  &public_key[1U + curve->coordinate_size], curve->coordinate_size);

		zassert_ok(stsafe_a120_emulator_get_private_key_slot(stsafe_a120_test_emulator,
								     slot, &content));
		zassert_true(content.present);
		zassert_equal(content.curve, curve->curve);
		zassert_equal(content.usage_limit, 0x1234U);

		memset(digest, (int)(0xa0U + index), sizeof(digest));
		test_sign(slot, digest, digest_length);
		test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
		test_take_signature(curve->coordinate_size, signature);
		zassert_equal(test_verify(public_key, public_key_length, curve->bits, digest,
					  digest_length, signature, 2U * curve->coordinate_size),
			      PSA_SUCCESS, "curve %zu", index);

		/* Another digest does not match the signature. */
		digest[0] ^= 0x01U;
		zassert_equal(test_verify(public_key, public_key_length, curve->bits, digest,
					  digest_length, signature, 2U * curve->coordinate_size),
			      PSA_ERROR_INVALID_SIGNATURE);
	}
}

ZTEST(stsafe_a120_emulator_keys, test_generated_slot_is_listed_with_its_curve)
{
	const uint8_t query = STSAFE_A120_EMULATOR_QUERY_PRIVATE_KEY_TABLE;
	/* Device key record (14 bytes), then slot 1. */
	const size_t slot_1 = 4U + 14U;

	test_generate_key(1U, 0xffffU, test_p384_oid, sizeof(test_p384_oid));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_QUERY, &query, 1,
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.data[slot_1], 0x01);
	zassert_equal(test_response.data[slot_1 + 1U], 0x01, "slot 1 not present");
	zassert_equal(sys_get_be16(&test_response.data[slot_1 + 4U]), sizeof(test_p384_oid));
	zassert_mem_equal(&test_response.data[slot_1 + 6U], test_p384_oid, sizeof(test_p384_oid));
}

ZTEST(stsafe_a120_emulator_keys, test_new_key_pair_replaces_the_previous_one)
{
	uint8_t first[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	uint8_t second[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	size_t first_length;
	size_t second_length;

	test_generate_key(3U, 0xffffU, test_p256_oid, sizeof(test_p256_oid));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_ok(stsafe_a120_emulator_get_public_key(stsafe_a120_test_emulator, 3U, first,
						       sizeof(first), &first_length));

	test_generate_key(3U, 0xffffU, test_p256_oid, sizeof(test_p256_oid));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_ok(stsafe_a120_emulator_get_public_key(stsafe_a120_test_emulator, 3U, second,
						       sizeof(second), &second_length));

	zassert_equal(first_length, second_length);
	zassert_true(memcmp(first, second, first_length) != 0, "same key pair");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_keys, test_device_key_signs_and_is_never_generated)
{
	const uint8_t challenge[32] = {0x5e, 0xc2, 0xe7};
	uint8_t public_key[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[64];
	size_t public_key_length;

	test_generate_key(STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, 0xffffU, test_p256_oid,
			  sizeof(test_p256_oid));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	test_sign(STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, challenge, sizeof(challenge));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	test_take_signature(32U, signature);
	zassert_ok(stsafe_a120_emulator_get_public_key(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, public_key,
		sizeof(public_key), &public_key_length));
	zassert_equal(test_verify(public_key, public_key_length, 256U, challenge, sizeof(challenge),
				  signature, sizeof(signature)),
		      PSA_SUCCESS);
}

ZTEST(stsafe_a120_emulator_keys, test_ephemeral_slot_does_not_sign)
{
	const uint8_t digest[32] = {0x01};

	test_generate_key(STSAFE_A120_EMULATOR_EPHEMERAL_KEY_SLOT, 1U, test_p256_oid,
			  sizeof(test_p256_oid));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	test_sign(STSAFE_A120_EMULATOR_EPHEMERAL_KEY_SLOT, digest, sizeof(digest));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_WRONG_KEY_USAGE);
}

ZTEST(stsafe_a120_emulator_keys, test_key_command_errors)
{
	const uint8_t digest[32] = {0x02};
	uint8_t data[TEST_GENERATE_KEY_HEADER_LENGTH + sizeof(test_p256_oid)] = {
		TEST_SUBJECT_PRIVATE_KEY_SLOT, 1U};
	uint8_t signature_data[TEST_SIGNATURE_HEADER_LENGTH + 2U] = {1U, 0x00, 0x03};
	uint8_t public_key[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	size_t length;

	/* Empty slot, missing slot. */
	test_sign(2U, digest, sizeof(digest));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_KEY_NOT_FOUND);
	test_sign(TEST_MISSING_SLOT, digest, sizeof(digest));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND);
	test_generate_key(TEST_MISSING_SLOT, 0xffffU, test_p256_oid, sizeof(test_p256_oid));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND);

	/* Curves of the device that the emulator does not model. */
	test_generate_key(1U, 0xffffU, test_ed25519_oid, sizeof(test_ed25519_oid));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED);

	/* Another subject: a local envelope key. */
	data[0] = 0x00;
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, data,
					    TEST_GENERATE_KEY_HEADER_LENGTH, &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED);

	/* Length of the OID that does not match the data, and data too short. */
	data[0] = TEST_SUBJECT_PRIVATE_KEY_SLOT;
	sys_put_be16(sizeof(test_p256_oid) + 1U, &data[6]);
	memcpy(&data[TEST_GENERATE_KEY_HEADER_LENGTH], test_p256_oid, sizeof(test_p256_oid));
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, data,
					    sizeof(data), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, data, 4U,
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* Length of the digest that does not match the data, and no digest. */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE,
					    signature_data, sizeof(signature_data),
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE,
					    signature_data, TEST_SIGNATURE_HEADER_LENGTH,
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* The backend API checks its slot and its buffer. */
	zassert_equal(stsafe_a120_emulator_get_public_key(stsafe_a120_test_emulator,
							  TEST_MISSING_SLOT, public_key,
							  sizeof(public_key), &length),
		      -EINVAL);
	zassert_equal(stsafe_a120_emulator_get_public_key(stsafe_a120_test_emulator, 2U, public_key,
							  sizeof(public_key), &length),
		      -ENOENT);
	zassert_equal(stsafe_a120_emulator_get_public_key(stsafe_a120_test_emulator,
							  STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT,
							  public_key, 64U, &length),
		      -ENOBUFS);
}

ZTEST(stsafe_a120_emulator_keys, test_reset_gives_a_new_device)
{
	uint8_t first[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	uint8_t second[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	struct stsafe_a120_emulator_private_key_slot content;
	size_t length;

	test_generate_key(4U, 0xffffU, test_p521_oid, sizeof(test_p521_oid));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_ok(stsafe_a120_emulator_get_public_key(stsafe_a120_test_emulator,
						       STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, first,
						       sizeof(first), &length));

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	zassert_ok(
		stsafe_a120_emulator_get_private_key_slot(stsafe_a120_test_emulator, 4U, &content));
	zassert_false(content.present);
	zassert_ok(stsafe_a120_emulator_get_public_key(stsafe_a120_test_emulator,
						       STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, second,
						       sizeof(second), &length));
	zassert_true(memcmp(first, second, length) != 0, "same device key");
}

/**
 * @brief Suite setup before each test: new device, powered through the driver.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_keys_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
}

/**
 * @brief Suite teardown after each test: release the power references.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_keys_after(void *fixture)
{
	ARG_UNUSED(fixture);

	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

ZTEST_SUITE(stsafe_a120_emulator_keys, NULL, NULL, stsafe_a120_emulator_keys_before,
	    stsafe_a120_emulator_keys_after, NULL);
