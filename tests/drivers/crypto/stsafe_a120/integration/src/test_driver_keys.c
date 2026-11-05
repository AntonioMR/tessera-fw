/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 driver against its emulator: private key slots, key pair
 * generation and signatures. STSELib encodes the commands; the signatures are checked with PSA.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/drivers/stsafe_a120.h>

#include "stsafe_a120_bus.h"
#include "stsafe_a120_test.h"

/* A slot that the SPL05 profile does not have. */
#define TEST_MISSING_SLOT 5U

/** A curve of the tests. */
struct test_curve {
	/** Curve of the driver. */
	enum stsafe_a120_curve curve;
	/** Size of the curve in bits. */
	size_t bits;
	/** Length of a digest for the curve: SHA-256, SHA-384, SHA-512. */
	size_t digest_length;
};

/* NIST P-256, P-384 and P-521, with the digest of their usual hash. */
static const struct test_curve test_curves[] = {
	{STSAFE_A120_CURVE_NIST_P256, 256U, 32U},
	{STSAFE_A120_CURVE_NIST_P384, 384U, 48U},
	{STSAFE_A120_CURVE_NIST_P521, 521U, 64U},
};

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
 * @brief Find a slot in a private key table.
 *
 * @param slots Private key table.
 * @param count Number of slots.
 * @param slot Slot number.
 *
 * @return The slot, or NULL.
 */
static const struct stsafe_a120_private_key_slot *
test_find_slot(const struct stsafe_a120_private_key_slot *slots, size_t count, uint8_t slot)
{
	for (size_t index = 0; index < count; index++) {
		if (slots[index].slot == slot) {
			return &slots[index];
		}
	}

	return NULL;
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_keys, test_private_key_table_holds_the_device_key)
{
	struct stsafe_a120_private_key_slot slots[STSAFE_A120_PRIVATE_KEY_SLOT_COUNT];
	const struct stsafe_a120_private_key_slot *slot;
	size_t count = 0;

	zassert_ok(stsafe_a120_read_private_key_table(stsafe_a120_test_device, slots,
						      ARRAY_SIZE(slots), &count));

	zassert_equal(count, STSAFE_A120_PRIVATE_KEY_SLOT_COUNT);
	slot = test_find_slot(slots, count, STSAFE_A120_DEVICE_KEY_SLOT);
	zassert_not_null(slot);
	zassert_true(slot->present);
	zassert_equal(slot->curve, STSAFE_A120_CURVE_NIST_P256);
	for (uint8_t number = 1U; number <= 4U; number++) {
		slot = test_find_slot(slots, count, number);
		zassert_not_null(slot, "slot %u", number);
		zassert_false(slot->present, "slot %u", number);
	}
	zassert_not_null(test_find_slot(slots, count, STSAFE_A120_EPHEMERAL_KEY_SLOT));

	/* An array too small for the slots of the device. */
	zassert_equal(stsafe_a120_read_private_key_table(stsafe_a120_test_device, slots,
							 STSAFE_A120_PRIVATE_KEY_SLOT_COUNT - 1U,
							 &count),
		      -ENOBUFS);
}

/** @verifies FR-04, SW-09 */
ZTEST(stsafe_a120_driver_keys, test_key_pair_generated_in_the_device_signs_on_each_curve)
{
	struct stsafe_a120_private_key_slot slots[STSAFE_A120_PRIVATE_KEY_SLOT_COUNT];
	uint8_t public_key[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t emulated_public_key[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	uint8_t digest[64];
	struct stsafe_a120_emulator_private_key_slot content;
	size_t public_key_length;
	size_t emulated_length;
	size_t signature_length;
	size_t count;

	for (size_t index = 0; index < ARRAY_SIZE(test_curves); index++) {
		const struct test_curve *curve = &test_curves[index];
		const uint8_t slot = (uint8_t)(1U + index);

		zassert_ok(stsafe_a120_generate_key_pair(stsafe_a120_test_device, slot,
							 curve->curve, public_key,
							 sizeof(public_key), &public_key_length));

		/* The public key of the device, as an uncompressed point. */
		zassert_ok(stsafe_a120_emulator_get_public_key(
			stsafe_a120_test_emulator, slot, emulated_public_key,
			sizeof(emulated_public_key), &emulated_length));
		zassert_equal(public_key_length, emulated_length);
		zassert_mem_equal(public_key, emulated_public_key, emulated_length);

		/* The largest usage limit. */
		zassert_ok(stsafe_a120_emulator_get_private_key_slot(stsafe_a120_test_emulator,
								     slot, &content));
		zassert_equal(content.usage_limit, 0xffffU);

		memset(digest, (int)(0x30U + index), sizeof(digest));
		zassert_ok(stsafe_a120_sign_digest(stsafe_a120_test_device, slot, curve->curve,
						   digest, curve->digest_length, signature,
						   sizeof(signature), &signature_length));
		zassert_equal(signature_length, public_key_length - 1U);
		zassert_equal(test_verify(public_key, public_key_length, curve->bits, digest,
					  curve->digest_length, signature, signature_length),
			      PSA_SUCCESS, "curve %zu", index);
	}

	zassert_ok(stsafe_a120_read_private_key_table(stsafe_a120_test_device, slots,
						      ARRAY_SIZE(slots), &count));
	for (size_t index = 0; index < ARRAY_SIZE(test_curves); index++) {
		const struct stsafe_a120_private_key_slot *slot =
			test_find_slot(slots, count, (uint8_t)(1U + index));

		zassert_true(slot->present);
		zassert_equal(slot->curve, test_curves[index].curve);
	}
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_keys, test_device_key_signs_a_challenge)
{
	const uint8_t challenge[32] = {0xc4, 0xa1, 0x1e, 0x46, 0xe0};
	uint8_t public_key[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	size_t public_key_length;
	size_t signature_length;

	zassert_ok(stsafe_a120_sign_digest(
		stsafe_a120_test_device, STSAFE_A120_DEVICE_KEY_SLOT, STSAFE_A120_CURVE_NIST_P256,
		challenge, sizeof(challenge), signature, sizeof(signature), &signature_length));

	zassert_ok(stsafe_a120_emulator_get_public_key(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, public_key,
		sizeof(public_key), &public_key_length));
	zassert_equal(test_verify(public_key, public_key_length, 256U, challenge, sizeof(challenge),
				  signature, signature_length),
		      PSA_SUCCESS);
}

ZTEST(stsafe_a120_driver_keys, test_key_errors_of_the_device)
{
	const uint8_t digest[32] = {0x11};
	uint8_t public_key[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	size_t length;

	/* The device key slot forbids key generation. */
	zassert_equal(stsafe_a120_generate_key_pair(
			      stsafe_a120_test_device, STSAFE_A120_DEVICE_KEY_SLOT,
			      STSAFE_A120_CURVE_NIST_P256, public_key, sizeof(public_key), &length),
		      -EACCES);

	/* Empty slot and missing slot. */
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device, 2U,
					      STSAFE_A120_CURVE_NIST_P256, digest, sizeof(digest),
					      signature, sizeof(signature), &length),
		      -ENOENT);
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device, TEST_MISSING_SLOT,
					      STSAFE_A120_CURVE_NIST_P256, digest, sizeof(digest),
					      signature, sizeof(signature), &length),
		      -ENOENT);
	zassert_equal(stsafe_a120_generate_key_pair(stsafe_a120_test_device, TEST_MISSING_SLOT,
						    STSAFE_A120_CURVE_NIST_P256, public_key,
						    sizeof(public_key), &length),
		      -ENOENT);

	/* The ephemeral slot forbids signatures. */
	zassert_ok(stsafe_a120_generate_key_pair(
		stsafe_a120_test_device, STSAFE_A120_EPHEMERAL_KEY_SLOT,
		STSAFE_A120_CURVE_NIST_P256, public_key, sizeof(public_key), &length));
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device,
					      STSAFE_A120_EPHEMERAL_KEY_SLOT,
					      STSAFE_A120_CURVE_NIST_P256, digest, sizeof(digest),
					      signature, sizeof(signature), &length),
		      -EACCES);
}

ZTEST(stsafe_a120_driver_keys, test_key_commands_follow_their_authorization)
{
	const uint8_t digest[32] = {0x22};
	uint8_t public_key[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	size_t length;

	/* As after a reprogramming of the table: the commands need the host session, which this
	 * unit does not have.
	 */
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, false, false));
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, false, false));
	stsafe_a120_forget_device(stsafe_a120_test_device);

	zassert_equal(stsafe_a120_generate_key_pair(stsafe_a120_test_device, 1U,
						    STSAFE_A120_CURVE_NIST_P256, public_key,
						    sizeof(public_key), &length),
		      -EACCES);
	zassert_equal(stsafe_a120_sign_digest(stsafe_a120_test_device, STSAFE_A120_DEVICE_KEY_SLOT,
					      STSAFE_A120_CURVE_NIST_P256, digest, sizeof(digest),
					      signature, sizeof(signature), &length),
		      -EACCES);
}

/**
 * @brief Suite setup before each test: new device in the emulator, which the driver identifies
 * again.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_driver_keys_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	stsafe_a120_forget_device(stsafe_a120_test_device);
}

/**
 * @brief Suite teardown after each test: release the power references a failed test kept.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_driver_keys_after(void *fixture)
{
	ARG_UNUSED(fixture);

	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

ZTEST_SUITE(stsafe_a120_driver_keys, NULL, NULL, stsafe_a120_driver_keys_before,
	    stsafe_a120_driver_keys_after, NULL);
