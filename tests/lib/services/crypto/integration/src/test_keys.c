/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service: keys of the private key slots and device certificate,
 * on the STSAFE-A120 emulator. The signatures are checked with the public keys imported as local
 * keys.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120_emulator.h>

#include "crypto_test.h"

/** A key of a private key slot of the tests. */
struct test_key {
	/** Identifier of the key. */
	psa_key_id_t identifier;
	/** Slot number. */
	uint8_t slot;
	/** Size of the key pair in bits. */
	size_t bits;
	/** Hash algorithm of its signatures. */
	psa_algorithm_t hash;
};

/* NIST P-256, P-384 and P-521 in slots 1 to 3, each with the hash of its size. */
static const struct test_key test_keys[] = {
	{TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U), 1U, 256U, PSA_ALG_SHA_256},
	{TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(2U), 2U, 384U, PSA_ALG_SHA_384},
	{TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(3U), 3U, 521U, PSA_ALG_SHA_512},
};

/**
 * @brief Attributes of a key of a private key slot.
 *
 * @param key Key of the tests.
 *
 * @return Attributes: NIST key pair, randomized ECDSA.
 */
static psa_key_attributes_t test_attributes(const struct test_key *key)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	psa_set_key_id(&attributes, key->identifier);
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, key->bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(key->hash));

	return attributes;
}

/**
 * @brief Generate a key of a private key slot through the interface.
 *
 * @param key Key of the tests.
 *
 * @return Status of tessera_crypto_generate_key().
 */
static psa_status_t test_generate(const struct test_key *key)
{
	const psa_key_attributes_t attributes = test_attributes(key);
	psa_key_id_t identifier = PSA_KEY_ID_NULL;
	psa_status_t status;

	status = tessera_crypto_generate_key(&attributes, &identifier);
	if (status == PSA_SUCCESS) {
		zassert_equal(identifier, key->identifier);
	}

	return status;
}

/**
 * @brief Sign a hash with a key, then verify the signature with a public key imported as a local
 * key.
 *
 * @param identifier Identifier of the signing key.
 * @param hash_alg Hash algorithm.
 * @param public_key Public key of the signing key.
 * @param public_key_length Length of the public key.
 * @param bits Size of the key in bits.
 */
static void test_sign_and_verify(psa_key_id_t identifier, psa_algorithm_t hash_alg,
				 const uint8_t *public_key, size_t public_key_length, size_t bits)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t hash[PSA_HASH_MAX_SIZE];
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	const size_t hash_length = PSA_HASH_LENGTH(hash_alg);
	psa_key_id_t verifying_key = PSA_KEY_ID_NULL;
	size_t signature_length;
	psa_status_t status;

	memset(hash, (int)(0x40U + bits), sizeof(hash));
	zassert_equal(tessera_crypto_sign_hash(identifier, PSA_ALG_ECDSA(hash_alg), hash,
					       hash_length, signature, sizeof(signature),
					       &signature_length),
		      PSA_SUCCESS);
	zassert_equal(signature_length, 2U * PSA_BITS_TO_BYTES(bits));

	zassert_equal(tessera_crypto_init(), PSA_SUCCESS);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	zassert_equal(tessera_crypto_import_key(&attributes, public_key, public_key_length,
						&verifying_key),
		      PSA_SUCCESS);
	status = tessera_crypto_verify_hash(verifying_key, PSA_ALG_ECDSA(hash_alg), hash,
					    hash_length, signature, signature_length);
	zassert_equal(status, PSA_SUCCESS, "verification: status %d", status);
	zassert_equal(tessera_crypto_destroy_key(verifying_key), PSA_SUCCESS);
}

/**
 * @brief Number of commands that the emulator processed since its last reset.
 *
 * @return Command frames.
 */
static unsigned int test_commands(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(crypto_test_emulator, &statistics);

	return statistics.commands;
}

ZTEST_SUITE(crypto_keys, NULL, crypto_test_start_module, crypto_test_reset, NULL, NULL);

/** @verifies FR-04, SW-06, SW-09 */
ZTEST(crypto_keys, test_key_pair_lives_in_its_private_key_slot)
{
	const struct test_key *key = &test_keys[0];
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	uint8_t emulated_public_key[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	uint8_t record[8];
	size_t emulated_length;
	size_t length;

	crypto_test_prepare_paired_unit();

	zassert_equal(test_generate(key), PSA_SUCCESS);

	/* The public key of the secure element, kept in the zone of the slot. */
	zassert_equal(tessera_crypto_export_public_key(key->identifier, public_key,
						       sizeof(public_key), &length),
		      PSA_SUCCESS);
	zassert_ok(stsafe_a120_emulator_get_public_key(
		crypto_test_emulator, key->slot, emulated_public_key, sizeof(emulated_public_key),
		&emulated_length));
	zassert_equal(length, emulated_length);
	zassert_mem_equal(public_key, emulated_public_key, length);
	zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator, key->slot, 0, record,
						  sizeof(record)));
	zassert_equal(record[0], 0x01, "no record");
	zassert_equal(record[1], key->slot);
	zassert_equal(sys_get_be16(&record[2]), PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	zassert_equal(sys_get_be16(&record[4]), key->bits);
	zassert_equal(sys_get_be16(&record[6]), length);

	zassert_equal(tessera_crypto_get_key_attributes(key->identifier, &attributes), PSA_SUCCESS);
	zassert_equal(psa_get_key_bits(&attributes), key->bits);
	zassert_equal(psa_get_key_lifetime(&attributes), TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_reset_key_attributes(&attributes);

	test_sign_and_verify(key->identifier, key->hash, public_key, length, key->bits);

	/* The private key never leaves the secure element. */
	zassert_equal(
		tessera_crypto_export_key(key->identifier, public_key, sizeof(public_key), &length),
		PSA_ERROR_NOT_PERMITTED);

	/* Destroyed: no key for the service, and the slot takes a new one. */
	zassert_equal(tessera_crypto_destroy_key(key->identifier), PSA_SUCCESS);
	zassert_equal(tessera_crypto_get_key_attributes(key->identifier, &attributes),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_export_public_key(key->identifier, public_key,
						       sizeof(public_key), &length),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_destroy_key(key->identifier), PSA_ERROR_INVALID_HANDLE);
	zassert_equal(test_generate(key), PSA_SUCCESS);
}

/** @verifies FR-04 */
ZTEST(crypto_keys, test_each_curve_signs_in_its_slot)
{
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	size_t length;

	crypto_test_prepare_paired_unit();

	for (size_t index = 0; index < ARRAY_SIZE(test_keys); index++) {
		const struct test_key *key = &test_keys[index];

		zassert_equal(test_generate(key), PSA_SUCCESS, "key %zu", index);
		zassert_equal(tessera_crypto_export_public_key(key->identifier, public_key,
							       sizeof(public_key), &length),
			      PSA_SUCCESS);
		test_sign_and_verify(key->identifier, key->hash, public_key, length, key->bits);
	}
}

ZTEST(crypto_keys, test_occupied_slot_keeps_its_key)
{
	const struct test_key *key = &test_keys[1];
	uint8_t first[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	uint8_t second[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	size_t first_length;
	size_t second_length;

	crypto_test_prepare_paired_unit();
	zassert_equal(test_generate(key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_export_public_key(key->identifier, first, sizeof(first),
						       &first_length),
		      PSA_SUCCESS);

	zassert_equal(test_generate(key), PSA_ERROR_ALREADY_EXISTS);

	zassert_equal(tessera_crypto_export_public_key(key->identifier, second, sizeof(second),
						       &second_length),
		      PSA_SUCCESS);
	zassert_equal(first_length, second_length);
	zassert_mem_equal(first, second, first_length);
}

/** @verifies FR-04, SW-09 */
ZTEST(crypto_keys, test_device_key_signs_a_challenge_without_pairing)
{
	uint8_t public_key[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	size_t length;

	/* No host keys: the device key has no record to read. */
	zassert_ok(stsafe_a120_emulator_get_public_key(crypto_test_emulator,
						       STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT,
						       public_key, sizeof(public_key), &length));

	test_sign_and_verify(TESSERA_CRYPTO_KEY_ID_DEVICE, PSA_ALG_SHA_256, public_key, length,
			     256U);
}

ZTEST(crypto_keys, test_keys_of_slots_1_to_4_need_a_paired_unit)
{
	struct stsafe_a120_emulator_private_key_slot content;

	zassert_equal(test_generate(&test_keys[0]), PSA_ERROR_NOT_PERMITTED);

	zassert_ok(stsafe_a120_emulator_get_private_key_slot(crypto_test_emulator, 1U, &content));
	zassert_false(content.present, "key pair generated without a record");
	zassert_true(crypto_test_read_state().healthy, "a refusal is not a fault");
}

/** @verifies SW-09 */
ZTEST(crypto_keys, test_zones_protected_by_the_host_session_hold_the_keys)
{
	const struct test_key *key = &test_keys[0];
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	size_t length;

	/* As production leaves them: zones 1 to 4 granted to the host session only. */
	for (uint8_t zone = 1U; zone <= TESSERA_CRYPTO_PRIVATE_SLOT_LAST; zone++) {
		zassert_ok(stsafe_a120_emulator_set_zone_access(
			crypto_test_emulator, zone, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST,
			STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST));
	}
	crypto_test_prepare_paired_unit();

	zassert_equal(test_generate(key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_export_public_key(key->identifier, public_key,
						       sizeof(public_key), &length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(key->identifier), PSA_SUCCESS);
}

ZTEST(crypto_keys, test_key_without_its_record_is_not_kept)
{
	const struct test_key *key = &test_keys[0];
	struct stsafe_a120_emulator_private_key_slot content;
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	/* The zone refuses the record: the key pair is generated, but not recorded. */
	zassert_ok(stsafe_a120_emulator_set_zone_access(crypto_test_emulator, key->slot,
							STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS,
							STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER));
	crypto_test_prepare_paired_unit();

	zassert_equal(test_generate(key), PSA_ERROR_NOT_PERMITTED);

	zassert_ok(stsafe_a120_emulator_get_private_key_slot(crypto_test_emulator, key->slot,
							     &content));
	zassert_true(content.present);
	zassert_equal(tessera_crypto_get_key_attributes(key->identifier, &attributes),
		      PSA_ERROR_INVALID_HANDLE);
}

ZTEST(crypto_keys, test_inconsistent_record_is_reported)
{
	const struct test_key *key = &test_keys[1];
	/* Version 1, slot 2, then a key type that is not a NIST key pair. */
	const uint8_t record[] = {0x01, 0x02, 0x00, 0x01, 0x01, 0x80, 0x00, 0x61, 0x04};
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	const uint8_t hash[48] = {0x05};
	size_t length;

	crypto_test_prepare_paired_unit();
	zassert_ok(stsafe_a120_emulator_write_zone(crypto_test_emulator, key->slot, 0, record,
						   sizeof(record)));

	zassert_equal(tessera_crypto_export_public_key(key->identifier, public_key,
						       sizeof(public_key), &length),
		      PSA_ERROR_DATA_CORRUPT);
	zassert_equal(tessera_crypto_sign_hash(key->identifier, PSA_ALG_ECDSA(PSA_ALG_SHA_384),
					       hash, sizeof(hash), signature, sizeof(signature),
					       &length),
		      PSA_ERROR_DATA_CORRUPT);
	zassert_equal(test_generate(key), PSA_ERROR_ALREADY_EXISTS);
	zassert_true(crypto_test_read_state().healthy, "a corrupt record is not a fault");

	/* Destroyed, the slot takes a new key. */
	zassert_equal(tessera_crypto_destroy_key(key->identifier), PSA_SUCCESS);
	zassert_equal(test_generate(key), PSA_SUCCESS);
}

ZTEST(crypto_keys, test_signature_costs_one_command_once_the_key_is_known)
{
	const struct test_key *key = &test_keys[0];
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	const uint8_t hash[32] = {0x06};
	unsigned int commands;
	size_t length;

	crypto_test_prepare_paired_unit();
	zassert_equal(test_generate(key), PSA_SUCCESS);

	for (int signature_index = 0; signature_index < 2; signature_index++) {
		commands = test_commands();
		zassert_equal(tessera_crypto_sign_hash(
				      key->identifier, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash,
				      sizeof(hash), signature, sizeof(signature), &length),
			      PSA_SUCCESS);
		zassert_equal(test_commands() - commands, 1, "more than Generate Signature");
	}

	/* A buffer too small for the signature: refused before any command. */
	commands = test_commands();
	zassert_equal(tessera_crypto_sign_hash(key->identifier, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
					       hash, sizeof(hash), signature, 63U, &length),
		      PSA_ERROR_BUFFER_TOO_SMALL);
	zassert_equal(test_commands(), commands);
}

ZTEST(crypto_keys, test_export_needs_room_for_the_public_key)
{
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	size_t length;

	crypto_test_prepare_paired_unit();
	zassert_equal(test_generate(&test_keys[0]), PSA_SUCCESS);

	zassert_equal(
		tessera_crypto_export_public_key(test_keys[0].identifier, public_key, 64U, &length),
		PSA_ERROR_BUFFER_TOO_SMALL);
}

/** @verifies SW-09 */
ZTEST(crypto_keys, test_device_certificate_is_read_whole)
{
	static uint8_t certificate[TESSERA_CRYPTO_DEVICE_CERTIFICATE_SIZE_MAX];
	static uint8_t zone[TESSERA_CRYPTO_DEVICE_CERTIFICATE_SIZE_MAX];
	const uint8_t not_a_certificate = 0x00;
	size_t length = 0;
	size_t expected;

	zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator,
						  STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0, zone,
						  sizeof(zone)));
	expected = 4U + sys_get_be16(&zone[2]);

	zassert_equal(tessera_crypto_read_certificate(TESSERA_CRYPTO_KEY_ID_DEVICE, certificate,
						      sizeof(certificate), &length),
		      PSA_SUCCESS);
	zassert_equal(length, expected);
	zassert_mem_equal(certificate, zone, length);

	zassert_equal(tessera_crypto_read_certificate(TESSERA_CRYPTO_KEY_ID_DEVICE, certificate,
						      expected - 1U, &length),
		      PSA_ERROR_BUFFER_TOO_SMALL);
	zassert_equal(tessera_crypto_read_certificate(TESSERA_CRYPTO_KEY_ID_DEVICE, NULL,
						      sizeof(certificate), &length),
		      PSA_ERROR_INVALID_ARGUMENT);

	zassert_ok(stsafe_a120_emulator_write_zone(crypto_test_emulator,
						   STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0,
						   &not_a_certificate, 1));
	zassert_equal(tessera_crypto_read_certificate(TESSERA_CRYPTO_KEY_ID_DEVICE, certificate,
						      sizeof(certificate), &length),
		      PSA_ERROR_DATA_CORRUPT);
}
