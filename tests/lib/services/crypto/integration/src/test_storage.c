/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service against the STSAFE-A120 emulator: certificates of the
 * keys of the private key slots, trusted public keys, and data zones, on a configured unit.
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

/** Offset of the certificate of a key in the zone of its slot. */
#define TEST_CERTIFICATE_OFFSET 256U

/** Zone of the trusted public keys, and the size of an entry. */
#define TEST_TRUSTED_KEY_ZONE       10U
#define TEST_TRUSTED_KEY_ENTRY_SIZE 192U

/** Zones of the secure element behind data zones 0 and 1. */
#define TEST_DATA_ZONE_0 9U
#define TEST_DATA_ZONE_1 11U

/** Message signed by the device whose key is trusted. */
static const uint8_t test_message[] = {'f', 'r', 'o', 'm', ' ', 'a', ' ', 'p', 'e', 'e', 'r'};

/** Certificate of the tests, room for the longest one. */
static uint8_t test_certificate[TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX + 1U];

/**
 * @brief Pair the unit and configure its secure element.
 */
static void test_configure_unit(void)
{
	crypto_test_prepare_paired_unit();
	zassert_equal(tessera_crypto_configure_secure_element(), PSA_SUCCESS);
}

/**
 * @brief Generate a P-256 key pair in a private key slot.
 *
 * @param slot Slot number.
 */
static void test_generate(uint8_t slot)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;

	psa_set_key_id(&attributes, TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(slot));
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	zassert_equal(tessera_crypto_generate_key(&attributes, &key), PSA_SUCCESS);
}

/**
 * @brief Fill test_certificate with a DER SEQUENCE of a length, the content a pattern.
 *
 * @param length Length of the certificate, header included: 131 or more.
 * @param seed First byte of the pattern.
 */
static void test_make_certificate(size_t length, uint8_t seed)
{
	size_t header;

	test_certificate[0] = 0x30;
	if (length < (256U + 3U)) {
		test_certificate[1] = 0x81;
		test_certificate[2] = (uint8_t)(length - 3U);
		header = 3U;
	} else {
		test_certificate[1] = 0x82;
		sys_put_be16((uint16_t)(length - 4U), &test_certificate[2]);
		header = 4U;
	}
	for (size_t index = header; index < length; index++) {
		test_certificate[index] = (uint8_t)(seed + index);
	}
}

/**
 * @brief Generate a local key pair of the device whose public key the unit trusts, and import its
 * public key in an entry.
 *
 * @param entry Entry of the trusted public key.
 * @param bits Size of the key pair.
 * @param hash_alg Hash of its signatures.
 *
 * @return The local key pair.
 */
static psa_key_id_t test_trust_a_peer(uint8_t entry, size_t bits, psa_algorithm_t hash_alg)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	psa_key_id_t peer = PSA_KEY_ID_NULL;
	psa_key_id_t trusted = PSA_KEY_ID_NULL;
	size_t length = 0;

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(hash_alg));
	zassert_equal(tessera_crypto_generate_key(&attributes, &peer), PSA_SUCCESS);
	zassert_equal(
		tessera_crypto_export_public_key(peer, public_key, sizeof(public_key), &length),
		PSA_SUCCESS);

	attributes = psa_key_attributes_init();
	psa_set_key_id(&attributes, TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(entry));
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(hash_alg));
	zassert_equal(tessera_crypto_import_key(&attributes, public_key, length, &trusted),
		      PSA_SUCCESS);
	zassert_equal(trusted, TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(entry));

	return peer;
}

/**
 * @brief Sign the hash of the test message with a local key pair.
 *
 * @param peer Key pair.
 * @param hash_alg Hash algorithm.
 * @param[out] hash Hash of the message.
 * @param[out] hash_length Length of the hash.
 * @param[out] signature Signature.
 * @param[out] signature_length Length of the signature.
 */
static void test_peer_signs(psa_key_id_t peer, psa_algorithm_t hash_alg, uint8_t *hash,
			    size_t *hash_length, uint8_t *signature, size_t *signature_length)
{
	zassert_equal(tessera_crypto_hash_compute(hash_alg, test_message, sizeof(test_message),
						  hash, PSA_HASH_MAX_SIZE, hash_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_sign_hash(peer, PSA_ALG_ECDSA(hash_alg), hash, *hash_length,
					       signature, PSA_SIGNATURE_MAX_SIZE, signature_length),
		      PSA_SUCCESS);
}

ZTEST_SUITE(crypto_storage, NULL, crypto_test_start_module, crypto_test_reset, NULL, NULL);

/** @verifies FR-05, SW-09 */
ZTEST(crypto_storage, test_certificate_of_a_key_follows_its_record)
{
	static uint8_t read[TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX];
	const psa_key_id_t key = TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1U);
	size_t length = 0;
	uint8_t byte = 0xff;

	test_configure_unit();
	test_generate(1U);
	zassert_equal(tessera_crypto_read_certificate(key, read, sizeof(read), &length),
		      PSA_ERROR_DOES_NOT_EXIST);

	/* The longest certificate, after the record, read back whole. */
	test_make_certificate(TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX, 0x11);
	zassert_equal(tessera_crypto_import_certificate(key, test_certificate,
							TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX),
		      PSA_SUCCESS);
	zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator, 1U, TEST_CERTIFICATE_OFFSET,
						  read, TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX));
	zassert_mem_equal(read, test_certificate, TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX);
	memset(read, 0, sizeof(read));
	zassert_equal(tessera_crypto_read_certificate(key, read, sizeof(read), &length),
		      PSA_SUCCESS);
	zassert_equal(length, TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX);
	zassert_mem_equal(read, test_certificate, length);

	/* A shorter one in its place, with a length on one byte. */
	test_make_certificate(200U, 0x77);
	zassert_equal(tessera_crypto_import_certificate(key, test_certificate, 200U), PSA_SUCCESS);
	zassert_equal(tessera_crypto_read_certificate(key, read, sizeof(read), &length),
		      PSA_SUCCESS);
	zassert_equal(length, 200U);
	zassert_mem_equal(read, test_certificate, length);
	zassert_equal(tessera_crypto_read_certificate(key, read, 199U, &length),
		      PSA_ERROR_BUFFER_TOO_SMALL);

	/* Destroyed with its key: a new key of the slot has no certificate. */
	zassert_equal(tessera_crypto_destroy_key(key), PSA_SUCCESS);
	zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator, 1U, TEST_CERTIFICATE_OFFSET,
						  &byte, 1));
	zassert_equal(byte, 0x00);
	zassert_equal(tessera_crypto_read_certificate(key, read, sizeof(read), &length),
		      PSA_ERROR_INVALID_HANDLE);
	test_generate(1U);
	zassert_equal(tessera_crypto_read_certificate(key, read, sizeof(read), &length),
		      PSA_ERROR_DOES_NOT_EXIST);
}

/** @verifies FR-05 */
ZTEST(crypto_storage, test_certificates_that_are_refused)
{
	const psa_key_id_t key = TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(3U);
	uint8_t read[8];
	size_t length = 0;

	test_configure_unit();
	test_make_certificate(300U, 0x22);

	/* No key in the slot; the device key; not a key of a private key slot. */
	zassert_equal(tessera_crypto_import_certificate(key, test_certificate, 300U),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_import_certificate(TESSERA_CRYPTO_KEY_ID_DEVICE,
							test_certificate, 300U),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_import_certificate(TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U),
							test_certificate, 300U),
		      PSA_ERROR_NOT_SUPPORTED);
	zassert_equal(tessera_crypto_read_certificate(TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0U), read,
						      sizeof(read), &length),
		      PSA_ERROR_NOT_SUPPORTED);

	/* Too long, a length that is not that of its header, not a SEQUENCE. */
	test_generate(3U);
	test_make_certificate(TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX + 1U, 0x22);
	zassert_equal(tessera_crypto_import_certificate(
			      key, test_certificate, TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX + 1U),
		      PSA_ERROR_INVALID_ARGUMENT);
	test_make_certificate(300U, 0x22);
	zassert_equal(tessera_crypto_import_certificate(key, test_certificate, 299U),
		      PSA_ERROR_INVALID_ARGUMENT);
	test_certificate[0] = 0x31;
	zassert_equal(tessera_crypto_import_certificate(key, test_certificate, 300U),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_import_certificate(key, NULL, 300U),
		      PSA_ERROR_INVALID_ARGUMENT);
}

/** @verifies FR-05, SW-09 */
ZTEST(crypto_storage, test_trusted_key_verifies_the_signatures_of_a_peer)
{
	const psa_key_id_t trusted = TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(3U);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	uint8_t expected[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	uint8_t record[2];
	uint8_t hash[PSA_HASH_MAX_SIZE];
	size_t signature_length = 0;
	size_t hash_length = 0;
	size_t expected_length = 0;
	size_t length = 0;
	psa_key_id_t peer;

	test_configure_unit();
	peer = test_trust_a_peer(3U, 384U, PSA_ALG_SHA_384);

	/* Kept in its entry of the zone, read back as it was given. */
	zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator, TEST_TRUSTED_KEY_ZONE,
						  3U * TEST_TRUSTED_KEY_ENTRY_SIZE, record,
						  sizeof(record)));
	zassert_equal(record[0], 0x01, "no record");
	zassert_equal(record[1], 3U);
	zassert_equal(tessera_crypto_export_public_key(peer, expected, sizeof(expected),
						       &expected_length),
		      PSA_SUCCESS);
	zassert_equal(
		tessera_crypto_export_public_key(trusted, public_key, sizeof(public_key), &length),
		PSA_SUCCESS);
	zassert_equal(length, expected_length);
	zassert_mem_equal(public_key, expected, length);
	zassert_equal(tessera_crypto_get_key_attributes(trusted, &attributes), PSA_SUCCESS);
	zassert_equal(psa_get_key_bits(&attributes), 384U);

	/* The signatures of the peer verify; a forged one does not. */
	test_peer_signs(peer, PSA_ALG_SHA_384, hash, &hash_length, signature, &signature_length);
	zassert_equal(tessera_crypto_verify_hash(trusted, PSA_ALG_ECDSA(PSA_ALG_SHA_384), hash,
						 hash_length, signature, signature_length),
		      PSA_SUCCESS);
	signature[0] ^= 0x01U;
	zassert_equal(tessera_crypto_verify_hash(trusted, PSA_ALG_ECDSA(PSA_ALG_SHA_384), hash,
						 hash_length, signature, signature_length),
		      PSA_ERROR_INVALID_SIGNATURE);

	/* Taken: replaced by destroying it first. */
	zassert_equal(tessera_crypto_import_key(&attributes, public_key, length, &peer),
		      PSA_ERROR_ALREADY_EXISTS);
	zassert_equal(tessera_crypto_destroy_key(trusted), PSA_SUCCESS);
	zassert_equal(tessera_crypto_verify_hash(trusted, PSA_ALG_ECDSA(PSA_ALG_SHA_384), hash,
						 hash_length, signature, signature_length),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_destroy_key(trusted), PSA_ERROR_INVALID_HANDLE);
	(void)tessera_crypto_destroy_key(peer);
	peer = test_trust_a_peer(3U, 256U, PSA_ALG_SHA_256);
	test_peer_signs(peer, PSA_ALG_SHA_256, hash, &hash_length, signature, &signature_length);
	zassert_equal(tessera_crypto_verify_hash(trusted, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash,
						 hash_length, signature, signature_length),
		      PSA_SUCCESS);
	(void)tessera_crypto_destroy_key(peer);

	/* The neighbouring entries are untouched. */
	zassert_equal(tessera_crypto_get_key_attributes(TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(2U),
							&attributes),
		      PSA_ERROR_INVALID_HANDLE);
	zassert_equal(tessera_crypto_get_key_attributes(TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(4U),
							&attributes),
		      PSA_ERROR_INVALID_HANDLE);
}

/** @verifies SW-09 */
ZTEST(crypto_storage, test_random_bytes_of_the_secure_element_need_no_pairing)
{
	static uint8_t first[TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX];
	static uint8_t second[TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX];
	static const uint8_t zeros[TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX];

	/* The unit of the suite is not paired before each test. */
	zassert_equal(tessera_crypto_generate_secure_element_random(first, sizeof(first)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_generate_secure_element_random(second, 32U), PSA_SUCCESS);

	zassert_true(memcmp(first, zeros, sizeof(first)) != 0, "no random bytes");
	zassert_true(memcmp(first, second, 32U) != 0, "the same bytes twice");

	zassert_equal(tessera_crypto_generate_secure_element_random(NULL, 1U),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_generate_secure_element_random(first, 0U),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_generate_secure_element_random(
			      first, TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX + 1U),
		      PSA_ERROR_INVALID_ARGUMENT);
}

/** @verifies FR-05, SW-09 */
ZTEST(crypto_storage, test_trusted_keys_and_data_zones_need_a_paired_unit)
{
	const uint8_t point[65] = {0x04};
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	uint8_t data[4] = {0};

	zassert_equal(tessera_crypto_read_data_zone(0U, 0U, data, sizeof(data)),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_update_data_zone(1U, 0U, data, sizeof(data)),
		      PSA_ERROR_NOT_PERMITTED);
	zassert_equal(tessera_crypto_get_key_attributes(TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0U),
							&attributes),
		      PSA_ERROR_NOT_PERMITTED);

	/* The point is checked first, on the local engine. */
	psa_set_key_id(&attributes, TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0U));
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	zassert_equal(tessera_crypto_import_key(&attributes, point, sizeof(point), &key),
		      PSA_ERROR_INVALID_ARGUMENT);
}

/** @verifies SW-09 */
ZTEST(crypto_storage, test_data_zones_are_read_and_written_with_the_host_session)
{
	static uint8_t data[TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX];
	static uint8_t read[TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX];
	const size_t end_of_zone_0 =
		TESSERA_CRYPTO_DATA_ZONE_0_SIZE - TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX;

	for (size_t index = 0; index < sizeof(data); index++) {
		data[index] = (uint8_t)(index * 7U);
	}
	test_configure_unit();

	/* The end of zone 0, in zone 9 of the secure element. */
	zassert_equal(tessera_crypto_update_data_zone(0U, end_of_zone_0, data, sizeof(data)),
		      PSA_SUCCESS);
	zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator, TEST_DATA_ZONE_0,
						  end_of_zone_0, read, sizeof(read)));
	zassert_mem_equal(read, data, sizeof(data));
	memset(read, 0, sizeof(read));
	zassert_equal(tessera_crypto_read_data_zone(0U, end_of_zone_0, read, sizeof(read)),
		      PSA_SUCCESS);
	zassert_mem_equal(read, data, sizeof(data));

	/* Zone 1, in zone 11. */
	zassert_equal(tessera_crypto_update_data_zone(1U, 10U, data, 16U), PSA_SUCCESS);
	zassert_ok(stsafe_a120_emulator_read_zone(crypto_test_emulator, TEST_DATA_ZONE_1, 10U, read,
						  16U));
	zassert_mem_equal(read, data, 16U);

	/* No such zone, beyond its end, too long, nothing. */
	zassert_equal(tessera_crypto_read_data_zone(TESSERA_CRYPTO_DATA_ZONE_COUNT, 0U, read, 1U),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_update_data_zone(1U, TESSERA_CRYPTO_DATA_ZONE_1_SIZE - 10U,
						      data, 11U),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_read_data_zone(0U, 0U, read,
						    TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX + 1U),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_update_data_zone(0U, 0U, data, 0U),
		      PSA_ERROR_INVALID_ARGUMENT);
	zassert_equal(tessera_crypto_read_data_zone(0U, 0U, NULL, 1U), PSA_ERROR_INVALID_ARGUMENT);
}
