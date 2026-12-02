/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the keys of the card, on a fake of the cryptographic interface.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/token.h>

#include "fake_crypto.h"
#include "token_area.h"
#include "token_key.h"
#include "token_pin.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* Offset of the key information of a key in the area. */
#define TEST_KEY_INFORMATION(key)                                                                  \
	(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET + (size_t)(key))

/* Algorithm attributes of the tests. */
static const uint8_t test_ecdsa_p384[] = {0x13, 0x2B, 0x81, 0x04, 0x00, 0x22};
static const uint8_t test_ecdsa_p521[] = {0x13, 0x2B, 0x81, 0x04, 0x00, 0x23};
static const uint8_t test_ecdh_p256[] = {0x12, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
static const uint8_t test_ecdh_p521[] = {0x12, 0x2B, 0x81, 0x04, 0x00, 0x23};
static const uint8_t test_ecdh_curve25519[] = {0x12, 0x2B, 0x06, 0x01, 0x04, 0x01,
					       0x97, 0x55, 0x01, 0x05, 0x01};

/* A private key on NIST P-256, and one on Curve25519 in the native order of X25519. */
static const uint8_t test_p256_private[32] = {0x1C, 0x3F, 0x5A, 0x77, 0x02, 0x9B, 0x41, 0xE8,
					      0x66, 0x0D, 0xC4, 0x93, 0x2E, 0x58, 0xB1, 0x0A,
					      0x7D, 0x34, 0xF0, 0x85, 0x9E, 0x21, 0x4C, 0x6B,
					      0xD3, 0x17, 0xA8, 0x50, 0x3E, 0xC9, 0x62, 0x04};
static const uint8_t test_x25519_private[32] = {0x77, 0x07, 0x6D, 0x0A, 0x73, 0x18, 0xA5, 0x7D,
						0x3C, 0x16, 0xC1, 0x72, 0x51, 0xB2, 0x66, 0x45,
						0xDF, 0x4C, 0x2F, 0x87, 0xEB, 0xC0, 0x99, 0x2A,
						0xB1, 0x77, 0xFB, 0xA5, 0x1D, 0xB9, 0x2C, 0x2A};

/* Public key of the last operation, and its length. */
static uint8_t test_public[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
static size_t test_public_length;

/**
 * @brief Set the first PINs of the tests: an operational card.
 */
static void test_set_up(void)
{
	const struct token_setup_pins pins = {
		.user_pin = (const uint8_t *)TEST_USER_PIN,
		.user_pin_length = strlen(TEST_USER_PIN),
		.admin_pin = (const uint8_t *)TEST_ADMIN_PIN,
		.admin_pin_length = strlen(TEST_ADMIN_PIN),
	};

	zassert_ok(token_store_load());
	zassert_ok(token_pin_set_up(&pins));
}

/**
 * @brief Write the algorithm attributes of a key in the area.
 *
 * @param key Key.
 * @param attributes Attributes.
 * @param length Length of the attributes.
 */
static void test_set_attributes(enum token_key key, const uint8_t *attributes, size_t length)
{
	uint8_t field[TOKEN_AREA_ATTRIBUTES_FIELD_SIZE] = {0};

	field[0] = (uint8_t)length;
	(void)memcpy(&field[1], attributes, length);
	zassert_ok(token_store_update(TOKEN_AREA_ATTRIBUTES_OFFSET +
					      ((size_t)key * TOKEN_AREA_ATTRIBUTES_FIELD_SIZE),
				      field, sizeof(field)));
}

/**
 * @brief The key information of a key, as the secure element keeps it.
 *
 * @param key Key.
 *
 * @return Key information.
 */
static uint8_t test_key_information(enum token_key key)
{
	return fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET + TEST_KEY_INFORMATION(key)];
}

/**
 * @brief The record of the decryption key, as the secure element keeps it.
 *
 * @return The record.
 */
static const uint8_t *test_decryption_record(void)
{
	return &fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_DECRYPTION_KEY_OFFSET];
}

/**
 * @brief Compute the public key of a private key on the local PSA engine.
 *
 * @param type Type of the key pair.
 * @param private_key Private key, in the format of psa_import_key().
 * @param length Length of the private key.
 * @param[out] public_key Public key, TOKEN_AREA_PUBLIC_KEY_SIZE_MAX bytes.
 *
 * @return Length of the public key.
 */
static size_t test_public_key_of(psa_key_type_t type, const uint8_t *private_key, size_t length,
				 uint8_t *public_key)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t public_length = 0U;

	psa_set_key_type(&attributes, type);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(psa_import_key(&attributes, private_key, length, &key), PSA_SUCCESS);
	zassert_equal(psa_export_public_key(key, public_key, TOKEN_AREA_PUBLIC_KEY_SIZE_MAX,
					    &public_length),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);

	return public_length;
}

/**
 * @brief Before each test: a paired and configured unit with an operational card.
 *
 * @param fixture Unused.
 */
static void key_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_crypto_reset();
	token_store_forget();
	test_set_up();
	fake_crypto_clear_log();
	test_public_length = 0U;
}

ZTEST_SUITE(token_key, NULL, NULL, key_before, NULL, NULL);

/** @verifies FR-04 */
ZTEST(token_key, test_symmetric_key_is_put_once)
{
	zassert_ok(token_key_prepare_symmetric(TOKEN_KEY_WRAPPING_SLOT, PSA_KEY_TYPE_AES,
					       PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
					       PSA_ALG_GCM));
	zassert_ok(token_key_prepare_symmetric(TOKEN_KEY_WRAPPING_SLOT, PSA_KEY_TYPE_AES,
					       PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
					       PSA_ALG_GCM));
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_IMPORT], 1U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM], 1U);
	zassert_equal(fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].bits, 256U);

	/* Another type, or another algorithm, in the slot. */
	zassert_equal(token_key_prepare_symmetric(TOKEN_KEY_WRAPPING_SLOT, PSA_KEY_TYPE_HMAC,
						  PSA_KEY_USAGE_SIGN_MESSAGE,
						  PSA_ALG_HMAC(PSA_ALG_SHA_256)),
		      -EBADMSG);
	zassert_equal(token_key_prepare_symmetric(TOKEN_KEY_WRAPPING_SLOT, PSA_KEY_TYPE_AES,
						  PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
						  PSA_ALG_CCM),
		      -EBADMSG);

	/* A key of another size, written by other means. */
	fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].bits = 128U;
	zassert_equal(token_key_prepare_symmetric(TOKEN_KEY_WRAPPING_SLOT, PSA_KEY_TYPE_AES,
						  PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
						  PSA_ALG_GCM),
		      -EBADMSG);

	/* No key without the random bytes of the secure element. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM, PSA_ERROR_COMMUNICATION_FAILURE,
			 0U);
	zassert_equal(token_key_prepare_symmetric(0U, PSA_KEY_TYPE_AES,
						  PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
						  PSA_ALG_GCM),
		      -EIO);
	zassert_false(fake_crypto.symmetric[0].present);

	/* A secure element that is not configured, and one that does not answer. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM, PSA_SUCCESS, 0U);
	fake_crypto.configured = false;
	zassert_equal(token_key_prepare_symmetric(0U, PSA_KEY_TYPE_AES,
						  PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
						  PSA_ALG_GCM),
		      -EPERM);
	fake_crypto_fail(FAKE_CRYPTO_CALL_ATTRIBUTES, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(token_key_prepare_symmetric(TOKEN_KEY_WRAPPING_SLOT, PSA_KEY_TYPE_AES,
						  PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
						  PSA_ALG_GCM),
		      -EIO);
}

/** @verifies FR-04 */
ZTEST(token_key, test_signature_key_is_generated_by_the_secure_element)
{
	static const uint8_t counter[TOKEN_AREA_SIGNATURE_COUNTER_SIZE] = {0x00, 0x01, 0x02};
	uint8_t first[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t first_length;

	zassert_ok(
		token_store_update(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_SIGNATURE_COUNTER_OFFSET,
				   counter, sizeof(counter)));

	zassert_ok(token_key_generate(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_equal(test_public_length, 65U);
	zassert_equal(test_public[0], 0x04U);
	zassert_true(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);
	zassert_equal(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].bits, 256U);
	zassert_equal(test_key_information(TOKEN_KEY_SIGNATURE), TOKEN_AREA_KEY_GENERATED);

	/* The signature counter is back to 0, written with the key information. */
	for (size_t index = 0U; index < TOKEN_AREA_SIGNATURE_COUNTER_SIZE; index++) {
		zassert_equal(token_store_area()[TOKEN_AREA_HEADER_OFFSET +
						 TOKEN_AREA_SIGNATURE_COUNTER_OFFSET + index],
			      0U);
	}
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].call, FAKE_CRYPTO_CALL_UPDATE);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].length,
		      TOKEN_AREA_SIGNATURE_COUNTER_SIZE + 1U);

	/* The public key is read back; a new generation replaces the key. */
	(void)memcpy(first, test_public, test_public_length);
	first_length = test_public_length;
	zassert_ok(token_key_read_public(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
					 &test_public_length));
	zassert_equal(test_public_length, first_length);
	zassert_mem_equal(test_public, first, first_length);

	zassert_ok(token_key_generate(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_true(memcmp(test_public, first, first_length) != 0);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 2U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_DESTROY], 2U);

	/* The other keys do not exist. */
	zassert_equal(token_key_read_public(TOKEN_KEY_AUTHENTICATION, test_public,
					    sizeof(test_public), &test_public_length),
		      -ENOENT);
	zassert_equal(token_key_read_public(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
					    &test_public_length),
		      -ENOENT);
}

/** @verifies FR-04 */
ZTEST(token_key, test_authentication_key_takes_the_curve_of_its_attributes)
{
	test_set_attributes(TOKEN_KEY_AUTHENTICATION, test_ecdsa_p384, sizeof(test_ecdsa_p384));
	zassert_ok(token_key_generate(TOKEN_KEY_AUTHENTICATION, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_equal(test_public_length, 97U);
	zassert_equal(fake_crypto.private_key[TOKEN_KEY_SLOT_AUTHENTICATION].bits, 384U);
	zassert_equal(test_key_information(TOKEN_KEY_AUTHENTICATION), TOKEN_AREA_KEY_GENERATED);
	zassert_equal(test_key_information(TOKEN_KEY_SIGNATURE), TOKEN_AREA_KEY_ABSENT);

	test_set_attributes(TOKEN_KEY_AUTHENTICATION, test_ecdsa_p521, sizeof(test_ecdsa_p521));
	zassert_ok(token_key_generate(TOKEN_KEY_AUTHENTICATION, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_equal(test_public_length, TOKEN_AREA_PUBLIC_KEY_SIZE_MAX);
	zassert_equal(fake_crypto.private_key[TOKEN_KEY_SLOT_AUTHENTICATION].bits, 521U);
}

/**
 * @brief Generate the decryption key, and check its record against the unwrapped private key.
 *
 * @param type Type of the key pair.
 * @param private_size Size of the private key.
 * @param public_size Size of the public key.
 */
static void test_generate_decryption(psa_key_type_t type, size_t private_size, size_t public_size)
{
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	uint8_t expected[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t private_length = 0U;
	const uint8_t *record;

	zassert_ok(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_equal(test_public_length, public_size);
	zassert_equal(test_key_information(TOKEN_KEY_DECRYPTION), TOKEN_AREA_KEY_GENERATED);

	/* The key information is written after the record. */
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 2U].offset,
		      TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_DECRYPTION_KEY_OFFSET);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].offset,
		      TOKEN_AREA_ZONE_OFFSET + TEST_KEY_INFORMATION(TOKEN_KEY_DECRYPTION));

	record = test_decryption_record();
	zassert_equal(record[TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET], private_size);
	zassert_equal(record[TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET], public_size);
	zassert_mem_equal(&record[TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET], test_public, public_size);

	zassert_ok(token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length));
	zassert_equal(private_length, private_size);
	zassert_equal(test_public_key_of(type, private_key, private_length, expected), public_size);
	zassert_mem_equal(expected, test_public, public_size);

	/* The private key is not stored in plaintext. */
	zassert_true(memcmp(&record[TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET], private_key,
			    private_size) != 0);

	/* The area read again from the secure element is valid. */
	token_store_forget();
	zassert_ok(token_store_load());
}

/** @verifies FR-04 */
ZTEST(token_key, test_decryption_key_is_generated_and_wrapped)
{
	test_generate_decryption(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 32U, 65U);
	zassert_true(fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].present);
	zassert_equal(fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].type, PSA_KEY_TYPE_AES);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_AEAD_ENCRYPT], 1U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 0U);

	test_set_attributes(TOKEN_KEY_DECRYPTION, test_ecdh_p521, sizeof(test_ecdh_p521));
	fake_crypto.log_count = 0U;
	test_generate_decryption(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 66U, 133U);

	test_set_attributes(TOKEN_KEY_DECRYPTION, test_ecdh_curve25519,
			    sizeof(test_ecdh_curve25519));
	fake_crypto.log_count = 0U;
	test_generate_decryption(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 32U, 32U);

	/* One wrapping key for every decryption key. */
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_IMPORT], 1U);
}

/** @verifies FR-04 */
ZTEST(token_key, test_wrapping_follows_the_profile)
{
	uint8_t additional_data[1U + sizeof(test_ecdh_curve25519)];
	uint8_t sealed[32U + TOKEN_AREA_DECRYPTION_TAG_SIZE];
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	uint8_t unwrapped[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	size_t private_length = 0U;
	size_t unwrapped_length = 0U;
	const uint8_t *record;

	test_set_attributes(TOKEN_KEY_DECRYPTION, test_ecdh_curve25519,
			    sizeof(test_ecdh_curve25519));
	zassert_ok(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_ok(token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length));

	/* AES-256-GCM by the wrapping key: the key reference, then the attributes, as additional
	 * data; the nonce, the encrypted key and the tag in the record.
	 */
	record = test_decryption_record();
	additional_data[0] = TOKEN_KEY_REFERENCE_DECRYPTION;
	(void)memcpy(&additional_data[1], test_ecdh_curve25519, sizeof(test_ecdh_curve25519));
	(void)memcpy(sealed, &record[TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET], 32U);
	(void)memcpy(&sealed[32], &record[TOKEN_AREA_DECRYPTION_TAG_OFFSET],
		     TOKEN_AREA_DECRYPTION_TAG_SIZE);
	zassert_equal(fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].algorithm, PSA_ALG_GCM);
	zassert_equal(psa_aead_decrypt(fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].key,
				       PSA_ALG_GCM, &record[TOKEN_AREA_DECRYPTION_NONCE_OFFSET],
				       TOKEN_AREA_DECRYPTION_NONCE_SIZE, additional_data,
				       sizeof(additional_data), sealed, sizeof(sealed), unwrapped,
				       sizeof(unwrapped), &unwrapped_length),
		      PSA_SUCCESS);
	zassert_equal(unwrapped_length, private_length);
	zassert_mem_equal(unwrapped, private_key, private_length);
}

/** @verifies FR-04 */
ZTEST(token_key, test_wrapped_key_depends_on_its_attributes_and_record)
{
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	size_t private_length = 0U;
	uint8_t byte;

	zassert_ok(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
				      &test_public_length));

	/* The same attributes written in the area: the same additional data. */
	test_set_attributes(TOKEN_KEY_DECRYPTION, test_ecdh_p256, sizeof(test_ecdh_p256));
	zassert_ok(token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length));

	/* A byte of the encrypted key changed. */
	byte = test_decryption_record()[TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET] ^ 0x01U;
	zassert_ok(token_store_update(TOKEN_AREA_DECRYPTION_KEY_OFFSET +
					      TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET,
				      &byte, 1U));
	zassert_equal(
		token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length),
		-EBADMSG);
	byte ^= 0x01U;
	zassert_ok(token_store_update(TOKEN_AREA_DECRYPTION_KEY_OFFSET +
					      TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET,
				      &byte, 1U));
	zassert_ok(token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length));

	/* Other attributes: other additional data. */
	test_set_attributes(TOKEN_KEY_DECRYPTION, test_ecdh_curve25519,
			    sizeof(test_ecdh_curve25519));
	zassert_equal(
		token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length),
		-EBADMSG);

	/* A buffer too small. */
	test_set_attributes(TOKEN_KEY_DECRYPTION, test_ecdh_p256, sizeof(test_ecdh_p256));
	zassert_equal(token_key_unwrap_decryption(private_key, 31U, &private_length), -ENOBUFS);
}

/** @verifies FR-05 */
ZTEST(token_key, test_decryption_key_is_imported)
{
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	uint8_t expected[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t private_length = 0U;
	size_t expected_length;

	expected_length =
		test_public_key_of(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
				   test_p256_private, sizeof(test_p256_private), expected);

	/* Without the public key, then with it. */
	zassert_ok(token_key_import_decryption(test_p256_private, sizeof(test_p256_private), NULL,
					       0U));
	zassert_equal(test_key_information(TOKEN_KEY_DECRYPTION), TOKEN_AREA_KEY_IMPORTED);
	zassert_ok(token_key_import_decryption(test_p256_private, sizeof(test_p256_private),
					       expected, expected_length));
	zassert_ok(token_key_read_public(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
					 &test_public_length));
	zassert_equal(test_public_length, expected_length);
	zassert_mem_equal(test_public, expected, expected_length);
	zassert_ok(token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length));
	zassert_equal(private_length, sizeof(test_p256_private));
	zassert_mem_equal(private_key, test_p256_private, sizeof(test_p256_private));

	/* A private key that lost its leading zero, as an MPI does. */
	private_key[0] = 0x00U;
	(void)memcpy(&private_key[1], &test_p256_private[1], sizeof(test_p256_private) - 1U);
	zassert_ok(token_key_import_decryption(&private_key[1], sizeof(test_p256_private) - 1U,
					       NULL, 0U));
	zassert_ok(token_key_unwrap_decryption(test_public, sizeof(test_public), &private_length));
	zassert_equal(private_length, sizeof(test_p256_private));
	zassert_mem_equal(test_public, private_key, sizeof(test_p256_private));
}

/** @verifies FR-05 */
ZTEST(token_key, test_curve25519_key_is_imported_in_big_endian_order)
{
	uint8_t big_endian[sizeof(test_x25519_private)];
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	uint8_t expected[1U + TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t private_length = 0U;
	size_t expected_length;

	test_set_attributes(TOKEN_KEY_DECRYPTION, test_ecdh_curve25519,
			    sizeof(test_ecdh_curve25519));
	for (size_t index = 0U; index < sizeof(big_endian); index++) {
		big_endian[index] = test_x25519_private[sizeof(big_endian) - 1U - index];
	}

	/* The public key of OpenPGP has the prefix 40. */
	expected[0] = 0x40U;
	expected_length =
		test_public_key_of(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY),
				   test_x25519_private, sizeof(test_x25519_private), &expected[1]);
	zassert_equal(expected_length, 32U);
	zassert_ok(token_key_import_decryption(big_endian, sizeof(big_endian), expected,
					       1U + expected_length));
	zassert_ok(token_key_import_decryption(big_endian, sizeof(big_endian), &expected[1],
					       expected_length));
	zassert_ok(token_key_read_public(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
					 &test_public_length));
	zassert_equal(test_public_length, expected_length);
	zassert_mem_equal(test_public, &expected[1], expected_length);

	zassert_ok(token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length));
	zassert_mem_equal(private_key, test_x25519_private, sizeof(test_x25519_private));

	/* The native order is another key: its public key does not match. */
	zassert_equal(token_key_import_decryption(test_x25519_private, sizeof(test_x25519_private),
						  &expected[1], expected_length),
		      -EINVAL);

	/* No private key: X25519 would take its 32 zeros. */
	zassert_equal(token_key_import_decryption(big_endian, 0U, NULL, 0U), -EINVAL);
	zassert_equal(token_key_import_decryption(big_endian, 33U, NULL, 0U), -EINVAL);
}

/** @verifies FR-05 */
ZTEST(token_key, test_wrong_key_material_is_refused)
{
	static const uint8_t zero[32] = {0};
	uint8_t above_order[32];
	uint8_t expected[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t expected_length;

	(void)memset(above_order, 0xFF, sizeof(above_order));
	expected_length =
		test_public_key_of(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
				   test_p256_private, sizeof(test_p256_private), expected);

	zassert_equal(token_key_import_decryption(zero, sizeof(zero), NULL, 0U), -EINVAL);
	zassert_equal(token_key_import_decryption(above_order, sizeof(above_order), NULL, 0U),
		      -EINVAL);
	zassert_equal(token_key_import_decryption(test_p256_private, 33U, NULL, 0U), -EINVAL);
	zassert_equal(token_key_import_decryption(test_p256_private, 0U, NULL, 0U), -EINVAL);
	zassert_equal(token_key_import_decryption(NULL, 32U, NULL, 0U), -EINVAL);

	/* A public key of another length, or of another key. */
	zassert_equal(token_key_import_decryption(test_p256_private, sizeof(test_p256_private),
						  expected, expected_length - 1U),
		      -EINVAL);
	expected[expected_length - 1U] ^= 0x01U;
	zassert_equal(token_key_import_decryption(test_p256_private, sizeof(test_p256_private),
						  expected, expected_length),
		      -EINVAL);

	/* Nothing was written. */
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_equal(test_key_information(TOKEN_KEY_DECRYPTION), TOKEN_AREA_KEY_ABSENT);

	/* Keys that do not exist. */
	zassert_equal(token_key_generate(TOKEN_KEY_COUNT, test_public, sizeof(test_public),
					 &test_public_length),
		      -EINVAL);
	zassert_equal(token_key_read_public(TOKEN_KEY_COUNT, test_public, sizeof(test_public),
					    &test_public_length),
		      -EINVAL);
	zassert_equal(token_key_delete(TOKEN_KEY_COUNT), -EINVAL);
}

/** @verifies FR-04 */
ZTEST(token_key, test_keys_are_deleted)
{
	static const uint8_t zeros[TOKEN_AREA_DECRYPTION_KEY_SIZE];
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	size_t private_length = 0U;

	zassert_ok(token_key_generate(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_ok(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
				      &test_public_length));
	fake_crypto_clear_log();

	/* Withdrawn first, erased last. */
	zassert_ok(token_key_delete(TOKEN_KEY_SIGNATURE));
	zassert_equal(fake_crypto.log[0].call, FAKE_CRYPTO_CALL_UPDATE);
	zassert_equal(fake_crypto.log[0].offset,
		      TOKEN_AREA_ZONE_OFFSET + TEST_KEY_INFORMATION(TOKEN_KEY_SIGNATURE));
	zassert_equal(fake_crypto.log[1].call, FAKE_CRYPTO_CALL_DESTROY);
	zassert_false(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);
	zassert_equal(token_key_read_public(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
					    &test_public_length),
		      -ENOENT);

	fake_crypto_clear_log();
	zassert_ok(token_key_delete(TOKEN_KEY_DECRYPTION));
	zassert_equal(fake_crypto.log[0].offset,
		      TOKEN_AREA_ZONE_OFFSET + TEST_KEY_INFORMATION(TOKEN_KEY_DECRYPTION));
	zassert_equal(fake_crypto.log[1].offset,
		      TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_DECRYPTION_KEY_OFFSET);
	zassert_mem_equal(test_decryption_record(), zeros, sizeof(zeros));
	zassert_equal(
		token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length),
		-ENOENT);

	/* A key that does not exist: nothing to do. */
	fake_crypto_clear_log();
	zassert_ok(token_key_delete(TOKEN_KEY_AUTHENTICATION));
	zassert_ok(token_key_delete(TOKEN_KEY_SIGNATURE));
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_DESTROY], 0U);

	/* A key whose slot is already empty. */
	zassert_ok(token_key_generate(TOKEN_KEY_AUTHENTICATION, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_ok(tessera_crypto_destroy_key(
		TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TOKEN_KEY_SLOT_AUTHENTICATION)));
	zassert_equal(token_key_read_public(TOKEN_KEY_AUTHENTICATION, test_public,
					    sizeof(test_public), &test_public_length),
		      -ENOENT);
	zassert_ok(token_key_delete(TOKEN_KEY_AUTHENTICATION));
	zassert_equal(test_key_information(TOKEN_KEY_AUTHENTICATION), TOKEN_AREA_KEY_ABSENT);
}

/** @verifies FR-04 */
ZTEST(token_key, test_factory_state_has_no_key)
{
	uint8_t private_key[TOKEN_AREA_PRIVATE_KEY_SIZE_MAX];
	size_t private_length = 0U;

	fake_crypto_reset();
	token_store_forget();

	for (enum token_key key = TOKEN_KEY_SIGNATURE; key < TOKEN_KEY_COUNT; key++) {
		zassert_equal(token_key_read_public(key, test_public, sizeof(test_public),
						    &test_public_length),
			      -ENOENT);
		zassert_ok(token_key_delete(key));
	}
	zassert_equal(
		token_key_unwrap_decryption(private_key, sizeof(private_key), &private_length),
		-ENOENT);

	/* Nothing is generated or imported before the PINs. */
	zassert_equal(token_key_generate(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
					 &test_public_length),
		      -EPERM);
	zassert_equal(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
					 &test_public_length),
		      -EPERM);
	zassert_equal(
		token_key_import_decryption(test_p256_private, sizeof(test_p256_private), NULL, 0U),
		-EPERM);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 0U);

	/* A unit that is not paired. */
	token_store_forget();
	fake_crypto.paired = false;
	zassert_equal(token_key_generate(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
					 &test_public_length),
		      -EPERM);
	zassert_equal(
		token_key_import_decryption(test_p256_private, sizeof(test_p256_private), NULL, 0U),
		-EPERM);
	zassert_equal(token_key_read_public(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
					    &test_public_length),
		      -EPERM);
}

/** @verifies FR-04 */
ZTEST(token_key, test_faults_of_the_generation)
{
	/* The previous key is destroyed, and the new one is not made: the card has none. */
	zassert_ok(token_key_generate(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
				      &test_public_length));
	fake_crypto_fail(FAKE_CRYPTO_CALL_GENERATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(token_key_generate(TOKEN_KEY_SIGNATURE, test_public, sizeof(test_public),
					 &test_public_length),
		      -EIO);
	zassert_equal(test_key_information(TOKEN_KEY_SIGNATURE), TOKEN_AREA_KEY_ABSENT);
	fake_crypto_fail(FAKE_CRYPTO_CALL_GENERATE, PSA_SUCCESS, 0U);

	fake_crypto_fail(FAKE_CRYPTO_CALL_EXPORT_PUBLIC, PSA_ERROR_DATA_CORRUPT, 0U);
	zassert_equal(token_key_generate(TOKEN_KEY_AUTHENTICATION, test_public, sizeof(test_public),
					 &test_public_length),
		      -EIO);
	zassert_equal(test_key_information(TOKEN_KEY_AUTHENTICATION), TOKEN_AREA_KEY_ABSENT);
	fake_crypto_fail(FAKE_CRYPTO_CALL_EXPORT_PUBLIC, PSA_SUCCESS, 0U);

	fake_crypto_fail(FAKE_CRYPTO_CALL_DESTROY, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(token_key_generate(TOKEN_KEY_AUTHENTICATION, test_public, sizeof(test_public),
					 &test_public_length),
		      -EIO);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 3U);
	fake_crypto_fail(FAKE_CRYPTO_CALL_DESTROY, PSA_SUCCESS, 0U);

	/* The decryption key: the random bytes, the wrapping, the record, the key information. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM, PSA_ERROR_COMMUNICATION_FAILURE,
			 0U);
	zassert_equal(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
					 &test_public_length),
		      -EIO);
	fake_crypto_fail(FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM, PSA_SUCCESS, 0U);

	fake_crypto_fail(FAKE_CRYPTO_CALL_AEAD_ENCRYPT, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
					 &test_public_length),
		      -EIO);
	fake_crypto_fail(FAKE_CRYPTO_CALL_AEAD_ENCRYPT, PSA_SUCCESS, 0U);
	zassert_equal(test_key_information(TOKEN_KEY_DECRYPTION), TOKEN_AREA_KEY_ABSENT);

	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 1U);
	zassert_equal(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
					 &test_public_length),
		      -ENOSPC);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	token_store_forget();
	zassert_ok(token_store_load());
	zassert_equal(test_key_information(TOKEN_KEY_DECRYPTION), TOKEN_AREA_KEY_ABSENT);

	/* The record left there is erased by the next deletion. */
	zassert_true(test_decryption_record()[TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET] != 0U);
	fake_crypto_clear_log();
	zassert_ok(token_key_delete(TOKEN_KEY_DECRYPTION));
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 1U);
	zassert_equal(test_decryption_record()[TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET], 0U);
	zassert_ok(token_key_delete(TOKEN_KEY_DECRYPTION));
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 1U);

	/* A buffer too small for the public key. */
	zassert_equal(
		token_key_generate(TOKEN_KEY_DECRYPTION, test_public, 64U, &test_public_length),
		-ENOBUFS);
	zassert_ok(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
				      &test_public_length));
	zassert_equal(
		token_key_read_public(TOKEN_KEY_DECRYPTION, test_public, 64U, &test_public_length),
		-ENOBUFS);

	/* The wrapping key slot holds another kind of key. */
	zassert_ok(tessera_crypto_destroy_key(
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TOKEN_KEY_WRAPPING_SLOT)));
	zassert_ok(token_key_prepare_symmetric(TOKEN_KEY_WRAPPING_SLOT, PSA_KEY_TYPE_HMAC,
					       PSA_KEY_USAGE_SIGN_MESSAGE,
					       PSA_ALG_HMAC(PSA_ALG_SHA_256)));
	zassert_equal(token_key_generate(TOKEN_KEY_DECRYPTION, test_public, sizeof(test_public),
					 &test_public_length),
		      -EBADMSG);
}
