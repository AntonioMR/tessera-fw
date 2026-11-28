/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: the results of authenticatorMakeCredential and
 * authenticatorGetAssertion. The expected bytes were written by cbor2 (Python) with
 * canonical=True, and the DER signatures by encode_dss_signature() of the Python package
 * cryptography.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "security_key_ctap_response.h"

/* Size of the credential ID of the tests. */
#define TEST_CREDENTIAL_ID_SIZE 34U

/*
 * rpIdHash 0x40..0x5f, flags UP | AT, counter 0, the AAGUID, a credential ID 0x80..0xa1, and the
 * COSE key {1: 2, 3: -7, -1: 1, -2: 0x01..0x20, -3: 0x21..0x40}.
 */
static const uint8_t test_authenticator_data[] = {
	0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
	0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b,
	0x5c, 0x5d, 0x5e, 0x5f, 0x41, 0x00, 0x00, 0x00, 0x00, 0x34, 0x49, 0xf6, 0x0f, 0x17,
	0xe0, 0x4d, 0x2c, 0x81, 0xf0, 0xf5, 0xbe, 0xff, 0x1b, 0x22, 0x1f, 0x00, 0x22, 0x80,
	0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
	0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c,
	0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58,
	0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
	0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
	0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x22, 0x58, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26,
	0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34,
	0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
};

/* rpIdHash 0x40..0x5f, flags UP | ED, counter 7, and the extension outputs {"credProtect": 2}. */
static const uint8_t test_authenticator_data_with_extensions[] = {
	0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
	0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
	0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x81, 0x00, 0x00, 0x00, 0x07, 0xa1, 0x6b,
	0x63, 0x72, 0x65, 0x64, 0x50, 0x72, 0x6f, 0x74, 0x65, 0x63, 0x74, 0x02,
};

/* r = 0x80 then 31 x 0x11, s = 32 x 0xff: both integers take a leading zero byte. */
static const uint8_t test_der_high_bits[] = {
	0x30, 0x46, 0x02, 0x21, 0x00, 0x80, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
	0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
	0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

/* r = 00 00 7f then 29 x 0x22, s = 1: leading zero bytes removed. */
static const uint8_t test_der_leading_zeros[] = {
	0x30, 0x23, 0x02, 0x1e, 0x7f, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
	0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
	0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x02, 0x01, 0x01,
};

/* r = 00 90 then 30 x 0x33: the zero byte stays, since 0x90 needs it. */
static const uint8_t test_der_zero_then_high[] = {
	0x30, 0x44, 0x02, 0x20, 0x00, 0x90, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
	0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
	0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x02, 0x20, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

/* rpIdHash of the tests. */
static uint8_t test_relying_party_id_hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];

/* Credential ID of the tests. */
static uint8_t test_credential_id[TEST_CREDENTIAL_ID_SIZE];

/* Public key of the tests: 0x04, then 0x01..0x40. */
static uint8_t test_public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];

/* Output of the functions. */
static uint8_t test_output[512];

/**
 * @brief Raw signature of the tests: a pattern for r and for s.
 *
 * @param[out] raw Raw signature.
 * @param r First byte of r after its leading zero bytes.
 * @param r_zeros Leading zero bytes of r.
 * @param r_fill Fill of r after its first non-zero byte.
 * @param s_first First byte of s.
 * @param s_fill Fill of s.
 * @param s_last Last byte of s.
 */
static void test_raw_signature(uint8_t *raw, uint8_t r, size_t r_zeros, uint8_t r_fill,
			       uint8_t s_first, uint8_t s_fill, uint8_t s_last)
{
	(void)memset(raw, 0, SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE);
	(void)memset(&raw[r_zeros + 1U], r_fill, SECURITY_KEY_CTAP_COORDINATE_SIZE - r_zeros - 1U);
	raw[r_zeros] = r;
	(void)memset(&raw[SECURITY_KEY_CTAP_COORDINATE_SIZE], s_fill,
		     SECURITY_KEY_CTAP_COORDINATE_SIZE);
	raw[SECURITY_KEY_CTAP_COORDINATE_SIZE] = s_first;
	raw[SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE - 1U] = s_last;
}

/**
 * @brief Before each test: the rpIdHash, credential ID and public key of the vectors.
 *
 * @param fixture Unused.
 */
static void response_before(void *fixture)
{
	ARG_UNUSED(fixture);

	for (size_t index = 0U; index < sizeof(test_relying_party_id_hash); index++) {
		test_relying_party_id_hash[index] = (uint8_t)(0x40U + index);
	}
	for (size_t index = 0U; index < sizeof(test_credential_id); index++) {
		test_credential_id[index] = (uint8_t)(0x80U + index);
	}
	test_public_key[0] = 0x04U;
	for (size_t index = 1U; index < sizeof(test_public_key); index++) {
		test_public_key[index] = (uint8_t)index;
	}
	(void)memset(test_output, 0xee, sizeof(test_output));
}

ZTEST_SUITE(security_key_ctap_response, NULL, NULL, response_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_ctap_response, test_authenticator_data_holds_the_attested_credential)
{
	const struct security_key_ctap_attested_credential credential = {
		.id = test_credential_id,
		.id_size = sizeof(test_credential_id),
		.public_key = test_public_key,
	};
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_authenticator_data(
		test_relying_party_id_hash, SECURITY_KEY_CTAP_FLAG_USER_PRESENT, 0U, &credential,
		NULL, 0U, test_output, sizeof(test_output), &length));

	zassert_equal(length, sizeof(test_authenticator_data), "length %zu", length);
	zassert_mem_equal(test_output, test_authenticator_data, length);
}

ZTEST(security_key_ctap_response, test_authenticator_data_holds_the_extension_outputs)
{
	/* {"credProtect": 2}. */
	static const uint8_t extensions[] = {0xa1, 0x6b, 0x63, 0x72, 0x65, 0x64, 0x50,
					     0x72, 0x6f, 0x74, 0x65, 0x63, 0x74, 0x02};
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_authenticator_data(
		test_relying_party_id_hash, SECURITY_KEY_CTAP_FLAG_USER_PRESENT, 7U, NULL,
		extensions, sizeof(extensions), test_output, sizeof(test_output), &length));

	zassert_equal(length, sizeof(test_authenticator_data_with_extensions));
	zassert_mem_equal(test_output, test_authenticator_data_with_extensions, length);
}

ZTEST(security_key_ctap_response, test_authenticator_data_of_an_assertion_is_37_bytes)
{
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_authenticator_data(
		test_relying_party_id_hash, 0U, 0x01020304U, NULL, NULL, 0U, test_output,
		sizeof(test_output), &length));

	zassert_equal(length, SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN);
	zassert_equal(test_output[32], 0U, "no flag without user presence");
	zassert_equal(test_output[33], 0x01);
	zassert_equal(test_output[36], 0x04);
}

ZTEST(security_key_ctap_response, test_authenticator_data_that_does_not_fit_is_refused)
{
	const struct security_key_ctap_attested_credential credential = {
		.id = test_credential_id,
		.id_size = sizeof(test_credential_id),
		.public_key = test_public_key,
	};
	static const uint8_t extensions[] = {0xa0};
	size_t length = 0U;

	for (size_t size = 0U; size < sizeof(test_authenticator_data) + sizeof(extensions);
	     size++) {
		zassert_equal(security_key_ctap_write_authenticator_data(
				      test_relying_party_id_hash, 0U, 0U, &credential, extensions,
				      sizeof(extensions), test_output, size, &length),
			      -ENOMEM, "size %zu", size);
	}
}

ZTEST(security_key_ctap_response, test_compressed_public_key_is_refused)
{
	const struct security_key_ctap_attested_credential credential = {
		.id = test_credential_id,
		.id_size = sizeof(test_credential_id),
		.public_key = test_public_key,
	};
	size_t length = 0U;

	test_public_key[0] = 0x02U;

	zassert_equal(security_key_ctap_write_authenticator_data(test_relying_party_id_hash, 0U, 0U,
								 &credential, NULL, 0U, test_output,
								 sizeof(test_output), &length),
		      -EINVAL);
}

ZTEST(security_key_ctap_response, test_signatures_take_the_der_form)
{
	uint8_t raw[SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE];
	size_t length = 0U;

	test_raw_signature(raw, 0x80U, 0U, 0x11U, 0xffU, 0xffU, 0xffU);
	zassert_ok(
		security_key_ctap_signature_to_der(raw, test_output, sizeof(test_output), &length));
	zassert_equal(length, sizeof(test_der_high_bits));
	zassert_mem_equal(test_output, test_der_high_bits, length);

	test_raw_signature(raw, 0x7fU, 2U, 0x22U, 0x00U, 0x00U, 0x01U);
	zassert_ok(
		security_key_ctap_signature_to_der(raw, test_output, sizeof(test_output), &length));
	zassert_equal(length, sizeof(test_der_leading_zeros));
	zassert_mem_equal(test_output, test_der_leading_zeros, length);

	test_raw_signature(raw, 0x90U, 1U, 0x33U, 0x01U, 0x00U, 0x00U);
	zassert_ok(
		security_key_ctap_signature_to_der(raw, test_output, sizeof(test_output), &length));
	zassert_equal(length, sizeof(test_der_zero_then_high));
	zassert_mem_equal(test_output, test_der_zero_then_high, length);
}

ZTEST(security_key_ctap_response, test_der_signature_that_does_not_fit_is_refused)
{
	uint8_t raw[SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE];
	size_t length = 0U;

	test_raw_signature(raw, 0x80U, 0U, 0x11U, 0xffU, 0xffU, 0xffU);

	zassert_equal(security_key_ctap_signature_to_der(raw, test_output,
							 sizeof(test_der_high_bits) - 1U, &length),
		      -ENOMEM);
	zassert_ok(security_key_ctap_signature_to_der(raw, test_output, sizeof(test_der_high_bits),
						      &length));
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_response, test_make_credential_result_is_the_packed_attestation_object)
{
	static const uint8_t head[] = {0xa3, 0x01, 0x66, 'p',  'a',  'c',
				       'k',  'e',  'd',  0x02, 0x58, 0xa6};
	static const uint8_t statement[] = {0x03, 0xa2, 0x63, 'a', 'l',  'g', 0x26,
					    0x63, 's',  'i',  'g', 0x58, 0x48};
	static uint8_t expected[sizeof(head) + sizeof(test_authenticator_data) + sizeof(statement) +
				sizeof(test_der_high_bits)];
	size_t offset = 0U;
	size_t length = 0U;

	(void)memcpy(&expected[offset], head, sizeof(head));
	offset += sizeof(head);
	(void)memcpy(&expected[offset], test_authenticator_data, sizeof(test_authenticator_data));
	offset += sizeof(test_authenticator_data);
	(void)memcpy(&expected[offset], statement, sizeof(statement));
	offset += sizeof(statement);
	(void)memcpy(&expected[offset], test_der_high_bits, sizeof(test_der_high_bits));

	zassert_ok(security_key_ctap_write_make_credential_result(
		test_authenticator_data, sizeof(test_authenticator_data), test_der_high_bits,
		sizeof(test_der_high_bits), test_output, sizeof(test_output), &length));

	zassert_equal(length, sizeof(expected), "length %zu", length);
	zassert_mem_equal(test_output, expected, length);
	zassert_equal(security_key_ctap_write_make_credential_result(
			      test_authenticator_data, sizeof(test_authenticator_data),
			      test_der_high_bits, sizeof(test_der_high_bits), test_output,
			      sizeof(expected) - 1U, &length),
		      -ENOMEM);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_response, test_get_assertion_result_names_its_credential)
{
	static const uint8_t head[] = {0xa3, 0x01, 0xa2, 0x62, 'i', 'd', 0x58, 0x22};
	static const uint8_t type[] = {0x64, 't', 'y', 'p', 'e', 0x6a, 'p',  'u',  'b', 'l',
				       'i',  'c', '-', 'k', 'e', 'y',  0x02, 0x58, 0x25};
	static const uint8_t signature_head[] = {0x03, 0x58, 0x48};
	static uint8_t expected[sizeof(head) + TEST_CREDENTIAL_ID_SIZE + sizeof(type) +
				SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN +
				sizeof(signature_head) + sizeof(test_der_high_bits)];
	uint8_t authenticator_data[SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN];
	size_t offset = 0U;
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_authenticator_data(
		test_relying_party_id_hash, SECURITY_KEY_CTAP_FLAG_USER_PRESENT, 0U, NULL, NULL, 0U,
		authenticator_data, sizeof(authenticator_data), &length));

	(void)memcpy(&expected[offset], head, sizeof(head));
	offset += sizeof(head);
	(void)memcpy(&expected[offset], test_credential_id, sizeof(test_credential_id));
	offset += sizeof(test_credential_id);
	(void)memcpy(&expected[offset], type, sizeof(type));
	offset += sizeof(type);
	(void)memcpy(&expected[offset], authenticator_data, sizeof(authenticator_data));
	offset += sizeof(authenticator_data);
	(void)memcpy(&expected[offset], signature_head, sizeof(signature_head));
	offset += sizeof(signature_head);
	(void)memcpy(&expected[offset], test_der_high_bits, sizeof(test_der_high_bits));

	const struct security_key_ctap_assertion assertion = {
		.credential_id = test_credential_id,
		.credential_id_size = sizeof(test_credential_id),
		.authenticator_data = authenticator_data,
		.authenticator_data_size = sizeof(authenticator_data),
		.signature = test_der_high_bits,
		.signature_size = sizeof(test_der_high_bits),
	};

	zassert_ok(security_key_ctap_write_get_assertion_result(&assertion, test_output,
								sizeof(test_output), &length));

	zassert_equal(length, sizeof(expected), "length %zu", length);
	zassert_mem_equal(test_output, expected, length);
	zassert_equal(security_key_ctap_write_get_assertion_result(&assertion, test_output,
								   sizeof(expected) - 1U, &length),
		      -ENOMEM);
}
