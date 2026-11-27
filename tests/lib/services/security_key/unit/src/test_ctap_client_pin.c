/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: the parameters and the results of
 * authenticatorClientPIN. The complete request and the results were written by cbor2 (Python)
 * with canonical=True (client_pin_vectors.h); the variants are written with the CBOR writer of
 * the service.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "client_pin_vectors.h"
#include "security_key_cbor.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"

/* Key of pinUvAuthProtocol. */
#define TEST_KEY_PROTOCOL 0x01U

/* Key of subCommand. */
#define TEST_KEY_SUBCOMMAND 0x02U

/* Key of keyAgreement. */
#define TEST_KEY_KEY_AGREEMENT 0x03U

/* Key of pinUvAuthParam. */
#define TEST_KEY_PARAMETER 0x04U

/* Key of newPinEnc. */
#define TEST_KEY_NEW_PIN_ENCRYPTED 0x05U

/* Key of pinHashEnc. */
#define TEST_KEY_PIN_HASH_ENCRYPTED 0x06U

/* Key of permissions. */
#define TEST_KEY_PERMISSIONS 0x09U

/* Key of rpId. */
#define TEST_KEY_RELYING_PARTY_ID 0x0AU

/* PIN/UV auth protocol two, in the vector. */
#define TEST_PROTOCOL_TWO 2U

/* COSE key type OKP, not EC2. */
#define TEST_COSE_KEY_TYPE_OKP 1

/* COSE curve P-384, not P-256. */
#define TEST_COSE_CURVE_P384 2

/* Kinds of CBOR values written by test_put_value(). */
enum test_value {
	/* A text. */
	TEST_VALUE_TEXT,
	/* A negative integer. */
	TEST_VALUE_NEGATIVE,
	/* A byte string. */
	TEST_VALUE_BYTES,
	/* An empty array. */
	TEST_VALUE_ARRAY,
};

/* Members of a keyAgreement COSE key written by test_decode_key_agreement(). */
struct test_cose_variant {
	/* Write kty. */
	bool key_type;
	/* Value of kty. */
	int64_t key_type_value;
	/* Write alg, ES256. */
	bool algorithm;
	/* Write crv. */
	bool curve;
	/* Value of crv. */
	int64_t curve_value;
	/* Size of x, 0 to omit it. */
	size_t x_size;
	/* Size of y, 0 to omit it. */
	size_t y_size;
};

/* Buffer of the variants and of the results. */
static uint8_t test_buffer[512];

/* Public key of the results: 0x04, X 0x01..0x20, Y 0x21..0x40. */
static uint8_t test_public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];

/* Encrypted token of the results: 0x50..0x7f. */
static uint8_t test_encrypted_token[48];

/**
 * @brief Fill the public key and the encrypted token of the results.
 *
 * @param fixture Unused.
 */
static void client_pin_before(void *fixture)
{
	ARG_UNUSED(fixture);

	test_public_key[0] = SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED;
	for (size_t index = 1U; index < sizeof(test_public_key); index++) {
		test_public_key[index] = (uint8_t)index;
	}
	for (size_t index = 0U; index < sizeof(test_encrypted_token); index++) {
		test_encrypted_token[index] = (uint8_t)(0x50U + index);
	}
}

/**
 * @brief The variant of a valid COSE key: kty EC2, crv P-256, x and y of 32 bytes.
 *
 * @return The variant.
 */
static struct test_cose_variant test_valid_cose_variant(void)
{
	const struct test_cose_variant variant = {
		.key_type = true,
		.key_type_value = SECURITY_KEY_CTAP_COSE_KEY_TYPE_EC2,
		.curve = true,
		.curve_value = SECURITY_KEY_CTAP_COSE_CURVE_P256,
		.x_size = SECURITY_KEY_CTAP_COORDINATE_SIZE,
		.y_size = SECURITY_KEY_CTAP_COORDINATE_SIZE,
	};

	return variant;
}

/**
 * @brief Write a value of a kind.
 *
 * @param writer Writer.
 * @param value Kind of the value.
 */
static void test_put_value(struct security_key_cbor_writer *writer, enum test_value value)
{
	static const uint8_t bytes[4] = {0x5a};

	switch (value) {
	case TEST_VALUE_TEXT:
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "text");
		break;
	case TEST_VALUE_NEGATIVE:
		security_key_cbor_put_integer(writer, -1);
		break;
	case TEST_VALUE_BYTES:
		security_key_cbor_put_bytes(writer, bytes, sizeof(bytes));
		break;
	default:
		security_key_cbor_start_array(writer, 0U);
		break;
	}
}

/**
 * @brief Write {2: 2, 3: COSE key} and decode it.
 *
 * @param variant Members of the COSE key.
 * @param[out] request Decoded parameters.
 *
 * @return Status of the decoder.
 */
static enum security_key_ctap_status
test_decode_key_agreement(const struct test_cose_variant *variant,
			  struct security_key_ctap_client_pin *request)
{
	static const uint8_t coordinate[SECURITY_KEY_CTAP_COORDINATE_SIZE + 1U] = {0x11};
	struct security_key_cbor_writer writer;
	const size_t count = (variant->key_type ? 1U : 0U) + (variant->algorithm ? 1U : 0U) +
			     (variant->curve ? 1U : 0U) + ((variant->x_size != 0U) ? 1U : 0U) +
			     ((variant->y_size != 0U) ? 1U : 0U);
	size_t length = 0U;

	security_key_cbor_writer_init(&writer, test_buffer, sizeof(test_buffer));
	security_key_cbor_start_map(&writer, 2U);
	security_key_cbor_put_unsigned(&writer, TEST_KEY_SUBCOMMAND);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT);
	security_key_cbor_put_unsigned(&writer, TEST_KEY_KEY_AGREEMENT);
	security_key_cbor_start_map(&writer, count);
	if (variant->key_type) {
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE);
		security_key_cbor_put_integer(&writer, variant->key_type_value);
	}
	if (variant->algorithm) {
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_ALGORITHM);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_ALGORITHM_ES256);
	}
	if (variant->curve) {
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE);
		security_key_cbor_put_integer(&writer, variant->curve_value);
	}
	if (variant->x_size != 0U) {
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_X);
		security_key_cbor_put_bytes(&writer, coordinate, variant->x_size);
	}
	if (variant->y_size != 0U) {
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_Y);
		security_key_cbor_put_bytes(&writer, coordinate, variant->y_size);
	}
	zassert_ok(security_key_cbor_finish(&writer, &length));

	return security_key_ctap_decode_client_pin(test_buffer, length, request);
}

/**
 * @brief Write {2: 2, key: value}, or {2: value} for the key of subCommand, and decode it.
 *
 * @param key Key of the parameter.
 * @param value Kind of its value.
 *
 * @return Status of the decoder.
 */
static enum security_key_ctap_status test_decode_parameter(uint32_t key, enum test_value value)
{
	struct security_key_ctap_client_pin request;
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	security_key_cbor_writer_init(&writer, test_buffer, sizeof(test_buffer));
	if (key == TEST_KEY_SUBCOMMAND) {
		security_key_cbor_start_map(&writer, 1U);
	} else {
		security_key_cbor_start_map(&writer, 2U);
		security_key_cbor_put_unsigned(&writer, TEST_KEY_SUBCOMMAND);
		security_key_cbor_put_unsigned(&writer,
					       SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT);
	}
	security_key_cbor_put_unsigned(&writer, key);
	test_put_value(&writer, value);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	return security_key_ctap_decode_client_pin(test_buffer, length, &request);
}

/**
 * @brief Write {2: 2, 3: {label: value}} and decode it.
 *
 * @param label Label of the member.
 * @param value Kind of its value.
 *
 * @return Status of the decoder.
 */
static enum security_key_ctap_status test_decode_cose_member(int64_t label, enum test_value value)
{
	struct security_key_ctap_client_pin request;
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	security_key_cbor_writer_init(&writer, test_buffer, sizeof(test_buffer));
	security_key_cbor_start_map(&writer, 2U);
	security_key_cbor_put_unsigned(&writer, TEST_KEY_SUBCOMMAND);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT);
	security_key_cbor_put_unsigned(&writer, TEST_KEY_KEY_AGREEMENT);
	security_key_cbor_start_map(&writer, 1U);
	security_key_cbor_put_integer(&writer, label);
	test_put_value(&writer, value);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	return security_key_ctap_decode_client_pin(test_buffer, length, &request);
}

/**
 * @brief Check decoded bytes against a filled range.
 *
 * @param bytes Decoded bytes.
 * @param size Expected size.
 * @param first Expected first byte.
 * @param step Increment from one byte to the next: 0 for a constant fill.
 */
static void test_assert_bytes(const struct security_key_ctap_bytes *bytes, size_t size,
			      uint8_t first, uint8_t step)
{
	zassert_not_null(bytes->data);
	zassert_equal(bytes->size, size, "size %zu", bytes->size);
	for (size_t index = 0U; index < size; index++) {
		zassert_equal(bytes->data[index], (uint8_t)(first + (index * step)), "byte %zu",
			      index);
	}
}

ZTEST_SUITE(security_key_ctap_client_pin, NULL, NULL, client_pin_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_ctap_client_pin, test_client_pin_parameters_are_decoded)
{
	struct security_key_ctap_client_pin request;

	zassert_equal(security_key_ctap_decode_client_pin(client_pin_vector_request,
							  sizeof(client_pin_vector_request),
							  &request),
		      SECURITY_KEY_CTAP_STATUS_OK);

	zassert_true(request.protocol_present);
	zassert_equal(request.protocol, TEST_PROTOCOL_TWO);
	zassert_true(request.subcommand_present);
	zassert_equal(request.subcommand, SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN);
	zassert_true(request.key_agreement_present);
	zassert_mem_equal(request.key_agreement, test_public_key, sizeof(test_public_key));
	zassert_true(request.parameter_present);
	test_assert_bytes(&request.parameter, 32U, 0x80U, 1U);
	test_assert_bytes(&request.new_pin_encrypted, 64U, 0x55U, 0U);
	test_assert_bytes(&request.pin_hash_encrypted, 16U, 0x66U, 0U);
	zassert_true(request.permissions_present);
	zassert_equal(request.permissions, SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL |
						   SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION);
	zassert_equal(request.relying_party_id.size, strlen("example.com"));
	zassert_mem_equal(request.relying_party_id.data, "example.com",
			  request.relying_party_id.size);
}

ZTEST(security_key_ctap_client_pin, test_get_pin_retries_needs_only_its_subcommand)
{
	static const uint8_t parameters[] = {0xa1, TEST_KEY_SUBCOMMAND,
					     SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_RETRIES};
	struct security_key_ctap_client_pin request;

	(void)memset(&request, 0xa5, sizeof(request));

	zassert_equal(security_key_ctap_decode_client_pin(parameters, sizeof(parameters), &request),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(request.subcommand_present);
	zassert_equal(request.subcommand, SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_RETRIES);
	zassert_false(request.protocol_present);
	zassert_false(request.key_agreement_present);
	zassert_false(request.parameter_present);
	zassert_is_null(request.new_pin_encrypted.data);
	zassert_is_null(request.pin_hash_encrypted.data);
	zassert_false(request.permissions_present);
	zassert_is_null(request.relying_party_id.data);
}

ZTEST(security_key_ctap_client_pin, test_client_pin_needs_a_subcommand)
{
	static const uint8_t protocol_only[] = {0xa1, TEST_KEY_PROTOCOL, 0x02};
	static const uint8_t subcommand_zero[] = {0xa1, TEST_KEY_SUBCOMMAND, 0x00};
	struct security_key_ctap_client_pin request;

	zassert_equal(security_key_ctap_decode_client_pin(NULL, 0U, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	zassert_equal(
		security_key_ctap_decode_client_pin(protocol_only, sizeof(protocol_only), &request),
		SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	/* A subcommand of 0 is present: the command refuses it as an unknown subcommand. */
	zassert_equal(security_key_ctap_decode_client_pin(subcommand_zero, sizeof(subcommand_zero),
							  &request),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(request.subcommand_present);
	zassert_equal(request.subcommand, 0U);
}

ZTEST(security_key_ctap_client_pin, test_indefinite_lengths_are_accepted)
{
	/* {_ 2: 2, 3: {_ 1: 2, -1: 1, -2: x, -3: y}}, x and y of zeros. */
	uint8_t parameters[4U + 5U + (2U * (3U + SECURITY_KEY_CTAP_COORDINATE_SIZE)) + 2U] = {
		0xbf,
		TEST_KEY_SUBCOMMAND,
		SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT,
		TEST_KEY_KEY_AGREEMENT,
		0xbf,
		0x01,
		0x02,
		0x20,
		0x01,
		0x21,
		0x58,
		0x20};
	const size_t y_offset = 12U + SECURITY_KEY_CTAP_COORDINATE_SIZE;
	struct security_key_ctap_client_pin request;

	parameters[y_offset] = 0x22;
	parameters[y_offset + 1U] = 0x58;
	parameters[y_offset + 2U] = 0x20;
	parameters[sizeof(parameters) - 2U] = 0xff;
	parameters[sizeof(parameters) - 1U] = 0xff;

	zassert_equal(security_key_ctap_decode_client_pin(parameters, sizeof(parameters), &request),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(request.key_agreement_present);
	zassert_equal(request.key_agreement[0], SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED);
}

ZTEST(security_key_ctap_client_pin, test_truncated_parameters_are_invalid_cbor)
{
	struct security_key_ctap_client_pin request;
	/* In the map, in the COSE key, in a coordinate, and the last byte. */
	static const size_t sizes[] = {1U, 8U, 40U, sizeof(client_pin_vector_request) - 1U};

	for (size_t index = 0U; index < ARRAY_SIZE(sizes); index++) {
		zassert_equal(security_key_ctap_decode_client_pin(client_pin_vector_request,
								  sizes[index], &request),
			      SECURITY_KEY_CTAP_STATUS_INVALID_CBOR, "size %zu", sizes[index]);
	}
}

ZTEST(security_key_ctap_client_pin, test_key_agreement_needs_its_members)
{
	struct security_key_ctap_client_pin request;
	struct test_cose_variant variant = test_valid_cose_variant();

	zassert_equal(test_decode_key_agreement(&variant, &request), SECURITY_KEY_CTAP_STATUS_OK);

	variant.key_type = false;
	zassert_equal(test_decode_key_agreement(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);

	variant = test_valid_cose_variant();
	variant.curve = false;
	zassert_equal(test_decode_key_agreement(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);

	variant = test_valid_cose_variant();
	variant.x_size = 0U;
	zassert_equal(test_decode_key_agreement(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);

	variant = test_valid_cose_variant();
	variant.y_size = 0U;
	zassert_equal(test_decode_key_agreement(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
}

ZTEST(security_key_ctap_client_pin, test_key_agreement_of_another_key_is_refused)
{
	struct security_key_ctap_client_pin request;
	struct test_cose_variant variant = test_valid_cose_variant();

	variant.key_type_value = TEST_COSE_KEY_TYPE_OKP;
	zassert_equal(test_decode_key_agreement(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	variant = test_valid_cose_variant();
	variant.curve_value = TEST_COSE_CURVE_P384;
	zassert_equal(test_decode_key_agreement(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	variant = test_valid_cose_variant();
	variant.x_size = SECURITY_KEY_CTAP_COORDINATE_SIZE - 1U;
	zassert_equal(test_decode_key_agreement(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	variant = test_valid_cose_variant();
	variant.y_size = SECURITY_KEY_CTAP_COORDINATE_SIZE + 1U;
	zassert_equal(test_decode_key_agreement(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);
}

ZTEST(security_key_ctap_client_pin, test_key_agreement_algorithm_is_not_checked)
{
	struct security_key_ctap_client_pin request;
	struct test_cose_variant variant = test_valid_cose_variant();

	variant.algorithm = true;

	zassert_equal(test_decode_key_agreement(&variant, &request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(request.key_agreement[0], SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED);
	zassert_equal(request.key_agreement[1], 0x11U);
	zassert_equal(request.key_agreement[1U + SECURITY_KEY_CTAP_COORDINATE_SIZE], 0x11U);
}

ZTEST(security_key_ctap_client_pin, test_each_parameter_checks_its_type)
{
	static const struct {
		uint32_t key;
		enum test_value value;
	} cases[] = {
		{TEST_KEY_PROTOCOL, TEST_VALUE_TEXT},
		{TEST_KEY_SUBCOMMAND, TEST_VALUE_NEGATIVE},
		{TEST_KEY_KEY_AGREEMENT, TEST_VALUE_ARRAY},
		{TEST_KEY_PARAMETER, TEST_VALUE_TEXT},
		{TEST_KEY_NEW_PIN_ENCRYPTED, TEST_VALUE_TEXT},
		{TEST_KEY_PIN_HASH_ENCRYPTED, TEST_VALUE_NEGATIVE},
		{TEST_KEY_PERMISSIONS, TEST_VALUE_NEGATIVE},
		{TEST_KEY_RELYING_PARTY_ID, TEST_VALUE_BYTES},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(test_decode_parameter(cases[index].key, cases[index].value),
			      SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE, "key %u",
			      cases[index].key);
	}
}

ZTEST(security_key_ctap_client_pin, test_each_cose_member_checks_its_type)
{
	static const struct {
		int64_t label;
		enum test_value value;
	} cases[] = {
		{SECURITY_KEY_CTAP_COSE_KEY_TYPE, TEST_VALUE_TEXT},
		{SECURITY_KEY_CTAP_COSE_CURVE, TEST_VALUE_BYTES},
		{SECURITY_KEY_CTAP_COSE_X, TEST_VALUE_TEXT},
		{SECURITY_KEY_CTAP_COSE_Y, TEST_VALUE_NEGATIVE},
	};
	/* {2: 2, 3: {"kty": 2}}: a text label. */
	static const uint8_t text_label[] = {0xa2,
					     TEST_KEY_SUBCOMMAND,
					     SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT,
					     TEST_KEY_KEY_AGREEMENT,
					     0xa1,
					     0x63,
					     'k',
					     't',
					     'y',
					     0x02};
	struct security_key_ctap_client_pin request;

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(test_decode_cose_member(cases[index].label, cases[index].value),
			      SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE, "label %lld",
			      (long long)cases[index].label);
	}
	zassert_equal(security_key_ctap_decode_client_pin(text_label, sizeof(text_label), &request),
		      SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_client_pin, test_key_agreement_result_is_a_cose_key_of_ecdh)
{
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_key_agreement_result(test_public_key, test_buffer,
								sizeof(test_buffer), &length));
	zassert_equal(length, sizeof(client_pin_vector_key_agreement_result), "length %zu", length);
	zassert_mem_equal(test_buffer, client_pin_vector_key_agreement_result, length);
	zassert_equal(security_key_ctap_write_key_agreement_result(
			      test_public_key, test_buffer,
			      sizeof(client_pin_vector_key_agreement_result) - 1U, &length),
		      -ENOMEM);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_client_pin, test_retries_result_holds_the_power_cycle_state)
{
	static const uint8_t power_cycle_needed[] = {0xa2, 0x03, 0x05, 0x04, 0xf5};
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_pin_retries_result(8U, false, test_buffer,
							      sizeof(test_buffer), &length));
	zassert_equal(length, sizeof(client_pin_vector_retries_result), "length %zu", length);
	zassert_mem_equal(test_buffer, client_pin_vector_retries_result, length);

	zassert_ok(security_key_ctap_write_pin_retries_result(5U, true, test_buffer,
							      sizeof(test_buffer), &length));
	zassert_equal(length, sizeof(power_cycle_needed), "length %zu", length);
	zassert_mem_equal(test_buffer, power_cycle_needed, length);

	zassert_equal(security_key_ctap_write_pin_retries_result(
			      8U, false, test_buffer, sizeof(client_pin_vector_retries_result) - 1U,
			      &length),
		      -ENOMEM);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_client_pin, test_token_result_holds_the_encrypted_token)
{
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_pin_token_result(
		test_encrypted_token, sizeof(test_encrypted_token), test_buffer,
		sizeof(test_buffer), &length));
	zassert_equal(length, sizeof(client_pin_vector_token_result), "length %zu", length);
	zassert_mem_equal(test_buffer, client_pin_vector_token_result, length);
	zassert_equal(security_key_ctap_write_pin_token_result(
			      test_encrypted_token, sizeof(test_encrypted_token), test_buffer,
			      sizeof(client_pin_vector_token_result) - 1U, &length),
		      -ENOMEM);
}
