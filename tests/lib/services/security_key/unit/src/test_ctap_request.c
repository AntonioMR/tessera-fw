/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: the parameters of authenticatorMakeCredential,
 * authenticatorGetAssertion and authenticatorConfig. The complete requests were written by cbor2
 * (Python) with canonical=True; the variants are written with the CBOR writer of the service.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "security_key_cbor.h"
#include "security_key_ctap.h"
#include "security_key_ctap_request.h"

/*
 * {1: bytes 0..31, 2: {"id": "example.com", "name": "Example"},
 *  3: {"id": h'010203', "name": "user", "displayName": "User"},
 *  4: [{"alg": -257, "type": "public-key"}, {"alg": -7, "type": "public-key"}],
 *  5: [{"id": 34 x 0xaa, "type": "public-key", "transports": ["usb"]}, {"id": h'bb', "type":
 * "other"}], 6: {"credProtect": 2}, 7: {"rk": false, "up": true, "plat": true}, 8: h'', 9: 2, 99:
 * "unknown"}
 */
static const uint8_t test_make_credential[] = {
	0xaa, 0x01, 0x58, 0x20, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
	0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
	0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x02, 0xa2, 0x62, 0x69, 0x64, 0x6b, 0x65, 0x78, 0x61,
	0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x64, 0x6e, 0x61, 0x6d, 0x65, 0x67, 0x45,
	0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0xa3, 0x62, 0x69, 0x64, 0x43, 0x01, 0x02, 0x03,
	0x64, 0x6e, 0x61, 0x6d, 0x65, 0x64, 0x75, 0x73, 0x65, 0x72, 0x6b, 0x64, 0x69, 0x73, 0x70,
	0x6c, 0x61, 0x79, 0x4e, 0x61, 0x6d, 0x65, 0x64, 0x55, 0x73, 0x65, 0x72, 0x04, 0x82, 0xa2,
	0x63, 0x61, 0x6c, 0x67, 0x39, 0x01, 0x00, 0x64, 0x74, 0x79, 0x70, 0x65, 0x6a, 0x70, 0x75,
	0x62, 0x6c, 0x69, 0x63, 0x2d, 0x6b, 0x65, 0x79, 0xa2, 0x63, 0x61, 0x6c, 0x67, 0x26, 0x64,
	0x74, 0x79, 0x70, 0x65, 0x6a, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x2d, 0x6b, 0x65, 0x79,
	0x05, 0x82, 0xa3, 0x62, 0x69, 0x64, 0x58, 0x22, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
	0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
	0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x64, 0x74, 0x79,
	0x70, 0x65, 0x6a, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x2d, 0x6b, 0x65, 0x79, 0x6a, 0x74,
	0x72, 0x61, 0x6e, 0x73, 0x70, 0x6f, 0x72, 0x74, 0x73, 0x81, 0x63, 0x75, 0x73, 0x62, 0xa2,
	0x62, 0x69, 0x64, 0x41, 0xbb, 0x64, 0x74, 0x79, 0x70, 0x65, 0x65, 0x6f, 0x74, 0x68, 0x65,
	0x72, 0x06, 0xa1, 0x6b, 0x63, 0x72, 0x65, 0x64, 0x50, 0x72, 0x6f, 0x74, 0x65, 0x63, 0x74,
	0x02, 0x07, 0xa3, 0x62, 0x72, 0x6b, 0xf4, 0x62, 0x75, 0x70, 0xf5, 0x64, 0x70, 0x6c, 0x61,
	0x74, 0xf5, 0x08, 0x40, 0x09, 0x02, 0x18, 0x63, 0x67, 0x75, 0x6e, 0x6b, 0x6e, 0x6f, 0x77,
	0x6e,
};

/*
 * {1: "example.com", 2: bytes 32..63,
 *  3: [{"id": 34 x 0xcc, "type": "public-key"}, {"id": 10 x 0xdd, "type": "public-key"}],
 *  5: {"up": false, "uv": false}}
 */
static const uint8_t test_get_assertion[] = {
	0xa4, 0x01, 0x6b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x02,
	0x58, 0x20, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
	0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b,
	0x3c, 0x3d, 0x3e, 0x3f, 0x03, 0x82, 0xa2, 0x62, 0x69, 0x64, 0x58, 0x22, 0xcc, 0xcc, 0xcc,
	0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
	0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
	0xcc, 0x64, 0x74, 0x79, 0x70, 0x65, 0x6a, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x2d, 0x6b,
	0x65, 0x79, 0xa2, 0x62, 0x69, 0x64, 0x4a, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
	0xdd, 0xdd, 0x64, 0x74, 0x79, 0x70, 0x65, 0x6a, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x2d,
	0x6b, 0x65, 0x79, 0x05, 0xa2, 0x62, 0x75, 0x70, 0xf4, 0x62, 0x75, 0x76, 0xf4,
};

/* {1: 2, 2: {1: 8}, 3: 2, 4: 16 x 0x11, 99: "x"}: authenticatorConfig. */
static const uint8_t test_config[] = {
	0xa5, 0x01, 0x02, 0x02, 0xa1, 0x01, 0x08, 0x03, 0x02, 0x04, 0x50,
	0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
	0x11, 0x11, 0x11, 0x11, 0x11, 0x18, 0x63, 0x61, 0x78,
};

/* Members of a MakeCredential request written by test_write_make_credential(). */
struct test_make_credential_variant {
	/* Size of the client data hash. */
	size_t client_data_hash_size;
	/* Write the rp map. */
	bool relying_party;
	/* Write "id" in the rp map. */
	bool relying_party_id;
	/* Write "id" of the rp map as bytes instead of text. */
	bool relying_party_id_as_bytes;
	/* Size of the user handle. */
	size_t user_id_size;
	/* Write pubKeyCredParams. */
	bool parameters;
	/* Write "alg" in the parameters entry. */
	bool parameters_algorithm;
	/* Algorithm of the parameters entry. */
	int64_t algorithm;
	/* Credential descriptors in the exclude list. */
	size_t exclude_count;
	/* Write "id" in the descriptors. */
	bool exclude_id;
	/* Write the "up" option as a number. */
	bool option_as_number;
	/* Write the extensions as an array. */
	bool extensions_as_array;
	/* Write enterpriseAttestation. */
	bool enterprise_attestation;
};

/* Buffer of the variants. */
static uint8_t test_variant[1024];

/**
 * @brief The variant of a valid request: every required member, ES256, no exclude list.
 *
 * @return The variant.
 */
static struct test_make_credential_variant test_valid_variant(void)
{
	const struct test_make_credential_variant variant = {
		.client_data_hash_size = SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE,
		.relying_party = true,
		.relying_party_id = true,
		.user_id_size = 8U,
		.parameters = true,
		.parameters_algorithm = true,
		.algorithm = SECURITY_KEY_CTAP_ALGORITHM_ES256,
		.exclude_id = true,
	};

	return variant;
}

/**
 * @brief Write a MakeCredential request, and decode it.
 *
 * @param variant What to write.
 * @param[out] request Decoded parameters.
 *
 * @return Status of the decoder.
 */
static enum security_key_ctap_status
test_decode_variant(const struct test_make_credential_variant *variant,
		    struct security_key_ctap_make_credential *request)
{
	static const uint8_t filler[80] = {0x5a};
	struct security_key_cbor_writer writer;
	/* clientDataHash, user, extensions and options, then the optional members. */
	const size_t count = 4U + (variant->relying_party ? 1U : 0U) +
			     (variant->parameters ? 1U : 0U) +
			     ((variant->exclude_count != 0U) ? 1U : 0U) +
			     (variant->enterprise_attestation ? 1U : 0U);
	size_t length = 0U;

	security_key_cbor_writer_init(&writer, test_variant, sizeof(test_variant));
	security_key_cbor_start_map(&writer, count);
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_bytes(&writer, filler, variant->client_data_hash_size);
	if (variant->relying_party) {
		security_key_cbor_put_unsigned(&writer, 2U);
		security_key_cbor_start_map(&writer, variant->relying_party_id ? 1U : 0U);
		if (variant->relying_party_id) {
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
			if (variant->relying_party_id_as_bytes) {
				security_key_cbor_put_bytes(&writer, filler, 4U);
			} else {
				SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "example.com");
			}
		}
	}
	security_key_cbor_put_unsigned(&writer, 3U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_bytes(&writer, filler, variant->user_id_size);
	if (variant->parameters) {
		security_key_cbor_put_unsigned(&writer, 4U);
		security_key_cbor_start_array(&writer, 1U);
		security_key_cbor_start_map(&writer, variant->parameters_algorithm ? 2U : 1U);
		if (variant->parameters_algorithm) {
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "alg");
			security_key_cbor_put_integer(&writer, variant->algorithm);
		}
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
	}
	if (variant->exclude_count != 0U) {
		security_key_cbor_put_unsigned(&writer, 5U);
		security_key_cbor_start_array(&writer, variant->exclude_count);
		for (size_t index = 0U; index < variant->exclude_count; index++) {
			security_key_cbor_start_map(&writer, variant->exclude_id ? 2U : 1U);
			if (variant->exclude_id) {
				SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
				security_key_cbor_put_bytes(&writer, filler, 16U);
			}
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
		}
	}
	security_key_cbor_put_unsigned(&writer, 6U);
	if (variant->extensions_as_array) {
		security_key_cbor_start_array(&writer, 0U);
	} else {
		security_key_cbor_start_map(&writer, 0U);
	}
	security_key_cbor_put_unsigned(&writer, 7U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "up");
	if (variant->option_as_number) {
		security_key_cbor_put_unsigned(&writer, 1U);
	} else {
		security_key_cbor_put_bool(&writer, true);
	}
	if (variant->enterprise_attestation) {
		security_key_cbor_put_unsigned(&writer, 10U);
		security_key_cbor_put_unsigned(&writer, 1U);
	}
	zassert_ok(security_key_cbor_finish(&writer, &length));

	return security_key_ctap_decode_make_credential(test_variant, length, request);
}

/**
 * @brief Check that decoded bytes are a text.
 *
 * @param bytes Decoded bytes.
 * @param text Expected text.
 */
static void test_assert_text(const struct security_key_ctap_bytes *bytes, const char *text)
{
	zassert_not_null(bytes->data);
	zassert_equal(bytes->size, strlen(text), "size %zu", bytes->size);
	zassert_mem_equal(bytes->data, text, bytes->size);
}

ZTEST_SUITE(security_key_ctap_request, NULL, NULL, NULL, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_ctap_request, test_make_credential_parameters_are_decoded)
{
	static const uint8_t user_id[] = {0x01, 0x02, 0x03};
	struct security_key_ctap_make_credential request;

	zassert_equal(security_key_ctap_decode_make_credential(
			      test_make_credential, sizeof(test_make_credential), &request),
		      SECURITY_KEY_CTAP_STATUS_OK);

	zassert_equal_ptr(request.client_data_hash, &test_make_credential[4]);
	test_assert_text(&request.relying_party_id, "example.com");
	zassert_equal(request.user.id.size, sizeof(user_id));
	zassert_mem_equal(request.user.id.data, user_id, sizeof(user_id));
	zassert_true(request.credential_parameters_present);
	zassert_true(request.es256, "ES256 is the second entry");
	/* The descriptor of type "other" is skipped. */
	zassert_equal(request.exclude_list.count, 1U);
	zassert_equal(request.exclude_list.ids[0].size, 34U);
	zassert_equal(request.exclude_list.ids[0].data[0], 0xaa);
	/* The extensions map as it is: {"credProtect": 2}. */
	zassert_equal(request.extensions.size, 14U);
	zassert_equal(request.extensions.data[0], 0xa1);
	zassert_true(request.options.resident_key.present);
	zassert_false(request.options.resident_key.value);
	zassert_true(request.options.user_presence.present);
	zassert_true(request.options.user_presence.value);
	zassert_false(request.options.user_verification.present, "plat is not uv");
	zassert_true(request.pin_auth.parameter_present);
	zassert_equal(request.pin_auth.parameter.size, 0U);
	zassert_true(request.pin_auth.protocol_present);
	zassert_equal(request.pin_auth.protocol, 2U);
	zassert_false(request.enterprise_attestation);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_request, test_get_assertion_parameters_are_decoded)
{
	struct security_key_ctap_get_assertion request;

	zassert_equal(security_key_ctap_decode_get_assertion(test_get_assertion,
							     sizeof(test_get_assertion), &request),
		      SECURITY_KEY_CTAP_STATUS_OK);

	test_assert_text(&request.relying_party_id, "example.com");
	zassert_equal_ptr(request.client_data_hash, &test_get_assertion[17]);
	zassert_equal(request.allow_list.count, 2U);
	zassert_equal(request.allow_list.ids[0].size, 34U);
	zassert_equal(request.allow_list.ids[1].size, 10U);
	zassert_equal(request.allow_list.ids[1].data[0], 0xdd);
	zassert_true(request.options.user_presence.present);
	zassert_false(request.options.user_presence.value);
	zassert_true(request.options.user_verification.present);
	zassert_false(request.options.resident_key.present);
	zassert_is_null(request.extensions.data);
	zassert_false(request.pin_auth.parameter_present);
}

ZTEST(security_key_ctap_request, test_indefinite_lengths_are_accepted)
{
	/* {_ 1: "a", 2: bytes 0..31} with an indefinite-length map. */
	uint8_t parameters[4 + 3 + SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE + 1] = {
		0xbf, 0x01, 0x61, 'a', 0x02, 0x58, 0x20};
	struct security_key_ctap_get_assertion request;

	parameters[sizeof(parameters) - 1U] = 0xff;

	zassert_equal(
		security_key_ctap_decode_get_assertion(parameters, sizeof(parameters), &request),
		SECURITY_KEY_CTAP_STATUS_OK);
	test_assert_text(&request.relying_party_id, "a");
}

ZTEST(security_key_ctap_request, test_parameters_that_are_not_a_map_are_refused)
{
	static const uint8_t array[] = {0x81, 0x01};
	static const uint8_t negative_key[] = {0xa1, 0x20, 0x01};
	struct security_key_ctap_make_credential request;

	zassert_equal(security_key_ctap_decode_make_credential(NULL, 0U, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	zassert_equal(security_key_ctap_decode_make_credential(array, sizeof(array), &request),
		      SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE);
	zassert_equal(security_key_ctap_decode_make_credential(negative_key, sizeof(negative_key),
							       &request),
		      SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE);
}

ZTEST(security_key_ctap_request, test_truncated_parameters_are_invalid_cbor)
{
	struct security_key_ctap_make_credential request;
	static const size_t sizes[] = {1U, 20U, 100U, sizeof(test_make_credential) - 1U};

	for (size_t index = 0U; index < ARRAY_SIZE(sizes); index++) {
		zassert_equal(security_key_ctap_decode_make_credential(test_make_credential,
								       sizes[index], &request),
			      SECURITY_KEY_CTAP_STATUS_INVALID_CBOR, "size %zu", sizes[index]);
	}
}

ZTEST(security_key_ctap_request, test_valid_variant_is_decoded)
{
	const struct test_make_credential_variant variant = test_valid_variant();
	struct security_key_ctap_make_credential request;

	zassert_equal(test_decode_variant(&variant, &request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(request.es256);
	zassert_equal(request.exclude_list.count, 0U);
	zassert_not_null(request.extensions.data);
}

ZTEST(security_key_ctap_request, test_missing_required_parameters_are_refused)
{
	struct security_key_ctap_make_credential request;
	struct test_make_credential_variant variant;

	variant = test_valid_variant();
	variant.relying_party = false;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER, "no rp");

	variant = test_valid_variant();
	variant.relying_party_id = false;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER, "no rp.id");

	variant = test_valid_variant();
	variant.parameters = false;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER, "no pubKeyCredParams");

	variant = test_valid_variant();
	variant.parameters_algorithm = false;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER, "no alg");

	variant = test_valid_variant();
	variant.exclude_count = 1U;
	variant.exclude_id = false;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER, "descriptor without id");
}

ZTEST(security_key_ctap_request, test_members_of_the_wrong_type_are_refused)
{
	struct security_key_ctap_make_credential request;
	struct test_make_credential_variant variant;

	variant = test_valid_variant();
	variant.relying_party_id_as_bytes = true;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE, "rp.id as bytes");

	variant = test_valid_variant();
	variant.option_as_number = true;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE, "option as a number");

	variant = test_valid_variant();
	variant.extensions_as_array = true;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE, "extensions as an array");
}

ZTEST(security_key_ctap_request, test_lengths_out_of_range_are_refused)
{
	struct security_key_ctap_make_credential request;
	struct test_make_credential_variant variant;

	variant = test_valid_variant();
	variant.client_data_hash_size = SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE - 1U;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH);

	variant = test_valid_variant();
	variant.user_id_size = SECURITY_KEY_CTAP_USER_ID_SIZE_MAX;
	zassert_equal(test_decode_variant(&variant, &request), SECURITY_KEY_CTAP_STATUS_OK);
	variant.user_id_size = SECURITY_KEY_CTAP_USER_ID_SIZE_MAX + 1U;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH);
}

ZTEST(security_key_ctap_request, test_other_algorithms_are_not_es256)
{
	struct security_key_ctap_make_credential request;
	struct test_make_credential_variant variant = test_valid_variant();

	/* RS256. */
	variant.algorithm = -257;

	zassert_equal(test_decode_variant(&variant, &request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(request.credential_parameters_present);
	zassert_false(request.es256);
}

ZTEST(security_key_ctap_request, test_credential_list_is_limited)
{
	struct security_key_ctap_make_credential request;
	struct test_make_credential_variant variant = test_valid_variant();

	variant.exclude_count = SECURITY_KEY_CTAP_CREDENTIAL_LIST_MAX;
	zassert_equal(test_decode_variant(&variant, &request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(request.exclude_list.count, SECURITY_KEY_CTAP_CREDENTIAL_LIST_MAX);

	variant.exclude_count = SECURITY_KEY_CTAP_CREDENTIAL_LIST_MAX + 1U;
	zassert_equal(test_decode_variant(&variant, &request),
		      SECURITY_KEY_CTAP_STATUS_LIMIT_EXCEEDED);
}

ZTEST(security_key_ctap_request, test_each_parameter_checks_its_type)
{
	static const struct {
		uint8_t bytes[12];
		size_t size;
		bool get_assertion;
		enum security_key_ctap_status status;
	} cases[] = {
		/* {2: 1}: rp is not a map. */
		{{0xa1, 0x02, 0x01}, 3, false, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		/* {4: {}}: pubKeyCredParams is not an array. */
		{{0xa1, 0x04, 0xa0}, 3, false, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		/* {5: {}}: excludeList is not an array. */
		{{0xa1, 0x05, 0xa0}, 3, false, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		/* {4: [{"type": 1}]}: type is not a text. */
		{{0xa1, 0x04, 0x81, 0xa1, 0x64, 't', 'y', 'p', 'e', 0x01},
		 10,
		 false,
		 SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		/* {4: [{"alg": "x"}]}: alg is not an integer. */
		{{0xa1, 0x04, 0x81, 0xa1, 0x63, 'a', 'l', 'g', 0x61, 'x'},
		 10,
		 false,
		 SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		/* {9: "x"}: pinUvAuthProtocol is not an integer. */
		{{0xa1, 0x09, 0x61, 'x'}, 4, false, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		/* {6: a map of one entry, cut}: extensions truncated. */
		{{0xa1, 0x06, 0xa1}, 3, false, SECURITY_KEY_CTAP_STATUS_INVALID_CBOR},
		/* {1: 1}: rpId is not a text. */
		{{0xa1, 0x01, 0x01}, 3, true, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		/* {1: a text of one byte, cut}: truncated. */
		{{0xa1, 0x01, 0x61}, 3, true, SECURITY_KEY_CTAP_STATUS_INVALID_CBOR},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		enum security_key_ctap_status status;

		if (cases[index].get_assertion) {
			struct security_key_ctap_get_assertion request;

			status = security_key_ctap_decode_get_assertion(
				cases[index].bytes, cases[index].size, &request);
		} else {
			struct security_key_ctap_make_credential request;

			status = security_key_ctap_decode_make_credential(
				cases[index].bytes, cases[index].size, &request);
		}
		zassert_equal(status, cases[index].status, "case %zu: status 0x%02x", index,
			      status);
	}
}

ZTEST(security_key_ctap_request, test_get_assertion_keeps_extensions_and_pin_auth)
{
	static const uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE] = {0};
	static const uint8_t pin_auth[] = {0x01, 0x02};
	struct security_key_ctap_get_assertion request;
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	security_key_cbor_writer_init(&writer, test_variant, sizeof(test_variant));
	security_key_cbor_start_map(&writer, 5U);
	security_key_cbor_put_unsigned(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "a");
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_put_bytes(&writer, hash, sizeof(hash));
	security_key_cbor_put_unsigned(&writer, 4U);
	security_key_cbor_start_map(&writer, 0U);
	security_key_cbor_put_unsigned(&writer, 6U);
	security_key_cbor_put_bytes(&writer, pin_auth, sizeof(pin_auth));
	security_key_cbor_put_unsigned(&writer, 7U);
	security_key_cbor_put_unsigned(&writer, 1U);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	zassert_equal(security_key_ctap_decode_get_assertion(test_variant, length, &request),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(request.extensions.size, 1U);
	zassert_true(request.pin_auth.parameter_present);
	zassert_equal(request.pin_auth.parameter.size, sizeof(pin_auth));
	zassert_true(request.pin_auth.protocol_present);
	zassert_equal(request.pin_auth.protocol, 1U);
	zassert_equal(request.allow_list.count, 0U);
}

ZTEST(security_key_ctap_request, test_enterprise_attestation_is_noted)
{
	struct security_key_ctap_make_credential request;
	struct test_make_credential_variant variant = test_valid_variant();

	variant.enterprise_attestation = true;

	zassert_equal(test_decode_variant(&variant, &request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(request.enterprise_attestation);
}

ZTEST(security_key_ctap_request, test_get_assertion_needs_its_relying_party_and_hash)
{
	/* {1: "a"}, and {2: 32 zero bytes}. */
	static const uint8_t relying_party_only[] = {0xa1, 0x01, 0x61, 'a'};
	static const uint8_t hash_only[4 + SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE] = {0xa1, 0x02,
										       0x58, 0x20};
	struct security_key_ctap_get_assertion request;

	zassert_equal(security_key_ctap_decode_get_assertion(relying_party_only,
							     sizeof(relying_party_only), &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	zassert_equal(
		security_key_ctap_decode_get_assertion(hash_only, sizeof(hash_only), &request),
		SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_request, test_config_parameters_are_decoded)
{
	struct security_key_ctap_config request;

	zassert_equal(security_key_ctap_decode_config(test_config, sizeof(test_config), &request),
		      SECURITY_KEY_CTAP_STATUS_OK);

	zassert_true(request.subcommand_present);
	zassert_equal(request.subcommand, SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV);
	/* subCommandParams as they are: {1: 8}. */
	zassert_equal(request.subcommand_parameters.size, 3U);
	zassert_mem_equal(request.subcommand_parameters.data, &test_config[4], 3U);
	zassert_true(request.pin_auth.protocol_present);
	zassert_equal(request.pin_auth.protocol, 2U);
	zassert_true(request.pin_auth.parameter_present);
	zassert_equal(request.pin_auth.parameter.size, 16U);
}

ZTEST(security_key_ctap_request, test_config_needs_a_subcommand)
{
	static const uint8_t protocol_only[] = {0xa1, 0x03, 0x02};
	static const uint8_t subcommand_only[] = {0xa1, 0x01, 0x02};
	struct security_key_ctap_config request;

	zassert_equal(security_key_ctap_decode_config(NULL, 0U, &request),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	zassert_equal(
		security_key_ctap_decode_config(protocol_only, sizeof(protocol_only), &request),
		SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	zassert_equal(
		security_key_ctap_decode_config(subcommand_only, sizeof(subcommand_only), &request),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_is_null(request.subcommand_parameters.data);
	zassert_false(request.pin_auth.parameter_present);
	zassert_false(request.pin_auth.protocol_present);
}

ZTEST(security_key_ctap_request, test_config_parameters_check_their_type)
{
	static const struct {
		uint8_t bytes[4];
		size_t size;
		enum security_key_ctap_status status;
	} cases[] = {
		/* subCommand as a text, subCommandParams as an array, the protocol as a text,
		 * pinUvAuthParam as a number, then truncated parameters.
		 */
		{{0xa1, 0x01, 0x61, 'a'}, 4U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		{{0xa1, 0x02, 0x80}, 3U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		{{0xa1, 0x03, 0x61, 'a'}, 4U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		{{0xa1, 0x04, 0x01}, 3U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		{{0xa1, 0x02, 0xa1}, 3U, SECURITY_KEY_CTAP_STATUS_INVALID_CBOR},
		{{0xa1, 0x02}, 2U, SECURITY_KEY_CTAP_STATUS_INVALID_CBOR},
	};
	struct security_key_ctap_config request;

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(security_key_ctap_decode_config(cases[index].bytes, cases[index].size,
							      &request),
			      cases[index].status, "case %zu", index);
	}
}
