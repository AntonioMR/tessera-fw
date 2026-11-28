/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: the inputs and outputs of the extensions credProtect
 * and hmac-secret, and the credProtect level of a credential ID. The complete vectors were
 * written by cbor2 (Python) with canonical=True (management_vectors.h); the variants are written
 * with the CBOR writer of the service.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "management_vectors.h"
#include "security_key_cbor.h"
#include "security_key_credential.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"

/* hmac-secret members written by test_hmac_secret_variant(). */
struct test_hmac_secret_variant {
	/* Write keyAgreement. */
	bool key_agreement;
	/* Size of saltEnc, 0 to leave it out. */
	size_t salt_encrypted_size;
	/* Size of saltAuth, 0 to leave it out. */
	size_t salt_authentication_size;
	/* Write the hmac-secret input as a number instead of a map. */
	bool as_number;
};

/* Buffer of the variants and of the outputs. */
static uint8_t test_buffer[256];

/**
 * @brief Write a GetAssertion extensions map with an hmac-secret input, and decode it.
 *
 * @param variant What to write.
 * @param[out] input Decoded input.
 *
 * @return Status of the decoder.
 */
static enum security_key_ctap_status
test_hmac_secret_variant(const struct test_hmac_secret_variant *variant,
			 struct security_key_ctap_hmac_secret_input *input)
{
	static const uint8_t bytes[100] = {0x33};
	struct security_key_cbor_writer writer;
	struct security_key_ctap_bytes extensions = {0};
	size_t length = 0U;

	security_key_cbor_writer_init(&writer, test_buffer, sizeof(test_buffer));
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "hmac-secret");
	if (variant->as_number) {
		security_key_cbor_put_unsigned(&writer, 1U);
	} else {
		security_key_cbor_start_map(
			&writer, (variant->key_agreement ? 1U : 0U) +
					 ((variant->salt_encrypted_size != 0U) ? 1U : 0U) +
					 ((variant->salt_authentication_size != 0U) ? 1U : 0U));
		if (variant->key_agreement) {
			security_key_cbor_put_unsigned(&writer, 1U);
			security_key_cbor_start_map(&writer, 4U);
			security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE);
			security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE_EC2);
			security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE);
			security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE_P256);
			security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_X);
			security_key_cbor_put_bytes(&writer, bytes,
						    SECURITY_KEY_CTAP_COORDINATE_SIZE);
			security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_Y);
			security_key_cbor_put_bytes(&writer, bytes,
						    SECURITY_KEY_CTAP_COORDINATE_SIZE);
		}
		if (variant->salt_encrypted_size != 0U) {
			security_key_cbor_put_unsigned(&writer, 2U);
			security_key_cbor_put_bytes(&writer, bytes, variant->salt_encrypted_size);
		}
		if (variant->salt_authentication_size != 0U) {
			security_key_cbor_put_unsigned(&writer, 3U);
			security_key_cbor_put_bytes(&writer, bytes,
						    variant->salt_authentication_size);
		}
	}
	zassert_ok(security_key_cbor_finish(&writer, &length));

	extensions.data = test_buffer;
	extensions.size = length;

	return security_key_ctap_decode_get_assertion_extensions(&extensions, input);
}

ZTEST_SUITE(security_key_extensions, NULL, NULL, NULL, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_extensions, test_make_credential_inputs_are_decoded)
{
	const struct security_key_ctap_bytes extensions = {
		.data = management_vector_make_credential_extension_inputs,
		.size = sizeof(management_vector_make_credential_extension_inputs),
	};
	const struct security_key_ctap_bytes absent = {0};
	struct security_key_ctap_make_credential_extensions inputs;

	zassert_equal(security_key_ctap_decode_make_credential_extensions(&extensions, &inputs),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(inputs.cred_protect, SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL_WITH_ID_LIST);
	zassert_true(inputs.hmac_secret);

	zassert_equal(security_key_ctap_decode_make_credential_extensions(&absent, &inputs),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(inputs.cred_protect, 0U);
	zassert_false(inputs.hmac_secret);
}

ZTEST(security_key_extensions, test_make_credential_inputs_check_their_values)
{
	static const struct {
		uint8_t bytes[16];
		size_t size;
		enum security_key_ctap_status status;
		uint32_t cred_protect;
	} cases[] = {
		/* {"credProtect": 0}, {"credProtect": 4}: ignored. */
		{{0xa1, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o', 't', 'e', 'c', 't', 0x00},
		 14U,
		 SECURITY_KEY_CTAP_STATUS_OK,
		 0U},
		{{0xa1, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o', 't', 'e', 'c', 't', 0x04},
		 14U,
		 SECURITY_KEY_CTAP_STATUS_OK,
		 0U},
		{{0xa1, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o', 't', 'e', 'c', 't', 0x03},
		 14U,
		 SECURITY_KEY_CTAP_STATUS_OK,
		 SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED},
		/* {"credProtect": "a"}, {"hmac-secret": 1}. */
		{{0xa1, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o', 't', 'e', 'c', 't', 0x61, 'a'},
		 15U,
		 SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE,
		 0U},
		{{0xa1, 0x6b, 'h', 'm', 'a', 'c', '-', 's', 'e', 'c', 'r', 'e', 't', 0x01},
		 14U,
		 SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE,
		 0U},
	};
	struct security_key_ctap_make_credential_extensions inputs;

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		const struct security_key_ctap_bytes extensions = {.data = cases[index].bytes,
								   .size = cases[index].size};

		zassert_equal(
			security_key_ctap_decode_make_credential_extensions(&extensions, &inputs),
			cases[index].status, "case %zu", index);
		if (cases[index].status == SECURITY_KEY_CTAP_STATUS_OK) {
			zassert_equal(inputs.cred_protect, cases[index].cred_protect, "case %zu",
				      index);
		}
	}
}

/** @verifies FR-14 */
ZTEST(security_key_extensions, test_hmac_secret_input_is_decoded_and_copied)
{
	const struct security_key_ctap_bytes extensions = {
		.data = management_vector_get_assertion_extension_inputs,
		.size = sizeof(management_vector_get_assertion_extension_inputs),
	};
	const struct security_key_ctap_bytes absent = {0};
	struct security_key_ctap_hmac_secret_input input;

	zassert_equal(security_key_ctap_decode_get_assertion_extensions(&extensions, &input),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(input.present);
	zassert_equal(input.key_agreement[0], SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED);
	zassert_equal(input.key_agreement[1], 0x01U);
	zassert_equal(input.key_agreement[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE - 1U], 0x40U);
	zassert_equal(input.salt_encrypted_size, 48U);
	zassert_equal(input.salt_encrypted[47], 0x31U);
	zassert_equal(input.salt_authentication_size, 32U);
	zassert_equal(input.salt_authentication[0], 0x32U);
	zassert_true(input.protocol_present);
	zassert_equal(input.protocol, SECURITY_KEY_CTAP_PIN_PROTOCOL_TWO);

	zassert_equal(security_key_ctap_decode_get_assertion_extensions(&absent, &input),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_false(input.present);
}

ZTEST(security_key_extensions, test_hmac_secret_input_needs_its_members)
{
	static const struct {
		struct test_hmac_secret_variant variant;
		enum security_key_ctap_status status;
	} cases[] = {
		{{.key_agreement = true,
		  .salt_encrypted_size = 48U,
		  .salt_authentication_size = 32U},
		 SECURITY_KEY_CTAP_STATUS_OK},
		{{.salt_encrypted_size = 48U, .salt_authentication_size = 32U},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.key_agreement = true, .salt_authentication_size = 32U},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.key_agreement = true, .salt_encrypted_size = 48U},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.key_agreement = true,
		  .salt_encrypted_size = 81U,
		  .salt_authentication_size = 32U},
		 SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER},
		{{.key_agreement = true,
		  .salt_encrypted_size = 80U,
		  .salt_authentication_size = 33U},
		 SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER},
		{{.as_number = true}, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
	};
	struct security_key_ctap_hmac_secret_input input;

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(test_hmac_secret_variant(&cases[index].variant, &input),
			      cases[index].status, "case %zu", index);
		zassert_equal(input.present, cases[index].status == SECURITY_KEY_CTAP_STATUS_OK,
			      "case %zu", index);
	}
}

ZTEST(security_key_extensions, test_hmac_secret_members_check_their_type)
{
	/* {"hmac-secret": {member}}, then the expected status. */
	static const struct {
		uint8_t member[4];
		size_t size;
		enum security_key_ctap_status status;
	} cases[] = {
		/* pinUvAuthProtocol, saltEnc and saltAuth as texts, a key as a text. */
		{{0x04, 0x61, 'a'}, 3U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		{{0x02, 0x61, 'a'}, 3U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		{{0x03, 0x61, 'a'}, 3U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		{{0x61, 'a', 0x00}, 3U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
		/* An unknown member is skipped: then the required ones are missing. */
		{{0x09, 0x00}, 2U, SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{0x04, 0x02}, 2U, SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
	};
	static const uint8_t head[] = {0xa1, 0x6b, 'h', 'm', 'a', 'c', '-',
				       's',  'e',  'c', 'r', 'e', 't', 0xa1};
	struct security_key_ctap_hmac_secret_input input;

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		const struct security_key_ctap_bytes extensions = {
			.data = test_buffer, .size = sizeof(head) + cases[index].size};

		(void)memcpy(test_buffer, head, sizeof(head));
		(void)memcpy(&test_buffer[sizeof(head)], cases[index].member, cases[index].size);
		zassert_equal(
			security_key_ctap_decode_get_assertion_extensions(&extensions, &input),
			cases[index].status, "case %zu", index);
	}
}

/** @verifies FR-14 */
ZTEST(security_key_extensions, test_outputs_are_canonical)
{
	uint8_t hmac_secret[48];
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_make_credential_extensions(
		SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED, true, test_buffer, sizeof(test_buffer),
		&length));
	zassert_equal(length, sizeof(management_vector_make_credential_extensions));
	zassert_mem_equal(test_buffer, management_vector_make_credential_extensions, length);

	/* Each output only when asked for. */
	zassert_ok(security_key_ctap_write_make_credential_extensions(
		0U, false, test_buffer, sizeof(test_buffer), &length));
	zassert_equal(length, 0U);
	zassert_ok(security_key_ctap_write_make_credential_extensions(
		0U, true, test_buffer, sizeof(test_buffer), &length));
	zassert_equal(length, 1U + 12U + 1U);
	zassert_equal(test_buffer[length - 1U], 0xf5U);

	(void)memset(hmac_secret, 0xe5, sizeof(hmac_secret));
	zassert_ok(security_key_ctap_write_get_assertion_extensions(
		hmac_secret, sizeof(hmac_secret), test_buffer, sizeof(test_buffer), &length));
	zassert_equal(length, sizeof(management_vector_get_assertion_extensions));
	zassert_mem_equal(test_buffer, management_vector_get_assertion_extensions, length);

	zassert_equal(security_key_ctap_write_get_assertion_extensions(
			      hmac_secret, sizeof(hmac_secret), test_buffer, 10U, &length),
		      -ENOMEM);
}

ZTEST(security_key_extensions, test_protection_level_is_kept_in_the_id_flags)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE] = {0};

	zassert_equal(security_key_credential_protection(id),
		      SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL, "the default");

	for (uint32_t level = SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL;
	     level <= SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED; level++) {
		id[SECURITY_KEY_CREDENTIAL_ID_FLAGS] =
			SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE |
			security_key_credential_protection_flags(level);
		zassert_equal(security_key_credential_protection(id), level);
		zassert_true((id[SECURITY_KEY_CREDENTIAL_ID_FLAGS] &
			      SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE) != 0U,
			     "the other flag kept");
	}
	zassert_equal(security_key_credential_protection_flags(0U), 0U);
}
