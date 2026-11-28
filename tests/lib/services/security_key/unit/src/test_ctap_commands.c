/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: authenticatorMakeCredential and
 * authenticatorGetAssertion, with fake credentials (fake_credential.c).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "fake_client_pin.h"
#include "fake_credential.h"
#include "security_key_cbor.h"
#include "security_key_credential.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_response.h"

/* Size of the authenticator data of a new credential, with a COSE key of 77 bytes. */
#define TEST_NEW_CREDENTIAL_DATA_SIZE                                                              \
	(SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN + SECURITY_KEY_CTAP_AAGUID_SIZE + 2U +      \
	 SECURITY_KEY_CREDENTIAL_ID_SIZE + 77U)

/* Offset of the flags in the response of a registration: status, attestation object head. */
#define TEST_REGISTRATION_FLAGS (1U + 12U + 32U)

/* Offset of the flags in the response of an assertion with a credential ID of 34 bytes. */
#define TEST_ASSERTION_FLAGS (1U + 8U + SECURITY_KEY_CREDENTIAL_ID_SIZE + 17U + 2U + 32U)

/* Size of the pinUvAuthParam that the tests write. */
#define TEST_PIN_AUTH_SIZE 16U

/* What a request holds. */
struct test_request {
	/* Write ES256 in pubKeyCredParams, else RS256 only. */
	bool es256;
	/* Option "rk" true. */
	bool resident_key;
	/* Option "up", false or absent. */
	bool user_presence_false;
	/* Option "uv" true. */
	bool user_verification;
	/* Write enterpriseAttestation. */
	bool enterprise_attestation;
	/* Write pinUvAuthParam. */
	bool pin_auth;
	/* Write pinUvAuthParam empty: the probe of a platform. */
	bool pin_auth_empty;
	/* Write pinUvAuthProtocol. */
	bool pin_protocol;
	/* Credential IDs of the exclude or allow list. */
	const uint8_t *ids[2];
	/* Number of credential IDs. */
	size_t id_count;
};

/* Context under test. */
static struct security_key_ctap_context test_context;

/* Request. */
static uint8_t test_request_buffer[512];

/* Length of the request. */
static size_t test_request_length;

/* Response. */
static uint8_t test_response[1024];

/* Length of the response. */
static size_t test_response_length;

/* An ID of the badge, other than the created one. */
static const uint8_t test_other_id[SECURITY_KEY_CREDENTIAL_ID_SIZE] = {0x01, 0x00, 0x99};

/**
 * @brief Write the options map of a request.
 *
 * @param writer Writer.
 * @param request What the request holds.
 */
static void test_put_options(struct security_key_cbor_writer *writer,
			     const struct test_request *request)
{
	const size_t count = (request->resident_key ? 1U : 0U) +
			     (request->user_presence_false ? 1U : 0U) +
			     (request->user_verification ? 1U : 0U);

	security_key_cbor_start_map(writer, count);
	if (request->resident_key) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "rk");
		security_key_cbor_put_bool(writer, true);
	}
	if (request->user_presence_false) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "up");
		security_key_cbor_put_bool(writer, false);
	}
	if (request->user_verification) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "uv");
		security_key_cbor_put_bool(writer, true);
	}
}

/**
 * @brief Write a list of credential descriptors.
 *
 * @param writer Writer.
 * @param request What the request holds.
 */
static void test_put_list(struct security_key_cbor_writer *writer,
			  const struct test_request *request)
{
	security_key_cbor_start_array(writer, request->id_count);
	for (size_t index = 0U; index < request->id_count; index++) {
		security_key_cbor_start_map(writer, 2U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "id");
		security_key_cbor_put_bytes(writer, request->ids[index],
					    SECURITY_KEY_CREDENTIAL_ID_SIZE);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "type");
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "public-key");
	}
}

/**
 * @brief Write the PIN/UV auth parameters of a request.
 *
 * @param writer Writer.
 * @param request What the request holds.
 * @param parameter_key Key of pinUvAuthParam; pinUvAuthProtocol follows it.
 */
static void test_put_pin_auth(struct security_key_cbor_writer *writer,
			      const struct test_request *request, uint32_t parameter_key)
{
	static const uint8_t parameter[TEST_PIN_AUTH_SIZE] = {0};

	if (request->pin_auth) {
		security_key_cbor_put_unsigned(writer, parameter_key);
		security_key_cbor_put_bytes(writer, parameter,
					    request->pin_auth_empty ? 0U : sizeof(parameter));
	}
	if (request->pin_protocol) {
		security_key_cbor_put_unsigned(writer, parameter_key + 1U);
		security_key_cbor_put_unsigned(writer, 2U);
	}
}

/**
 * @brief Write authenticatorMakeCredential.
 *
 * @param request What the request holds; the IDs form the exclude list.
 */
static void test_write_make_credential(const struct test_request *request)
{
	static const uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE] = {0xc0};
	static const uint8_t user[] = {0x01};
	struct security_key_cbor_writer writer;
	const size_t count = 5U + ((request->id_count != 0U) ? 1U : 0U) +
			     (request->pin_auth ? 1U : 0U) + (request->pin_protocol ? 1U : 0U) +
			     (request->enterprise_attestation ? 1U : 0U);

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_MAKE_CREDENTIAL;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer, count);
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_bytes(&writer, hash, sizeof(hash));
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "example.com");
	security_key_cbor_put_unsigned(&writer, 3U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_bytes(&writer, user, sizeof(user));
	security_key_cbor_put_unsigned(&writer, 4U);
	security_key_cbor_start_array(&writer, 1U);
	security_key_cbor_start_map(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "alg");
	security_key_cbor_put_integer(&writer,
				      request->es256 ? SECURITY_KEY_CTAP_ALGORITHM_ES256 : -257);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
	if (request->id_count != 0U) {
		security_key_cbor_put_unsigned(&writer, 5U);
		test_put_list(&writer, request);
	}
	security_key_cbor_put_unsigned(&writer, 7U);
	test_put_options(&writer, request);
	test_put_pin_auth(&writer, request, 8U);
	if (request->enterprise_attestation) {
		security_key_cbor_put_unsigned(&writer, 10U);
		security_key_cbor_put_unsigned(&writer, 1U);
	}
	zassert_ok(security_key_cbor_finish(&writer, &test_request_length));
	test_request_length++;
}

/**
 * @brief Write authenticatorGetAssertion.
 *
 * @param request What the request holds; the IDs form the allow list.
 */
static void test_write_get_assertion(const struct test_request *request)
{
	static const uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE] = {0xd0};
	struct security_key_cbor_writer writer;
	const size_t count = 3U + ((request->id_count != 0U) ? 1U : 0U) +
			     (request->pin_auth ? 1U : 0U) + (request->pin_protocol ? 1U : 0U);

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_GET_ASSERTION;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer, count);
	security_key_cbor_put_unsigned(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "example.com");
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_put_bytes(&writer, hash, sizeof(hash));
	if (request->id_count != 0U) {
		security_key_cbor_put_unsigned(&writer, 3U);
		test_put_list(&writer, request);
	}
	security_key_cbor_put_unsigned(&writer, 5U);
	test_put_options(&writer, request);
	test_put_pin_auth(&writer, request, 6U);
	zassert_ok(security_key_cbor_finish(&writer, &test_request_length));
	test_request_length++;
}

/**
 * @brief Start the request written last.
 *
 * @return Next step.
 */
static enum security_key_ctap_step test_start(void)
{
	return security_key_ctap_start(&test_context, test_request_buffer, test_request_length,
				       test_response, sizeof(test_response), &test_response_length);
}

/**
 * @brief Give the outcome of the user presence.
 *
 * @param presence Outcome.
 */
static void test_continue(enum security_key_ctap_presence presence)
{
	security_key_ctap_continue(&test_context, presence, test_response, sizeof(test_response),
				   &test_response_length);
}

/**
 * @brief Check a response that holds a status only.
 *
 * @param status Expected status.
 */
static void test_assert_status(enum security_key_ctap_status status)
{
	zassert_equal(test_response[0], status, "status 0x%02x, expected 0x%02x", test_response[0],
		      status);
	zassert_equal(test_response_length, 1U, "length %zu", test_response_length);
}

/**
 * @brief A valid request: ES256, no option, no list.
 *
 * @return The request.
 */
static struct test_request test_valid(void)
{
	const struct test_request request = {.es256 = true};

	return request;
}

/**
 * @brief Before each test: a new context and fake credentials that succeed.
 *
 * @param fixture Unused.
 */
static void commands_before(void *fixture)
{
	ARG_UNUSED(fixture);

	security_key_ctap_init(&test_context, sizeof(test_response));
	fake_credential_reset();
	fake_client_pin_reset();
	test_response_length = 0U;
}

/**
 * @brief After each test: no relying party left open.
 *
 * @param fixture Unused.
 */
static void commands_after(void *fixture)
{
	ARG_UNUSED(fixture);

	zassert_equal(fake_credential.open_depth, 0, "a relying party is left open");
}

ZTEST_SUITE(security_key_ctap_commands, NULL, NULL, commands_before, commands_after, NULL);

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_make_credential_attests_a_new_credential)
{
	const struct test_request request = test_valid();
	static const uint8_t head[] = {0xa3, 0x01, 0x66, 'p',  'a',  'c',
				       'k',  'e',  'd',  0x02, 0x58, TEST_NEW_CREDENTIAL_DATA_SIZE};

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_HEALTHY);

	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);

	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(&test_response[1], head, sizeof(head));
	/* Flags UP and AT, then the ID of the new credential in the attested credential data. */
	zassert_equal(test_response[1 + sizeof(head) + 32U],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT |
			      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL);
	zassert_mem_equal(&test_response[1 + sizeof(head) + 55U], fake_credential_created_id,
			  SECURITY_KEY_CREDENTIAL_ID_SIZE);
	/* The new credential signs its authenticator data and the client data hash. */
	zassert_equal(fake_credential.signed_length,
		      TEST_NEW_CREDENTIAL_DATA_SIZE + SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE);
	zassert_mem_equal(&test_response[test_response_length - sizeof(fake_credential_signature)],
			  fake_credential_signature, sizeof(fake_credential_signature));
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_make_credential_refuses_what_the_badge_lacks)
{
	static const struct {
		struct test_request request;
		enum security_key_ctap_status status;
	} cases[] = {
		{{.es256 = false}, SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_ALGORITHM},
		{{.es256 = true, .resident_key = true},
		 SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_OPTION},
		{{.es256 = true, .user_presence_false = true},
		 SECURITY_KEY_CTAP_STATUS_INVALID_OPTION},
		{{.es256 = true, .user_verification = true},
		 SECURITY_KEY_CTAP_STATUS_INVALID_OPTION},
		{{.es256 = true, .enterprise_attestation = true},
		 SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		test_write_make_credential(&cases[index].request);
		zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND, "case %zu", index);
		test_assert_status(cases[index].status);
	}
	/* Refused before the secure element is used. */
	zassert_equal(fake_credential.open_count, 0U);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_excluded_credential_is_refused_after_the_user)
{
	struct test_request request = test_valid();

	fake_credential_know(test_other_id);
	request.ids[0] = fake_credential_created_id;
	request.ids[1] = test_other_id;
	request.id_count = 2U;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_CREDENTIAL_EXCLUDED);

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_REJECTED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED);
}

ZTEST(security_key_ctap_commands, test_make_credential_without_the_user_is_refused)
{
	const struct test_request request = test_valid();

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_TIMED_OUT);

	test_assert_status(SECURITY_KEY_CTAP_STATUS_USER_ACTION_TIMEOUT);
	zassert_equal(fake_credential.open_count, 1U, "no credential made");
}

ZTEST(security_key_ctap_commands, test_failures_of_the_credentials_give_their_health)
{
	const struct test_request request = test_valid();
	static const struct {
		int open_result;
		int create_result;
		int sign_result;
		bool user_presence;
		enum security_key_ctap_health health;
	} cases[] = {
		/* The unit cannot hold credentials: not a fault. */
		{-EPERM, 0, 0, false, SECURITY_KEY_CTAP_HEALTH_UNCHANGED},
		/* The secure element fails. */
		{-EIO, 0, 0, false, SECURITY_KEY_CTAP_HEALTH_FAULTY},
		/* The cryptography fails after the user presence. */
		{0, -EIO, 0, true, SECURITY_KEY_CTAP_HEALTH_FAULTY},
		/* A signature that does not fit: not a fault of the secure element. */
		{0, 0, -ENOMEM, true, SECURITY_KEY_CTAP_HEALTH_HEALTHY},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		fake_credential_reset();
		fake_credential.open_result = cases[index].open_result;
		test_write_make_credential(&request);

		if (cases[index].user_presence) {
			zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
			fake_credential.create_result = cases[index].create_result;
			fake_credential.sign_result = cases[index].sign_result;
			test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
		} else {
			zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
		}

		test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
		zassert_equal(test_context.health, cases[index].health, "case %zu: health %d",
			      index, test_context.health);
	}
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_get_assertion_signs_with_the_known_credential)
{
	struct test_request request = test_valid();

	fake_credential_know(test_other_id);
	request.ids[0] = fake_credential_created_id;
	request.ids[1] = test_other_id;
	request.id_count = 2U;

	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);

	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	/* {1: {"id": ...: the second ID of the list, the only one known. */
	zassert_mem_equal(&test_response[1 + 8U], test_other_id, SECURITY_KEY_CREDENTIAL_ID_SIZE);
	zassert_mem_equal(fake_credential.signed_id, test_other_id, sizeof(test_other_id));
	zassert_equal(fake_credential.signed_length,
		      SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN +
			      SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE);
}

ZTEST(security_key_ctap_commands, test_get_assertion_without_a_known_credential_is_refused)
{
	struct test_request request = test_valid();

	/* No allow list: no discoverable credential on the badge, nothing opened. */
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	zassert_equal(fake_credential.open_count, 0U);

	/* An allow list of unknown credentials: refused without the user. */
	request.ids[0] = fake_credential_created_id;
	request.id_count = 1U;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
}

ZTEST(security_key_ctap_commands, test_silent_assertion_comes_at_once)
{
	struct test_request request = test_valid();
	/* {1: {"id": h'<34>', "type": "public-key"}, 2: h'<37>'...: the flags after rpIdHash. */

	fake_credential_know(fake_credential_created_id);
	request.ids[0] = fake_credential_created_id;
	request.id_count = 1U;
	request.user_presence_false = true;

	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);

	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_response[TEST_ASSERTION_FLAGS], 0U, "no UP flag");
}

ZTEST(security_key_ctap_commands, test_get_assertion_refuses_its_unsupported_options)
{
	static const struct {
		struct test_request request;
		enum security_key_ctap_status status;
	} cases[] = {
		{{.resident_key = true}, SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_OPTION},
		{{.user_verification = true}, SECURITY_KEY_CTAP_STATUS_INVALID_OPTION},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		test_write_get_assertion(&cases[index].request);
		zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND, "case %zu", index);
		test_assert_status(cases[index].status);
	}
}

ZTEST(security_key_ctap_commands, test_get_next_assertion_is_not_allowed)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION};

	zassert_equal(security_key_ctap_start(&test_context, request, sizeof(request),
					      test_response, sizeof(test_response),
					      &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
}

ZTEST(security_key_ctap_commands, test_malformed_parameters_are_refused)
{
	/* MakeCredential and GetAssertion with an array instead of their parameters map. */
	static const uint8_t requests[][2] = {
		{SECURITY_KEY_CTAP_COMMAND_MAKE_CREDENTIAL, 0x80},
		{SECURITY_KEY_CTAP_COMMAND_GET_ASSERTION, 0x80},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(requests); index++) {
		zassert_equal(security_key_ctap_start(&test_context, requests[index], 2U,
						      test_response, sizeof(test_response),
						      &test_response_length),
			      SECURITY_KEY_CTAP_STEP_RESPOND);
		test_assert_status(SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE);
	}
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_client_pin_is_answered_at_once)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_CLIENT_PIN, 0xa1, 0x02, 0x01};
	static const uint8_t result[] = {0xa2, 0x03, 0x08, 0x04, 0xf4};

	(void)memcpy(fake_client_pin.result, result, sizeof(result));
	fake_client_pin.result_length = sizeof(result);
	fake_client_pin.health = SECURITY_KEY_CTAP_HEALTH_HEALTHY;

	zassert_equal(security_key_ctap_start(&test_context, request, sizeof(request),
					      test_response, sizeof(test_response),
					      &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);

	zassert_equal(fake_client_pin.run_count, 1U);
	zassert_equal_ptr(fake_client_pin.parameters, &request[1]);
	zassert_equal(fake_client_pin.size, sizeof(request) - 1U);
	zassert_equal(fake_client_pin.result_size, sizeof(test_response) - 1U);
	zassert_equal(test_response_length, 1U + sizeof(result));
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(&test_response[1], result, sizeof(result));
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_HEALTHY);
}

ZTEST(security_key_ctap_commands, test_client_pin_refusal_is_a_status_only)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_CLIENT_PIN};

	fake_client_pin.status = SECURITY_KEY_CTAP_STATUS_PIN_INVALID;
	fake_client_pin.health = SECURITY_KEY_CTAP_HEALTH_FAULTY;

	zassert_equal(security_key_ctap_start(&test_context, request, sizeof(request),
					      test_response, sizeof(test_response),
					      &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);

	zassert_equal(fake_client_pin.size, 0U);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PIN_INVALID);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_FAULTY);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_registration_with_a_token_verifies_the_user)
{
	struct test_request request = test_valid();

	request.pin_auth = true;
	request.pin_protocol = true;
	fake_client_pin.settings.pin_set = true;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	zassert_equal(fake_client_pin.verify_count, 1U);
	zassert_true(fake_client_pin.verify_pin_set);
	zassert_equal(fake_client_pin.verify_permission,
		      SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL);
	zassert_equal(fake_client_pin.verify_parameter_size, TEST_PIN_AUTH_SIZE);
	zassert_equal(fake_client_pin.verify_relying_party_size, strlen("example.com"));
	zassert_equal(fake_client_pin.spend_count, 0U, "spent after the user presence");

	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);

	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_response[TEST_REGISTRATION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT | SECURITY_KEY_CTAP_FLAG_USER_VERIFIED |
			      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL);
	zassert_equal(fake_client_pin.spend_count, 1U);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_assertion_with_a_token_verifies_the_user)
{
	struct test_request request = test_valid();

	fake_credential_know(fake_credential_created_id);
	request.ids[0] = fake_credential_created_id;
	request.id_count = 1U;
	request.pin_auth = true;
	request.pin_protocol = true;

	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	zassert_equal(fake_client_pin.verify_permission,
		      SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);

	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_response[TEST_ASSERTION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT | SECURITY_KEY_CTAP_FLAG_USER_VERIFIED);
	zassert_equal(fake_client_pin.spend_count, 1U);

	/* Without the user presence: the UV flag alone, and the token kept. */
	request.user_presence_false = true;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_response[TEST_ASSERTION_FLAGS], SECURITY_KEY_CTAP_FLAG_USER_VERIFIED);
	zassert_equal(fake_client_pin.spend_count, 1U);
}

ZTEST(security_key_ctap_commands, test_refused_token_is_answered_at_once)
{
	struct test_request request = test_valid();

	request.pin_auth = true;
	request.pin_protocol = true;
	request.ids[0] = fake_credential_created_id;
	request.id_count = 1U;
	fake_credential_know(fake_credential_created_id);
	fake_client_pin.verify_status = SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	zassert_equal(fake_credential.open_count, 0U, "refused before the credentials");
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_always_uv_needs_a_token)
{
	struct test_request request = test_valid();

	request.ids[0] = fake_credential_created_id;
	request.id_count = 1U;
	fake_credential_know(fake_credential_created_id);
	fake_client_pin.settings.always_uv = true;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);
	zassert_equal(fake_client_pin.verify_count, 0U);
}

ZTEST(security_key_ctap_commands, test_settings_that_cannot_be_read_refuse_the_request)
{
	struct test_request request = test_valid();

	request.ids[0] = fake_credential_created_id;
	request.id_count = 1U;
	fake_client_pin.settings_status = SECURITY_KEY_CTAP_STATUS_OTHER;
	fake_client_pin.settings_health = SECURITY_KEY_CTAP_HEALTH_FAULTY;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_FAULTY);
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);

	/* The probe too. */
	request.pin_auth = true;
	request.pin_auth_empty = true;
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_empty_pin_auth_probes_the_pin_after_the_user)
{
	struct test_request request = test_valid();

	request.pin_auth = true;
	request.pin_auth_empty = true;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET);

	fake_client_pin.settings.pin_set = true;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PIN_INVALID);

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_REJECTED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED);

	zassert_equal(fake_client_pin.verify_count, 0U);
	zassert_equal(fake_client_pin.spend_count, 0U);
	zassert_equal(fake_credential.open_count, 0U);
}

ZTEST(security_key_ctap_commands, test_user_presence_spends_the_token)
{
	struct test_request request = test_valid();

	/* A registration without a token spends it too; a refused presence does not. */
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_REJECTED);
	zassert_equal(fake_client_pin.spend_count, 0U);
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	zassert_equal(fake_client_pin.spend_count, 1U);
	zassert_equal(test_response[TEST_REGISTRATION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT |
			      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL);

	fake_credential_know(fake_credential_created_id);
	request.ids[0] = fake_credential_created_id;
	request.id_count = 1U;
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_CREDENTIAL_EXCLUDED);
	zassert_equal(fake_client_pin.spend_count, 2U);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_config_is_answered_with_a_status)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_CONFIG, 0xa1, 0x01, 0x02};

	fake_client_pin.configure_status = SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED;
	fake_client_pin.configure_health = SECURITY_KEY_CTAP_HEALTH_HEALTHY;

	zassert_equal(security_key_ctap_start(&test_context, request, sizeof(request),
					      test_response, sizeof(test_response),
					      &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);

	zassert_equal(fake_client_pin.configure_count, 1U);
	zassert_equal_ptr(fake_client_pin.configure_parameters, &request[1]);
	zassert_equal(fake_client_pin.configure_size, sizeof(request) - 1U);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_HEALTHY);
}
