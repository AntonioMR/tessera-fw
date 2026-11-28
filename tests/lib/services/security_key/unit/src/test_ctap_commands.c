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

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "fake_client_pin.h"
#include "fake_hmac_secret.h"
#include "fake_store.h"
#include "management_vectors.h"
#include "security_key_resident.h"
#include "security_key_store.h"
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
	/* Write user.name "user" and user.displayName "User". */
	bool user_names;
	/* MakeCredential: credProtect level, 0 to leave it out. */
	uint32_t cred_protect;
	/* MakeCredential: "hmac-secret": true. GetAssertion: an hmac-secret input. */
	bool hmac_secret;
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
	const bool extensions = (request->cred_protect != 0U) || request->hmac_secret;
	const size_t count = 5U + ((request->id_count != 0U) ? 1U : 0U) +
			     (request->pin_auth ? 1U : 0U) + (request->pin_protocol ? 1U : 0U) +
			     (request->enterprise_attestation ? 1U : 0U) + (extensions ? 1U : 0U);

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
	security_key_cbor_start_map(&writer, request->user_names ? 3U : 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_bytes(&writer, user, sizeof(user));
	if (request->user_names) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "name");
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "user");
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "displayName");
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "User");
	}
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
	if (extensions) {
		security_key_cbor_put_unsigned(&writer, 6U);
		security_key_cbor_start_map(&writer, ((request->cred_protect != 0U) ? 1U : 0U) +
							     (request->hmac_secret ? 1U : 0U));
		if (request->cred_protect != 0U) {
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "credProtect");
			security_key_cbor_put_unsigned(&writer, request->cred_protect);
		}
		if (request->hmac_secret) {
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "hmac-secret");
			security_key_cbor_put_bool(&writer, true);
		}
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
	static const uint8_t bytes[48] = {0x44};
	const size_t count = 3U + ((request->id_count != 0U) ? 1U : 0U) +
			     (request->pin_auth ? 1U : 0U) + (request->pin_protocol ? 1U : 0U) +
			     (request->hmac_secret ? 1U : 0U);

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
	if (request->hmac_secret) {
		security_key_cbor_put_unsigned(&writer, 4U);
		security_key_cbor_start_map(&writer, 1U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "hmac-secret");
		security_key_cbor_start_map(&writer, 3U);
		security_key_cbor_put_unsigned(&writer, 1U);
		security_key_cbor_start_map(&writer, 4U);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE_EC2);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE_P256);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_X);
		security_key_cbor_put_bytes(&writer, bytes, SECURITY_KEY_CTAP_COORDINATE_SIZE);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_Y);
		security_key_cbor_put_bytes(&writer, bytes, SECURITY_KEY_CTAP_COORDINATE_SIZE);
		security_key_cbor_put_unsigned(&writer, 2U);
		security_key_cbor_put_bytes(&writer, bytes, sizeof(bytes));
		security_key_cbor_put_unsigned(&writer, 3U);
		security_key_cbor_put_bytes(&writer, bytes, SECURITY_KEY_CTAP_COORDINATE_SIZE);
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
 * @brief rpIdHash that the fake credentials give to "example.com": the identifier repeated.
 *
 * @param[out] hash rpIdHash.
 */
static void test_relying_party_hash(uint8_t *hash)
{
	static const char identifier[] = "example.com";

	for (size_t index = 0U; index < SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE; index++) {
		hash[index] = (uint8_t)identifier[index % (sizeof(identifier) - 1U)];
	}
}

/**
 * @brief Save a discoverable credential of "example.com" of a credProtect level, known to the
 * fake credentials.
 *
 * @param user Byte of its user.id; its ID is the created ID with this byte last and the
 *        discoverable flag.
 * @param level credProtect level, 0 for the default.
 * @param[out] id Its ID.
 */
static void test_save_protected_resident(uint8_t user, uint32_t level, uint8_t *id)
{
	struct security_key_resident resident = {0};
	const struct security_key_ctap_bytes name = {.data = (const uint8_t *)"user", .size = 4U};

	(void)memcpy(resident.id, fake_credential_created_id, sizeof(resident.id));
	resident.id[SECURITY_KEY_CREDENTIAL_ID_FLAGS] =
		SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE |
		security_key_credential_protection_flags(level);
	resident.id[sizeof(resident.id) - 1U] = user;
	test_relying_party_hash(resident.relying_party_id_hash);
	resident.user_id[0] = user;
	resident.user_id_size = 1U;
	security_key_resident_set_names(&resident, &name, &name);
	zassert_ok(security_key_resident_save(&resident));
	fake_credential_know(resident.id);
	(void)memcpy(id, resident.id, sizeof(resident.id));
}

/**
 * @brief Save a discoverable credential of "example.com" of the default credProtect level.
 *
 * @param user Byte of its user.id.
 * @param[out] id Its ID.
 */
static void test_save_resident(uint8_t user, uint8_t *id)
{
	test_save_protected_resident(user, 0U, id);
}

/**
 * @brief Tell whether the response holds some bytes.
 *
 * @param bytes Bytes.
 * @param size Number of bytes.
 *
 * @retval true  Found.
 * @retval false Not found.
 */
static bool test_response_contains(const uint8_t *bytes, size_t size)
{
	for (size_t offset = 0U; (offset + size) <= test_response_length; offset++) {
		if (memcmp(&test_response[offset], bytes, size) == 0) {
			return true;
		}
	}

	return false;
}

/**
 * @brief Tell whether the response holds a text.
 *
 * @param text Text.
 *
 * @retval true  Found.
 * @retval false Not found.
 */
static bool test_response_holds(const char *text)
{
	const size_t size = strlen(text);

	for (size_t offset = 0U; (offset + size) <= test_response_length; offset++) {
		if (memcmp(&test_response[offset], text, size) == 0) {
			return true;
		}
	}

	return false;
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
	fake_hmac_secret_reset();
	fake_store_reset();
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

	/* No allow list and no discoverable credential: refused without the user. */
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);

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

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_discoverable_registration_saves_its_record)
{
	struct test_request request = test_valid();
	struct security_key_resident resident;
	uint8_t hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];

	request.resident_key = true;
	request.user_names = true;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(fake_credential.created_flags, SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE);

	zassert_ok(security_key_resident_read(0U, &resident));
	zassert_equal(resident.id[SECURITY_KEY_CREDENTIAL_ID_FLAGS],
		      SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE);
	test_relying_party_hash(hash);
	zassert_mem_equal(resident.relying_party_id_hash, hash, sizeof(hash));
	zassert_equal(resident.user_id_size, 1U);
	zassert_equal(resident.user_id[0], 0x01U);
	zassert_mem_equal(resident.relying_party_id, "example.com", strlen("example.com"));
	zassert_mem_equal(resident.user_name, "user", 4U);
	zassert_mem_equal(resident.user_display_name, "User", 4U);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_full_area_refuses_a_discoverable_credential)
{
	struct test_request request = test_valid();
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	request.resident_key = true;
	for (size_t index = 0U; index < (SECURITY_KEY_STORE_RECORD_COUNT - 1U); index++) {
		test_save_resident((uint8_t)(0x10U + index), id);
	}

	/* Room at the start, none after the user presence. */
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_save_resident(0x20U, id);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_KEY_STORE_FULL);

	/* No room at the start: refused without the user. */
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_KEY_STORE_FULL);

	fake_store.read_result = -EIO;
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_FAULTY);
}

ZTEST(security_key_ctap_commands, test_discoverable_registration_with_a_pin_needs_a_token)
{
	struct test_request request = test_valid();

	request.resident_key = true;
	fake_client_pin.settings.pin_set = true;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);

	request.pin_auth = true;
	request.pin_protocol = true;
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_discoverable_assertions_come_one_by_one)
{
	static const uint8_t next[] = {SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION};
	struct test_request request = test_valid();
	uint8_t older[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t latest[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_save_resident(0x01U, older);
	test_save_resident(0x02U, latest);

	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(fake_credential.signed_id, latest, sizeof(latest));
	/* numberOfCredentials 2 last; the user without its names: not verified. */
	zassert_equal(test_response[test_response_length - 2U], 0x05U);
	zassert_equal(test_response[test_response_length - 1U], 0x02U);
	zassert_false(test_response_holds("name"));
	zassert_equal(fake_client_pin.spend_count, 1U);

	zassert_equal(security_key_ctap_start(&test_context, next, sizeof(next), test_response,
					      sizeof(test_response), &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(fake_credential.signed_id, older, sizeof(older));
	zassert_not_equal(test_response[test_response_length - 2U], 0x05U, "no count");
	zassert_equal(test_response[TEST_ASSERTION_FLAGS], SECURITY_KEY_CTAP_FLAG_USER_PRESENT,
		      "the flags of the first");

	zassert_equal(security_key_ctap_start(&test_context, next, sizeof(next), test_response,
					      sizeof(test_response), &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	/* With a token: the names of the users. */
	request.pin_auth = true;
	request.pin_protocol = true;
	request.user_presence_false = true;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_response_holds("name"));
	zassert_true(test_response_holds("displayName"));
	zassert_equal(fake_client_pin.spend_count, 1U, "no user presence, no spending");
}

ZTEST(security_key_ctap_commands, test_series_of_assertions_ends)
{
	static const uint8_t next[] = {SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION};
	static const uint8_t next_with_parameters[] = {SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION,
						       0xa0};
	static const uint8_t get_info[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};
	struct test_request request = test_valid();
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_save_resident(0x01U, id);
	test_save_resident(0x02U, id);
	request.user_presence_false = true;

	/* Another command. */
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	(void)security_key_ctap_start(&test_context, get_info, sizeof(get_info), test_response,
				      sizeof(test_response), &test_response_length);
	(void)security_key_ctap_start(&test_context, next, sizeof(next), test_response,
				      sizeof(test_response), &test_response_length);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	/* Its time. */
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	k_sleep(K_MSEC(SECURITY_KEY_CTAP_STATEFUL_TIMEOUT_MS + 1000));
	(void)security_key_ctap_start(&test_context, next, sizeof(next), test_response,
				      sizeof(test_response), &test_response_length);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	/* Parameters. */
	(void)security_key_ctap_start(&test_context, next_with_parameters,
				      sizeof(next_with_parameters), test_response,
				      sizeof(test_response), &test_response_length);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH);

	/* A user presence refused. */
	request.user_presence_false = false;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_REJECTED);
	(void)security_key_ctap_start(&test_context, next, sizeof(next), test_response,
				      sizeof(test_response), &test_response_length);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
}

ZTEST(security_key_ctap_commands, test_discoverable_assertion_follows_the_area)
{
	struct test_request request = test_valid();
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_save_resident(0x01U, id);

	/* One credential: no numberOfCredentials. */
	request.user_presence_false = true;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_not_equal(test_response[test_response_length - 2U], 0x05U);
	request.user_presence_false = false;

	/* Deleted between the list and the user presence. */
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	zassert_ok(security_key_resident_delete(0U));
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);

	/* The area cannot be read. */
	fake_store.read_result = -EIO;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_FAULTY);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_discoverable_id_counts_only_with_its_record)
{
	struct test_request request = test_valid();
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_save_resident(0x01U, id);
	request.ids[0] = id;
	request.id_count = 1U;
	request.user_presence_false = true;

	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);

	/* Deleted: unknown in an allow list, not excluding. */
	zassert_ok(security_key_resident_delete(0U));
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);

	request.user_presence_false = false;
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK, "a new credential");

	/* The area cannot be read. */
	fake_store.read_result = -EIO;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_reset_erases_everything_after_the_user)
{
	static const uint8_t reset[] = {SECURITY_KEY_CTAP_COMMAND_RESET};

	security_key_ctap_configured(&test_context);

	zassert_equal(security_key_ctap_start(&test_context, reset, sizeof(reset), test_response,
					      sizeof(test_response), &test_response_length),
		      SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	zassert_equal(fake_store.erase_count, 0U, "nothing before the user");
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);

	test_assert_status(SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(fake_credential.destroy_count, 1U);
	zassert_equal(fake_store.erase_count, 1U);
	zassert_equal(fake_client_pin.power_cycle_count, 1U);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_HEALTHY);
}

ZTEST(security_key_ctap_commands, test_reset_is_refused_outside_its_window_or_on_a_fault)
{
	static const uint8_t reset[] = {SECURITY_KEY_CTAP_COMMAND_RESET};
	static const uint8_t reset_with_parameters[] = {SECURITY_KEY_CTAP_COMMAND_RESET, 0xa0};

	security_key_ctap_configured(&test_context);
	k_sleep(K_MSEC(SECURITY_KEY_CTAP_RESET_WINDOW_MS + 500));
	zassert_equal(security_key_ctap_start(&test_context, reset, sizeof(reset), test_response,
					      sizeof(test_response), &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	security_key_ctap_configured(&test_context);
	zassert_equal(security_key_ctap_start(&test_context, reset_with_parameters,
					      sizeof(reset_with_parameters), test_response,
					      sizeof(test_response), &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH);

	zassert_equal(security_key_ctap_start(&test_context, reset, sizeof(reset), test_response,
					      sizeof(test_response), &test_response_length),
		      SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_REJECTED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED);
	zassert_equal(fake_credential.destroy_count, 0U);

	fake_credential.destroy_result = -EIO;
	(void)security_key_ctap_start(&test_context, reset, sizeof(reset), test_response,
				      sizeof(test_response), &test_response_length);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_FAULTY);
	zassert_equal(fake_store.erase_count, 0U, "the area is kept when the secret is not erased");

	fake_credential.destroy_result = 0;
	fake_store.erase_result = -EPERM;
	(void)security_key_ctap_start(&test_context, reset, sizeof(reset), test_response,
				      sizeof(test_response), &test_response_length);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_UNCHANGED);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_registration_keeps_and_answers_its_extensions)
{
	struct test_request request = test_valid();

	request.cred_protect = SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED;
	request.hmac_secret = true;

	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);

	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(
		fake_credential.created_flags,
		security_key_credential_protection_flags(SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED));
	zassert_equal(test_response[TEST_REGISTRATION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT |
			      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL |
			      SECURITY_KEY_CTAP_FLAG_EXTENSIONS);
	zassert_true(test_response_contains(management_vector_make_credential_extensions,
					    sizeof(management_vector_make_credential_extensions)));

	/* No extension asked for: no output, no ED flag. */
	request.cred_protect = 0U;
	request.hmac_secret = false;
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	zassert_equal(test_response[TEST_REGISTRATION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT |
			      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_hmac_secret_is_answered_after_the_user)
{
	static const uint8_t output[FAKE_HMAC_SECRET_OUTPUT_SIZE] = {
		[0 ... FAKE_HMAC_SECRET_OUTPUT_SIZE - 1U] = 0xe5};
	struct test_request request = test_valid();

	fake_credential_know(fake_credential_created_id);
	request.ids[0] = fake_credential_created_id;
	request.id_count = 1U;
	request.hmac_secret = true;

	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	zassert_equal(fake_hmac_secret.count, 0U, "after the user presence");
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);

	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(fake_hmac_secret.count, 1U);
	zassert_false(fake_hmac_secret.user_verified);
	zassert_equal(fake_hmac_secret.salt_encrypted_size, 48U);
	zassert_equal(test_response[TEST_ASSERTION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT | SECURITY_KEY_CTAP_FLAG_EXTENSIONS);
	zassert_true(test_response_contains(output, sizeof(output)));

	/* With a token: CredRandomWithUV. */
	request.pin_auth = true;
	request.pin_protocol = true;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	zassert_true(fake_hmac_secret.user_verified);

	/* Its refusal, after the user presence. */
	fake_hmac_secret.status = SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	/* hmac-secret needs the user presence. */
	request.user_presence_false = true;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_OPTION);
	zassert_equal(fake_hmac_secret.count, 3U);
}

ZTEST(security_key_ctap_commands, test_hmac_secret_follows_the_series)
{
	static const uint8_t next[] = {SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION};
	struct test_request request = test_valid();
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_save_resident(0x01U, id);
	test_save_resident(0x02U, id);
	request.hmac_secret = true;

	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);

	/* The next request replaces the request buffer: the input was copied. */
	(void)memset(test_request_buffer, 0, sizeof(test_request_buffer));
	(void)security_key_ctap_start(&test_context, next, sizeof(next), test_response,
				      sizeof(test_response), &test_response_length);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(fake_hmac_secret.count, 2U);
	zassert_equal(fake_hmac_secret.salt_encrypted_size, 48U);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap_commands, test_cred_protect_leaves_out_what_does_not_qualify)
{
	struct test_request request = test_valid();
	uint8_t required[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t with_list[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t optional[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_save_protected_resident(0x03U, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED, required);
	test_save_protected_resident(0x02U, SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL_WITH_ID_LIST,
				     with_list);
	request.user_presence_false = true;

	/* Without a list or the user verification: none of these qualifies. */
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);

	/* An optional one: the only one counted. */
	test_save_protected_resident(0x01U, SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL, optional);
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(fake_credential.signed_id, optional, sizeof(optional));
	zassert_not_equal(test_response[test_response_length - 2U], 0x05U, "one counted");

	/* With the user verification: all three. */
	request.pin_auth = true;
	request.pin_protocol = true;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[test_response_length - 2U], 0x05U);
	zassert_equal(test_response[test_response_length - 1U], 3U);

	/* In an allow list, without the user verification: the required one is left out. */
	request.pin_auth = false;
	request.pin_protocol = false;
	request.ids[0] = required;
	request.id_count = 1U;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	request.ids[0] = with_list;
	test_write_get_assertion(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);

	/* In an exclude list: the required one excludes with the user verification only. */
	request.user_presence_false = false;
	request.ids[0] = required;
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK, "a new credential");
	request.pin_auth = true;
	request.pin_protocol = true;
	test_write_make_credential(&request);
	zassert_equal(test_start(), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
	test_continue(SECURITY_KEY_CTAP_PRESENCE_CONFIRMED);
	test_assert_status(SECURITY_KEY_CTAP_STATUS_CREDENTIAL_EXCLUDED);
}
