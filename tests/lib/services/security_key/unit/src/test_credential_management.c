/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: authenticatorCredentialManagement, its parameters and
 * its results, and the result of the assertion of a discoverable credential. The commands run on
 * the fake FIDO area, credentials and ClientPIN; the complete vectors were written by cbor2
 * (Python) with canonical=True (management_vectors.h).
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
#include "fake_credential.h"
#include "fake_store.h"
#include "management_vectors.h"
#include "security_key_cbor.h"
#include "security_key_credential_management.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"
#include "security_key_resident.h"

/* Keys of the parameters and of subCommandParams. */
#define TEST_KEY_SUBCOMMAND             0x01U
#define TEST_KEY_PARAMETERS             0x02U
#define TEST_KEY_PROTOCOL               0x03U
#define TEST_KEY_PARAMETER              0x04U
#define TEST_PARAMETER_RELYING_PARTY_ID 0x01U
#define TEST_PARAMETER_CREDENTIAL_ID    0x02U
#define TEST_PARAMETER_USER             0x03U

/* Context under test. */
static struct security_key_ctap_context test_context;

/* Request. */
static uint8_t test_request_buffer[700];

/* Response. */
static uint8_t test_response[1024];

/* Length of the response. */
static size_t test_response_length;

/* What a request of the tests holds in subCommandParams. */
struct test_parameters {
	/* rpIDHash: every byte this value; 0 to leave it out. */
	uint8_t relying_party;
	/* credentialID, or NULL. */
	const uint8_t *credential_id;
	/* user.id, or NULL for no user. */
	const uint8_t *user_id;
	/* Size of user.id. */
	size_t user_id_size;
	/* user.name, or NULL. */
	const char *user_name;
	/* Padding bytes in an extra member, to make subCommandParams long. */
	size_t padding;
};

/**
 * @brief Send authenticatorCredentialManagement.
 *
 * @param subcommand subCommand.
 * @param parameters subCommandParams, or NULL.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_manage(uint32_t subcommand,
						 const struct test_parameters *parameters)
{
	static const uint8_t tag[16] = {0};
	static const uint8_t padding[600] = {0};
	uint8_t hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_CREDENTIAL_MANAGEMENT;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer, (parameters != NULL) ? 4U : 3U);
	security_key_cbor_put_unsigned(&writer, TEST_KEY_SUBCOMMAND);
	security_key_cbor_put_unsigned(&writer, subcommand);
	if (parameters != NULL) {
		const size_t count = ((parameters->relying_party != 0U) ? 1U : 0U) +
				     ((parameters->credential_id != NULL) ? 1U : 0U) +
				     ((parameters->user_id != NULL) ? 1U : 0U) +
				     ((parameters->padding != 0U) ? 1U : 0U);

		security_key_cbor_put_unsigned(&writer, TEST_KEY_PARAMETERS);
		security_key_cbor_start_map(&writer, count);
		if (parameters->relying_party != 0U) {
			(void)memset(hash, parameters->relying_party, sizeof(hash));
			security_key_cbor_put_unsigned(&writer, TEST_PARAMETER_RELYING_PARTY_ID);
			security_key_cbor_put_bytes(&writer, hash, sizeof(hash));
		}
		if (parameters->credential_id != NULL) {
			security_key_cbor_put_unsigned(&writer, TEST_PARAMETER_CREDENTIAL_ID);
			security_key_cbor_start_map(&writer, 2U);
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
			security_key_cbor_put_bytes(&writer, parameters->credential_id,
						    SECURITY_KEY_CREDENTIAL_ID_SIZE);
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
		}
		if (parameters->user_id != NULL) {
			security_key_cbor_put_unsigned(&writer, TEST_PARAMETER_USER);
			security_key_cbor_start_map(&writer,
						    (parameters->user_name != NULL) ? 2U : 1U);
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
			security_key_cbor_put_bytes(&writer, parameters->user_id,
						    parameters->user_id_size);
			if (parameters->user_name != NULL) {
				SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "name");
				security_key_cbor_put_text(&writer, parameters->user_name,
							   strlen(parameters->user_name));
			}
		}
		if (parameters->padding != 0U) {
			security_key_cbor_put_unsigned(&writer, 0x20U);
			security_key_cbor_put_bytes(&writer, padding, parameters->padding);
		}
	}
	security_key_cbor_put_unsigned(&writer, TEST_KEY_PROTOCOL);
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_put_unsigned(&writer, TEST_KEY_PARAMETER);
	security_key_cbor_put_bytes(&writer, tag, sizeof(tag));
	zassert_ok(security_key_cbor_finish(&writer, &length));

	zassert_equal(security_key_ctap_start(&test_context, test_request_buffer, 1U + length,
					      test_response, sizeof(test_response),
					      &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);

	return (enum security_key_ctap_status)test_response[0];
}

/**
 * @brief Save a discoverable credential: rpIdHash of one byte, user.id of one byte, an ID of both.
 *
 * @param relying_party Byte of the relying party.
 * @param user Byte of the user.
 * @param[out] id Its ID, or NULL.
 */
static void test_save(uint8_t relying_party, uint8_t user, uint8_t *id)
{
	struct security_key_resident resident = {0};
	const struct security_key_ctap_bytes name = {.data = (const uint8_t *)"user", .size = 4U};
	const struct security_key_ctap_bytes absent = {0};

	(void)memset(resident.id, user, sizeof(resident.id));
	resident.id[1] = relying_party;
	(void)memset(resident.relying_party_id_hash, relying_party,
		     sizeof(resident.relying_party_id_hash));
	resident.user_id[0] = user;
	resident.user_id_size = 1U;
	security_key_resident_set_names(&resident, &name, &absent);
	security_key_resident_set_relying_party_id(&resident, &relying_party, 1U);
	zassert_ok(security_key_resident_save(&resident));
	if (id != NULL) {
		(void)memcpy(id, resident.id, sizeof(resident.id));
	}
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
static bool test_contains(const uint8_t *bytes, size_t size)
{
	for (size_t offset = 0U; (offset + size) <= test_response_length; offset++) {
		if (memcmp(&test_response[offset], bytes, size) == 0) {
			return true;
		}
	}

	return false;
}

/**
 * @brief Check the result of the response against an expected result.
 *
 * @param expected Expected result, without the status byte.
 * @param size Size of the expected result.
 */
static void test_assert_result(const uint8_t *expected, size_t size)
{
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_response_length, 1U + size, "length %zu", test_response_length);
	zassert_mem_equal(&test_response[1], expected, size);
}

/**
 * @brief Before each test: a new context and empty fakes.
 *
 * @param fixture Unused.
 */
static void management_before(void *fixture)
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
static void management_after(void *fixture)
{
	ARG_UNUSED(fixture);

	zassert_equal(fake_credential.open_depth, 0, "a relying party is left open");
}

ZTEST_SUITE(security_key_credential_management, NULL, NULL, management_before, management_after,
	    NULL);

/** @verifies FR-14 */
ZTEST(security_key_credential_management, test_parameters_are_decoded)
{
	struct security_key_ctap_credential_management request;

	zassert_equal(security_key_ctap_decode_credential_management(
			      management_vector_enumerate_credentials,
			      sizeof(management_vector_enumerate_credentials), &request),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(request.subcommand,
		      SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN);
	zassert_not_null(request.relying_party_id_hash);
	zassert_equal(request.relying_party_id_hash[0], 0x77U);
	zassert_equal(request.subcommand_parameters.size, 2U + 2U + 32U, "{1: 32 bytes}");
	zassert_true(request.pin_auth.protocol_present);
	zassert_equal(request.pin_auth.parameter.size, 16U);

	zassert_equal(security_key_ctap_decode_credential_management(
			      management_vector_update_user, sizeof(management_vector_update_user),
			      &request),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(request.subcommand, SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_UPDATE_USER);
	zassert_equal(request.credential_id.size, SECURITY_KEY_CREDENTIAL_ID_SIZE);
	zassert_equal(request.credential_id.data[0], 0xabU);
	zassert_true(request.user_present);
	zassert_equal(request.user.id.size, 2U);
	zassert_mem_equal(request.user.name.data, "a", 1U);
	zassert_mem_equal(request.user.display_name.data, "A", 1U);
	zassert_is_null(request.relying_party_id_hash);
}

ZTEST(security_key_credential_management, test_malformed_parameters_are_refused)
{
	static const struct {
		uint8_t bytes[8];
		size_t size;
		enum security_key_ctap_status status;
	} cases[] = {
		/* No subCommand; an rpIDHash of 1 byte; a descriptor without "type"; a user
		 * without "id"; subCommandParams as an array.
		 */
		{{0xa1, 0x03, 0x02}, 3U, SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{0xa2, 0x01, 0x04, 0x02, 0xa1, 0x01, 0x41, 0x00},
		 8U,
		 SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH},
		{{0xa2, 0x01, 0x06, 0x02, 0xa1, 0x02, 0xa0},
		 7U,
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{0xa2, 0x01, 0x07, 0x02, 0xa1, 0x03, 0xa0},
		 7U,
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{0xa2, 0x01, 0x04, 0x02, 0x80}, 5U, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE},
	};
	struct security_key_ctap_credential_management request;

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(security_key_ctap_decode_credential_management(
				      cases[index].bytes, cases[index].size, &request),
			      cases[index].status, "case %zu", index);
	}
}

/** @verifies FR-14 */
ZTEST(security_key_credential_management, test_results_are_canonical)
{
	static const uint8_t hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE] = {
		[0 ... SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE - 1] = 0x77};
	static const uint8_t credential_id[SECURITY_KEY_CREDENTIAL_ID_SIZE] = {
		[0 ... SECURITY_KEY_CREDENTIAL_ID_SIZE - 1] = 0xab};
	static const uint8_t user_id[] = {0x01, 0x02};
	static const uint8_t authenticator_data[37] = {[0 ... 36] = 0x5a};
	static const uint8_t signature[] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
	const struct security_key_ctap_user_entity user = {
		.id = user_id,
		.id_size = sizeof(user_id),
		.name = (const uint8_t *)"a",
		.name_size = 1U,
		.display_name = (const uint8_t *)"A",
		.display_name_size = 1U,
	};
	const struct security_key_ctap_assertion assertion = {
		.credential_id = credential_id,
		.credential_id_size = sizeof(credential_id),
		.authenticator_data = authenticator_data,
		.authenticator_data_size = sizeof(authenticator_data),
		.signature = signature,
		.signature_size = sizeof(signature),
		.user = &user,
		.number_of_credentials = 2U,
	};
	uint8_t public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	size_t length = 0U;

	public_key[0] = SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED;
	for (size_t index = 1U; index < sizeof(public_key); index++) {
		public_key[index] = (uint8_t)index;
	}

	zassert_ok(security_key_ctap_write_credentials_metadata(3U, 7U, test_response,
								sizeof(test_response), &length));
	zassert_equal(length, sizeof(management_vector_metadata_result));
	zassert_mem_equal(test_response, management_vector_metadata_result, length);

	zassert_ok(security_key_ctap_write_managed_relying_party(
		(const uint8_t *)"example.com", strlen("example.com"), hash, 2U, test_response,
		sizeof(test_response), &length));
	zassert_equal(length, sizeof(management_vector_relying_party_result));
	zassert_mem_equal(test_response, management_vector_relying_party_result, length);

	zassert_ok(security_key_ctap_write_managed_credential(
		&user, credential_id, sizeof(credential_id), public_key, 3U,
		SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL_WITH_ID_LIST, test_response,
		sizeof(test_response), &length));
	zassert_equal(length, sizeof(management_vector_credential_result));
	zassert_mem_equal(test_response, management_vector_credential_result, length);

	zassert_ok(security_key_ctap_write_get_assertion_result(&assertion, test_response,
								sizeof(test_response), &length));
	zassert_equal(length, sizeof(management_vector_assertion_result));
	zassert_mem_equal(test_response, management_vector_assertion_result, length);

	zassert_equal(
		security_key_ctap_write_credentials_metadata(3U, 7U, test_response, 4U, &length),
		-ENOMEM);
}

/** @verifies FR-14 */
ZTEST(security_key_credential_management, test_metadata_counts_the_records)
{
	uint8_t expected[8];
	size_t length = 0U;

	test_save(0x01U, 0x01U, NULL);
	test_save(0x01U, 0x02U, NULL);
	test_save(0x02U, 0x01U, NULL);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA, NULL),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_ok(security_key_ctap_write_credentials_metadata(
		3U, SECURITY_KEY_STORE_RECORD_COUNT - 3U, expected, sizeof(expected), &length));
	test_assert_result(expected, length);

	/* The tag covers the subcommand alone; the token must have no relying party. */
	zassert_equal(fake_client_pin.management_size, 1U);
	zassert_equal(fake_client_pin.management_message[0],
		      SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA);
	zassert_is_null(fake_client_pin.management_relying_party_id_hash);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_HEALTHY);
}

/** @verifies FR-14 */
ZTEST(security_key_credential_management, test_relying_parties_are_enumerated_once_each)
{
	uint8_t hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	uint8_t expected[64];
	size_t length = 0U;
	const uint8_t one = 0x01U;
	const uint8_t two = 0x02U;

	test_save(0x01U, 0x01U, NULL);
	test_save(0x02U, 0x01U, NULL);
	test_save(0x01U, 0x02U, NULL);

	/* The relying party of the latest credential first, with totalRPs. */
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_BEGIN, NULL),
		SECURITY_KEY_CTAP_STATUS_OK);
	(void)memset(hash, 0x01, sizeof(hash));
	zassert_ok(security_key_ctap_write_managed_relying_party(&one, 1U, hash, 2U, expected,
								 sizeof(expected), &length));
	test_assert_result(expected, length);
	zassert_is_null(fake_client_pin.management_relying_party_id_hash);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT, NULL),
		      SECURITY_KEY_CTAP_STATUS_OK);
	(void)memset(hash, 0x02, sizeof(hash));
	zassert_ok(security_key_ctap_write_managed_relying_party(&two, 1U, hash, 0U, expected,
								 sizeof(expected), &length));
	test_assert_result(expected, length);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT, NULL),
		      SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
}

/** @verifies FR-14 */
ZTEST(security_key_credential_management, test_credentials_of_a_relying_party_are_enumerated)
{
	/* totalCredentials (9): 2. */
	static const uint8_t total[] = {0x09, 0x02};
	const struct test_parameters parameters = {.relying_party = 0x01U};
	uint8_t first[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t second[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_save(0x01U, 0x01U, first);
	test_save(0x02U, 0x01U, NULL);
	test_save(0x01U, 0x02U, second);

	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parameters),
		SECURITY_KEY_CTAP_STATUS_OK);
	/* The latest first: its ID, the public key derived again, totalCredentials 2. */
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_contains(second, sizeof(second)), "the latest credential");
	zassert_false(test_contains(first, sizeof(first)));
	zassert_true(test_contains(total, sizeof(total)), "totalCredentials 2");
	zassert_equal(test_response[test_response_length - 2U], 0x0aU, "credProtect last");
	zassert_equal(test_response[test_response_length - 1U],
		      SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL);
	zassert_equal(fake_credential.opened_hash[0], 0x01U);

	/* The tag covers the subcommand then subCommandParams, and binds the relying party. */
	zassert_equal(fake_client_pin.management_message[0],
		      SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN);
	zassert_equal(fake_client_pin.management_size, 1U + 2U + 2U + 32U);
	zassert_not_null(fake_client_pin.management_relying_party_id_hash);
	zassert_equal(fake_client_pin.management_relying_party_id_hash[0], 0x01U);

	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT,
			    NULL),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_false(test_contains(total, sizeof(total)), "no total");
	zassert_true(test_contains(first, sizeof(first)));
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT,
			    NULL),
		SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
}

ZTEST(security_key_credential_management, test_enumeration_gives_the_protection)
{
	const struct test_parameters parameters = {.relying_party = 0x05U};
	struct security_key_resident resident = {0};

	(void)memset(resident.id, 0x07, sizeof(resident.id));
	resident.id[SECURITY_KEY_CREDENTIAL_ID_FLAGS] =
		SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE |
		security_key_credential_protection_flags(SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED);
	(void)memset(resident.relying_party_id_hash, 0x05, sizeof(resident.relying_party_id_hash));
	resident.user_id_size = 1U;
	zassert_ok(security_key_resident_save(&resident));

	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parameters),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_response[test_response_length - 2U], 0x0aU);
	zassert_equal(test_response[test_response_length - 1U],
		      SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED);
}

ZTEST(security_key_credential_management, test_enumerations_need_their_series)
{
	static const uint8_t get_info[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};
	const struct test_parameters parameters = {.relying_party = 0x01U};

	test_save(0x01U, 0x01U, NULL);
	test_save(0x01U, 0x02U, NULL);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT, NULL),
		      SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	/* Another command ends the series. */
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parameters),
		SECURITY_KEY_CTAP_STATUS_OK);
	(void)security_key_ctap_start(&test_context, get_info, sizeof(get_info), test_response,
				      sizeof(test_response), &test_response_length);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT,
			    NULL),
		SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	/* So do its time, the end of its token, and the next of another enumeration. */
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parameters),
		SECURITY_KEY_CTAP_STATUS_OK);
	k_sleep(K_MSEC(SECURITY_KEY_CTAP_STATEFUL_TIMEOUT_MS + 1000));
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT,
			    NULL),
		SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parameters),
		SECURITY_KEY_CTAP_STATUS_OK);
	fake_client_pin.token_alive = false;
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT,
			    NULL),
		SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
	fake_client_pin.token_alive = true;

	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parameters),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT, NULL),
		      SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
}

ZTEST(security_key_credential_management, test_empty_area_has_nothing_to_enumerate)
{
	const struct test_parameters parameters = {.relying_party = 0x01U};
	const struct test_parameters without_hash = {.user_id = (const uint8_t *)"u",
						     .user_id_size = 1U};

	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_BEGIN, NULL),
		SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parameters),
		SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &without_hash),
		SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	zassert_equal(test_response_length, 1U);
}

ZTEST(security_key_credential_management, test_refused_token_answers_with_its_status)
{
	test_save(0x01U, 0x01U, NULL);
	fake_client_pin.management_status = SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA, NULL),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	zassert_equal(test_response_length, 1U);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_BEGIN, NULL),
		SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT, NULL),
		      SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
}

/** @verifies FR-14 */
ZTEST(security_key_credential_management, test_credential_is_deleted)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t unknown[SECURITY_KEY_CREDENTIAL_ID_SIZE] = {0x99};
	const struct test_parameters parameters = {.credential_id = id};
	const struct test_parameters other = {.credential_id = unknown};
	const struct test_parameters none = {.relying_party = 0x01U};
	struct security_key_resident resident;
	size_t index = 0U;

	test_save(0x01U, 0x01U, id);

	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL, &parameters),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_response_length, 1U);
	zassert_equal(fake_client_pin.management_relying_party_id_hash[0], 0x01U,
		      "the token is checked for the relying party of the credential");
	zassert_equal(security_key_resident_find_id(id, sizeof(id), &index, &resident), -ENOENT);

	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL, &other),
		SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	zassert_is_null(fake_client_pin.management_relying_party_id_hash);
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL, &none),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
}

/** @verifies FR-14 */
ZTEST(security_key_credential_management, test_user_names_are_updated)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	const uint8_t user = 0x01U;
	const uint8_t other_user = 0x02U;
	const struct test_parameters parameters = {
		.credential_id = id, .user_id = &user, .user_id_size = 1U, .user_name = "renamed"};
	const struct test_parameters other = {
		.credential_id = id, .user_id = &other_user, .user_id_size = 1U};
	const struct test_parameters no_user = {.credential_id = id};
	struct security_key_resident resident;
	size_t index = 0U;

	test_save(0x01U, 0x01U, id);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_UPDATE_USER, &parameters),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_ok(security_key_resident_find_id(id, sizeof(id), &index, &resident));
	zassert_equal(resident.user_name_size, strlen("renamed"));
	zassert_mem_equal(resident.user_name, "renamed", strlen("renamed"));
	zassert_equal(resident.user_display_name_size, 0U);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_UPDATE_USER, &other),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_UPDATE_USER, &no_user),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
}

ZTEST(security_key_credential_management, test_other_requests_are_refused)
{
	const struct test_parameters long_parameters = {
		.padding = SECURITY_KEY_CREDENTIAL_MANAGEMENT_PARAMETERS_SIZE_MAX};
	static const uint8_t malformed[] = {SECURITY_KEY_CTAP_COMMAND_CREDENTIAL_MANAGEMENT, 0x80};

	zassert_equal(test_manage(0x08U, NULL), SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA, &long_parameters),
		SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);
	zassert_equal(security_key_ctap_start(&test_context, malformed, sizeof(malformed),
					      test_response, sizeof(test_response),
					      &test_response_length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE);
	zassert_equal(fake_client_pin.management_count, 0U);
}

ZTEST(security_key_credential_management, test_faults_clear_the_health)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	const struct test_parameters parameters = {.relying_party = 0x01U};
	const struct test_parameters deletion = {.credential_id = id};

	test_save(0x01U, 0x01U, id);

	fake_credential.public_key_result = -EIO;
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parameters),
		SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_FAULTY);
	fake_credential.public_key_result = 0;

	fake_store.write_result = -EIO;
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL, &deletion),
		SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_FAULTY);
	fake_store.write_result = 0;

	/* A unit without its secure element: not a fault. */
	fake_store.read_result = -EPERM;
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA, NULL),
		      SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_UNCHANGED);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL, &deletion),
		SECURITY_KEY_CTAP_STATUS_OTHER);
}
