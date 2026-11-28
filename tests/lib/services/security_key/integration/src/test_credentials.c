/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security key service: registrations and authentications with the
 * crypto service on the STSAFE-A120 emulator. The tests play the host, which checks the
 * authenticator data and verifies the signatures with PSA as a relying party would, and the
 * application, which confirms the user presence.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <zcbor_decode.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/security_key.h>

#include "fake_security_key_hid.h"
#include "security_key_cbor.h"
#include "security_key_credential.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"
#include "security_key_ctaphid.h"
#include "security_key_test.h"

/* Relying parties of the tests. */
#define TEST_RELYING_PARTY       "example.com"
#define TEST_OTHER_RELYING_PARTY "other.example"

/* Offset of the flags in the authenticator data. */
#define TEST_FLAGS 32U

/* Offset of the credential ID length in the authenticator data of a new credential. */
#define TEST_CREDENTIAL_ID_LENGTH (SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN + 16U)

/* A registration seen by the host. */
struct test_registration {
	/* Credential ID. */
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	/* Public key: 0x04, X, Y. */
	uint8_t public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
};

/* A credential list of the tests. */
struct test_list {
	/* Credential IDs. */
	const uint8_t *ids[2];
	/* Size of each credential ID. */
	size_t sizes[2];
	/* Number of credential IDs. */
	size_t count;
};

/* Channel of the host. */
static uint32_t test_channel;

/* Request written by the tests. */
static uint8_t test_request[512];

/* Authenticator data and client data hash, as the host verifies them. */
static uint8_t test_signed[SECURITY_KEY_CTAP_SIGNED_DATA_SIZE_MAX];

/**
 * @brief Client data hash of a test.
 *
 * @param[out] hash Hash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE bytes.
 * @param seed First byte of the pattern.
 */
static void test_client_data_hash(uint8_t *hash, uint8_t seed)
{
	for (size_t index = 0U; index < SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE; index++) {
		hash[index] = (uint8_t)(seed + index);
	}
}

/**
 * @brief Write a credential list: descriptors of type "public-key".
 *
 * @param writer Writer.
 * @param list Credential IDs.
 */
static void test_put_list(struct security_key_cbor_writer *writer, const struct test_list *list)
{
	security_key_cbor_start_array(writer, list->count);
	for (size_t index = 0U; index < list->count; index++) {
		security_key_cbor_start_map(writer, 2U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "id");
		security_key_cbor_put_bytes(writer, list->ids[index], list->sizes[index]);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "type");
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "public-key");
	}
}

/**
 * @brief Send authenticatorMakeCredential.
 *
 * @param relying_party Relying party identifier.
 * @param hash Client data hash.
 * @param exclude Exclude list, or NULL.
 */
static void test_send_make_credential(const char *relying_party, const uint8_t *hash,
				      const struct test_list *exclude)
{
	static const uint8_t user_id[] = {0x75, 0x73, 0x65, 0x72};
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	test_request[0] = SECURITY_KEY_CTAP_COMMAND_MAKE_CREDENTIAL;
	security_key_cbor_writer_init(&writer, &test_request[1], sizeof(test_request) - 1U);
	security_key_cbor_start_map(&writer, (exclude != NULL) ? 5U : 4U);
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_bytes(&writer, hash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE);
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_text(&writer, relying_party, strlen(relying_party));
	security_key_cbor_put_unsigned(&writer, 3U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_bytes(&writer, user_id, sizeof(user_id));
	security_key_cbor_put_unsigned(&writer, 4U);
	security_key_cbor_start_array(&writer, 1U);
	security_key_cbor_start_map(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "alg");
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_ALGORITHM_ES256);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
	if (exclude != NULL) {
		security_key_cbor_put_unsigned(&writer, 5U);
		test_put_list(&writer, exclude);
	}
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request,
			       1U + length);
}

/**
 * @brief Send authenticatorGetAssertion.
 *
 * @param relying_party Relying party identifier.
 * @param hash Client data hash.
 * @param allow Allow list.
 * @param user_presence Ask for the user presence: the "up" option otherwise false.
 */
static void test_send_get_assertion(const char *relying_party, const uint8_t *hash,
				    const struct test_list *allow, bool user_presence)
{
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	test_request[0] = SECURITY_KEY_CTAP_COMMAND_GET_ASSERTION;
	security_key_cbor_writer_init(&writer, &test_request[1], sizeof(test_request) - 1U);
	security_key_cbor_start_map(&writer, user_presence ? 3U : 4U);
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_text(&writer, relying_party, strlen(relying_party));
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_put_bytes(&writer, hash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE);
	security_key_cbor_put_unsigned(&writer, 3U);
	test_put_list(&writer, allow);
	if (!user_presence) {
		security_key_cbor_put_unsigned(&writer, 5U);
		security_key_cbor_start_map(&writer, 1U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "up");
		security_key_cbor_put_bool(&writer, false);
	}
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request,
			       1U + length);
}

/**
 * @brief Confirm the user presence that the service asks for, and receive the response.
 */
static void test_confirm_and_receive(void)
{
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	security_key_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_CBOR);
}

/**
 * @brief Convert a DER signature to the raw form of PSA.
 *
 * @param der DER signature.
 * @param size Size of the DER signature.
 * @param[out] raw Raw signature: r then s, 32 bytes each.
 */
static void test_der_to_raw(const uint8_t *der, size_t size, uint8_t *raw)
{
	size_t offset = 2U;

	zassert_true(size >= 8U);
	zassert_equal(der[0], 0x30);
	zassert_equal(der[1], size - 2U);
	(void)memset(raw, 0, SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE);

	for (size_t part = 0U; part < 2U; part++) {
		size_t length;

		zassert_equal(der[offset], 0x02);
		length = der[offset + 1U];
		offset += 2U;
		if ((length == 33U) && (der[offset] == 0U)) {
			offset++;
			length--;
		}
		zassert_true(length <= 32U);
		(void)memcpy(&raw[(part * 32U) + (32U - length)], &der[offset], length);
		offset += length;
	}
	zassert_equal(offset, size);
}

/**
 * @brief Verify a signature over the authenticator data and the client data hash, as a relying
 * party does.
 *
 * @param public_key Public key of the credential: 0x04, X, Y.
 * @param data Authenticator data.
 * @param data_size Size of the authenticator data.
 * @param hash Client data hash.
 * @param der DER signature.
 * @param der_size Size of the signature.
 */
static void test_verify(const uint8_t *public_key, const uint8_t *data, size_t data_size,
			const uint8_t *hash, const uint8_t *der, size_t der_size)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t raw[SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE];
	psa_key_id_t key = PSA_KEY_ID_NULL;

	(void)memcpy(test_signed, data, data_size);
	(void)memcpy(&test_signed[data_size], hash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE);
	test_der_to_raw(der, der_size, raw);

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	zassert_equal(
		psa_import_key(&attributes, public_key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE, &key),
		PSA_SUCCESS);
	zassert_equal(psa_verify_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), test_signed,
					 data_size + SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE, raw,
					 sizeof(raw)),
		      PSA_SUCCESS, "signature does not verify");
	(void)psa_destroy_key(key);
}

/**
 * @brief Check the rpIdHash of authenticator data.
 *
 * @param data Authenticator data.
 * @param relying_party Relying party identifier.
 */
static void test_assert_relying_party(const uint8_t *data, const char *relying_party)
{
	uint8_t hash[32];
	size_t length = 0U;

	zassert_equal(psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)relying_party,
				       strlen(relying_party), hash, sizeof(hash), &length),
		      PSA_SUCCESS);
	zassert_mem_equal(data, hash, sizeof(hash));
}

/**
 * @brief Register a credential on a relying party, check its attestation object, and keep it.
 *
 * @param relying_party Relying party identifier.
 * @param[out] registration The credential.
 */
static void test_register(const char *relying_party, struct test_registration *registration)
{
	const uint8_t *const response = security_key_test_received.data;
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];
	struct zcbor_string format;
	struct zcbor_string data;
	struct zcbor_string signature;
	struct zcbor_string key;
	int32_t algorithm = 0;
	uint32_t index = 0U;

	test_client_data_hash(hash, 0x10U);
	test_send_make_credential(relying_party, hash, NULL);
	test_confirm_and_receive();

	zassert_equal(response[0], SECURITY_KEY_CTAP_STATUS_OK, "status 0x%02x", response[0]);
	ZCBOR_STATE_D(state, 3, &response[1], security_key_test_received.length - 1U, 1, 0);
	zassert_true(zcbor_map_start_decode(state));
	zassert_true(zcbor_uint32_expect(state, 1U));
	zassert_true(zcbor_tstr_decode(state, &format));
	zassert_true((format.len == 6U) && (memcmp(format.value, "packed", 6U) == 0));
	zassert_true(zcbor_uint32_expect(state, 2U));
	zassert_true(zcbor_bstr_decode(state, &data));
	zassert_true(zcbor_uint32_decode(state, &index) && (index == 3U));
	zassert_true(zcbor_map_start_decode(state));
	zassert_true(zcbor_tstr_decode(state, &key));
	zassert_true(zcbor_int32_decode(state, &algorithm));
	zassert_equal(algorithm, SECURITY_KEY_CTAP_ALGORITHM_ES256);
	zassert_true(zcbor_tstr_decode(state, &key));
	zassert_true(zcbor_bstr_decode(state, &signature));

	/* rpIdHash, UP and AT, counter 0, the AAGUID, the credential ID and its COSE key. */
	test_assert_relying_party(data.value, relying_party);
	zassert_equal(data.value[TEST_FLAGS], SECURITY_KEY_CTAP_FLAG_USER_PRESENT |
						      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL);
	zassert_equal(sys_get_be32(&data.value[TEST_FLAGS + 1U]), 0U);
	zassert_mem_equal(&data.value[SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN],
			  security_key_ctap_aaguid(), SECURITY_KEY_CTAP_AAGUID_SIZE);
	zassert_equal(sys_get_be16(&data.value[TEST_CREDENTIAL_ID_LENGTH]),
		      SECURITY_KEY_CREDENTIAL_ID_SIZE);
	(void)memcpy(registration->id, &data.value[TEST_CREDENTIAL_ID_LENGTH + 2U],
		     SECURITY_KEY_CREDENTIAL_ID_SIZE);
	/* COSE key {1: 2, 3: -7, -1: 1, -2: x, -3: y}: x after 10 bytes, y after 3 more. */
	registration->public_key[0] = 0x04U;
	(void)memcpy(
		&registration->public_key[1],
		&data.value[TEST_CREDENTIAL_ID_LENGTH + 2U + SECURITY_KEY_CREDENTIAL_ID_SIZE + 10U],
		32U);
	(void)memcpy(&registration->public_key[33],
		     &data.value[TEST_CREDENTIAL_ID_LENGTH + 2U + SECURITY_KEY_CREDENTIAL_ID_SIZE +
				 10U + 32U + 3U],
		     32U);

	/* The packed self attestation: signed with the key of the credential itself. */
	test_verify(registration->public_key, data.value, data.len, hash, signature.value,
		    signature.len);
}

/**
 * @brief Check an assertion: its credential, its authenticator data and its signature.
 *
 * @param relying_party Relying party identifier.
 * @param registration Expected credential.
 * @param hash Client data hash of the request.
 * @param flags Expected flags.
 */
static void test_assert_assertion(const char *relying_party,
				  const struct test_registration *registration, const uint8_t *hash,
				  uint8_t flags)
{
	const uint8_t *const response = security_key_test_received.data;
	struct zcbor_string key;
	struct zcbor_string id;
	struct zcbor_string type;
	struct zcbor_string data;
	struct zcbor_string signature;

	zassert_equal(response[0], SECURITY_KEY_CTAP_STATUS_OK, "status 0x%02x", response[0]);
	ZCBOR_STATE_D(state, 3, &response[1], security_key_test_received.length - 1U, 1, 0);
	zassert_true(zcbor_map_start_decode(state));
	zassert_true(zcbor_uint32_expect(state, 1U));
	zassert_true(zcbor_map_start_decode(state));
	zassert_true(zcbor_tstr_decode(state, &key));
	zassert_true(zcbor_bstr_decode(state, &id));
	zassert_true(zcbor_tstr_decode(state, &key));
	zassert_true(zcbor_tstr_decode(state, &type));
	zassert_true(zcbor_map_end_decode(state));
	zassert_true(zcbor_uint32_expect(state, 2U));
	zassert_true(zcbor_bstr_decode(state, &data));
	zassert_true(zcbor_uint32_expect(state, 3U));
	zassert_true(zcbor_bstr_decode(state, &signature));

	zassert_equal(id.len, SECURITY_KEY_CREDENTIAL_ID_SIZE);
	zassert_mem_equal(id.value, registration->id, SECURITY_KEY_CREDENTIAL_ID_SIZE);
	zassert_equal(data.len, SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN);
	test_assert_relying_party(data.value, relying_party);
	zassert_equal(data.value[TEST_FLAGS], flags);
	test_verify(registration->public_key, data.value, data.len, hash, signature.value,
		    signature.len);
}

/**
 * @brief A list of one credential.
 *
 * @param registration The credential.
 *
 * @return The list.
 */
static struct test_list test_list_of(const struct test_registration *registration)
{
	const struct test_list list = {
		.ids = {registration->id},
		.sizes = {SECURITY_KEY_CREDENTIAL_ID_SIZE},
		.count = 1U,
	};

	return list;
}

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *credentials_setup(void)
{
	security_key_test_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired and configured, a configured interface,
 * and a channel of the host.
 *
 * @param fixture Unused.
 */
static void credentials_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_security_key_hid_set_ready(false);
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	fake_security_key_hid_reset();
	security_key_test_new_secure_element(true, true);
	fake_security_key_hid_set_ready(true);
	k_sleep(K_MSEC(20));
	test_channel = security_key_test_allocate_channel();
}

ZTEST_SUITE(security_key_credentials, NULL, credentials_setup, credentials_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_credentials, test_registered_credential_authenticates)
{
	struct test_registration registration = {0};
	const struct test_list allow = test_list_of(&registration);
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];

	test_register(TEST_RELYING_PARTY, &registration);

	test_client_data_hash(hash, 0x60U);
	test_send_get_assertion(TEST_RELYING_PARTY, hash, &allow, true);
	test_confirm_and_receive();

	test_assert_assertion(TEST_RELYING_PARTY, &registration, hash,
			      SECURITY_KEY_CTAP_FLAG_USER_PRESENT);
}

/** @verifies FR-14 */
ZTEST(security_key_credentials, test_credential_of_another_relying_party_is_unknown)
{
	struct test_registration registration = {0};
	const struct test_list allow = test_list_of(&registration);
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];

	test_register(TEST_RELYING_PARTY, &registration);

	test_client_data_hash(hash, 0x61U);
	test_send_get_assertion(TEST_OTHER_RELYING_PARTY, hash, &allow, true);

	/* Answered at once, without the user. */
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	security_key_test_assert_cbor_status(test_channel, SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	zassert_equal(security_key_test_received.keepalives, 0U);
}

ZTEST(security_key_credentials, test_forged_credential_id_is_unknown)
{
	struct test_registration registration = {0};
	const struct test_list allow = test_list_of(&registration);
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];

	test_register(TEST_RELYING_PARTY, &registration);
	/* One bit of the nonce changed: the tag no longer checks. */
	registration.id[5] ^= 0x01U;

	test_client_data_hash(hash, 0x62U);
	test_send_get_assertion(TEST_RELYING_PARTY, hash, &allow, true);

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	security_key_test_assert_cbor_status(test_channel, SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
}

/** @verifies FR-14 */
ZTEST(security_key_credentials, test_excluded_credential_waits_for_the_user)
{
	struct test_registration registration = {0};
	const struct test_list exclude = test_list_of(&registration);
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];

	test_register(TEST_RELYING_PARTY, &registration);

	test_client_data_hash(hash, 0x63U);
	test_send_make_credential(TEST_RELYING_PARTY, hash, &exclude);
	test_confirm_and_receive();

	security_key_test_assert_cbor_status(test_channel,
					     SECURITY_KEY_CTAP_STATUS_CREDENTIAL_EXCLUDED);
}

ZTEST(security_key_credentials, test_silent_assertion_has_no_user_presence)
{
	struct test_registration registration = {0};
	const struct test_list allow = test_list_of(&registration);
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];

	test_register(TEST_RELYING_PARTY, &registration);

	test_client_data_hash(hash, 0x64U);
	test_send_get_assertion(TEST_RELYING_PARTY, hash, &allow, false);

	/* No confirmation asked: the assertion comes at once, without the UP flag. */
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	zassert_equal(security_key_test_received.keepalives, 0U);
	test_assert_assertion(TEST_RELYING_PARTY, &registration, hash, 0U);
}

ZTEST(security_key_credentials, test_master_secret_is_made_once)
{
	const psa_key_id_t slot =
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(SECURITY_KEY_CREDENTIAL_SECRET_SLOT);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	struct test_registration first = {0};
	struct test_registration second = {0};
	struct test_list allow;
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];

	zassert_equal(tessera_crypto_get_key_attributes(slot, &attributes),
		      PSA_ERROR_INVALID_HANDLE, "a new secure element holds no secret");

	test_register(TEST_RELYING_PARTY, &first);
	zassert_equal(tessera_crypto_get_key_attributes(slot, &attributes), PSA_SUCCESS);
	zassert_equal(psa_get_key_type(&attributes), PSA_KEY_TYPE_DERIVE);
	test_register(TEST_RELYING_PARTY, &second);

	/* Two credentials of one relying party: distinct, and both on the badge. */
	zassert_true(memcmp(first.id, second.id, sizeof(first.id)) != 0);
	allow = test_list_of(&second);
	test_client_data_hash(hash, 0x65U);
	test_send_get_assertion(TEST_RELYING_PARTY, hash, &allow, true);
	test_confirm_and_receive();
	test_assert_assertion(TEST_RELYING_PARTY, &second, hash,
			      SECURITY_KEY_CTAP_FLAG_USER_PRESENT);

	allow.ids[0] = first.id;
	test_send_get_assertion(TEST_RELYING_PARTY, hash, &allow, true);
	test_confirm_and_receive();
	test_assert_assertion(TEST_RELYING_PARTY, &first, hash,
			      SECURITY_KEY_CTAP_FLAG_USER_PRESENT);
}

ZTEST(security_key_credentials, test_unit_that_cannot_hold_credentials_refuses_them)
{
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];
	static const bool paired[] = {true, false};

	test_client_data_hash(hash, 0x66U);

	for (size_t index = 0U; index < ARRAY_SIZE(paired); index++) {
		/* Paired but not configured, then not paired at all. */
		security_key_test_new_secure_element(paired[index], false);
		test_send_make_credential(TEST_RELYING_PARTY, hash, NULL);
		zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
		security_key_test_assert_cbor_status(test_channel, SECURITY_KEY_CTAP_STATUS_OTHER);
		zassert_equal(security_key_test_received.keepalives, 0U, "no user asked");
		zassert_true(security_key_test_wait_for_health(true), "not a fault");
	}
}

ZTEST(security_key_credentials, test_fault_of_the_secure_element_clears_the_health)
{
	struct test_registration registration = {0};
	uint8_t hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];

	test_client_data_hash(hash, 0x67U);
	stsafe_a120_emulator_refuse_next_transfers(security_key_test_emulator, 1000U);

	test_send_make_credential(TEST_RELYING_PARTY, hash, NULL);
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_FAULT_TIMEOUT));
	security_key_test_assert_cbor_status(test_channel, SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_true(security_key_test_wait_for_health(false));
	stsafe_a120_emulator_refuse_next_transfers(security_key_test_emulator, 0U);

	/* The secure element answers again: the next registration restores the health. */
	security_key_test_new_secure_element(true, true);
	test_register(TEST_RELYING_PARTY, &registration);
	zassert_true(security_key_test_wait_for_health(true));
}
