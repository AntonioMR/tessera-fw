/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security key service: authenticatorClientPIN over the FIDO HID
 * interface, with the PIN in the FIDO area of the emulated STSAFE-A120, the pinUvAuthToken in
 * registrations and authentications, the discoverable credentials, their management,
 * authenticatorReset, the erase of the user data, and the extensions credProtect and hmac-secret.
 * The tests play the
 * platform: its key agreement key is a PSA key, and its side of the PIN/UV auth protocols uses the
 * functions of the service, checked against reference vectors in test_pin.c.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/security_key.h>
#include <tessera/security_log.h>
#include <tessera/test/security_log_reports.h>
#include <tessera/user_data_erase.h>

#include "fake_security_key_hid.h"
#include "security_key_cbor.h"
#include "security_key_client_pin.h"
#include "security_key_credential.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"
#include "security_key_ctaphid.h"
#include "security_key_pin_protocol.h"
#include "security_key_store.h"
#include "security_key_test.h"

/* Keys of the parameters of authenticatorClientPIN. */
#define TEST_KEY_PROTOCOL           0x01U
#define TEST_KEY_SUBCOMMAND         0x02U
#define TEST_KEY_KEY_AGREEMENT      0x03U
#define TEST_KEY_PARAMETER          0x04U
#define TEST_KEY_NEW_PIN_ENCRYPTED  0x05U
#define TEST_KEY_PIN_HASH_ENCRYPTED 0x06U
#define TEST_KEY_PERMISSIONS        0x09U
#define TEST_KEY_RELYING_PARTY_ID   0x0AU

/* Offsets in the response of getKeyAgreement: status, {1: {1: 2, 3: -25, -1: 1, -2: x, -3: y}}. */
#define TEST_KEY_AGREEMENT_RESPONSE_SIZE 81U
#define TEST_KEY_AGREEMENT_X             14U
#define TEST_KEY_AGREEMENT_Y             49U

/* Offsets in the response of getPINRetries: status, {3: retries, 4: powerCycleState}. */
#define TEST_RETRIES_RESPONSE_SIZE 6U
#define TEST_RETRIES               3U
#define TEST_POWER_CYCLE_STATE     5U

/* Offset of the encrypted token in a response: status, {2: bytes of one length byte}. */
#define TEST_TOKEN_ENCRYPTED 5U

/* Longest padded PIN that the tests encrypt: one block more than a padded PIN. */
#define TEST_PADDED_SIZE_MAX                                                                       \
	(SECURITY_KEY_CLIENT_PIN_PADDED_SIZE + SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE)

/* CBOR simple value true. */
#define TEST_CBOR_TRUE 0xf5U

/* A subcommand that does not exist. */
#define TEST_UNKNOWN_SUBCOMMAND 0x08U

/* Offset of the flags in the response of a registration: status, attestation object head. */
#define TEST_REGISTRATION_FLAGS (1U + 12U + 32U)

/* Offset of the credential ID in the response of a registration. */
#define TEST_REGISTRATION_ID (1U + 12U + SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN + 16U + 2U)

/* Offset of the flags in the response of an assertion with a credential ID of 34 bytes. */
#define TEST_ASSERTION_FLAGS (1U + 8U + SECURITY_KEY_CREDENTIAL_ID_SIZE + 17U + 2U + 32U)

/* Keys of the parameters of authenticatorConfig. */
#define TEST_CONFIG_KEY_SUBCOMMAND 0x01U
#define TEST_CONFIG_KEY_PARAMETERS 0x02U
#define TEST_CONFIG_KEY_PROTOCOL   0x03U
#define TEST_CONFIG_KEY_PARAMETER  0x04U

/* The message that the tag of authenticatorConfig covers: 32 x 0xff, the command, the subcommand.
 */
#define TEST_CONFIG_PADDING_SIZE      32U
#define TEST_CONFIG_MESSAGE_HEAD_SIZE (TEST_CONFIG_PADDING_SIZE + 2U)

/* Longest byte string that test_configure() puts in subCommandParams. */
#define TEST_CONFIG_PARAMETERS_SIZE_MAX 80U

/* Byte string of the longest subCommandParams accepted: {1: 60 bytes}, 64 bytes in all. */
#define TEST_CONFIG_PARAMETERS_ACCEPTED 60U

/* Relying parties of the tests. */
#define TEST_RELYING_PARTY       "example.com"
#define TEST_OTHER_RELYING_PARTY "other.example"

/* The PIN of the tests, and others. */
#define TEST_PIN       "1234"
#define TEST_WRONG_PIN "0000"
#define TEST_NEW_PIN   "56789"

/* A ClientPIN request of the platform. */
struct test_request {
	/* subCommand. */
	uint32_t subcommand;
	/* Write pinUvAuthProtocol: the protocol of the platform. */
	bool protocol;
	/* Write keyAgreement: the public key of the platform. */
	bool key_agreement;
	/* pinUvAuthParam, or NULL. */
	const uint8_t *parameter;
	/* Size of pinUvAuthParam. */
	size_t parameter_size;
	/* newPinEnc, or NULL. */
	const uint8_t *new_pin;
	/* Size of newPinEnc. */
	size_t new_pin_size;
	/* pinHashEnc, or NULL. */
	const uint8_t *pin_hash;
	/* Size of pinHashEnc. */
	size_t pin_hash_size;
	/* Write permissions. */
	bool permissions_present;
	/* permissions. */
	uint32_t permissions;
	/* rpId, or NULL. */
	const char *relying_party_id;
};

/* The platform played by the tests. */
struct test_platform {
	/* Protocol. */
	uint32_t protocol;
	/* Public key of its key agreement key: 0x04, X, Y. */
	uint8_t public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	/* Public key of the badge given by getKeyAgreement. */
	uint8_t badge_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	/* Secret shared with the badge. */
	struct security_key_pin_protocol_secret secret;
	/* Last token, decrypted. */
	uint8_t token[SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE];
};

/* Channel of the host. */
static uint32_t test_channel;

/* Request written by the tests. */
static uint8_t test_request_buffer[512];

/* The platform. */
static struct test_platform test_platform;

/**
 * @brief Send a ClientPIN request and receive its response.
 *
 * @param request Request.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_client_pin(const struct test_request *request)
{
	struct security_key_cbor_writer writer;
	const size_t count =
		1U + (request->protocol ? 1U : 0U) + (request->key_agreement ? 1U : 0U) +
		((request->parameter != NULL) ? 1U : 0U) + ((request->new_pin != NULL) ? 1U : 0U) +
		((request->pin_hash != NULL) ? 1U : 0U) + (request->permissions_present ? 1U : 0U) +
		((request->relying_party_id != NULL) ? 1U : 0U);
	size_t length = 0U;

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_CLIENT_PIN;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer, count);
	if (request->protocol) {
		security_key_cbor_put_unsigned(&writer, TEST_KEY_PROTOCOL);
		security_key_cbor_put_unsigned(&writer, test_platform.protocol);
	}
	security_key_cbor_put_unsigned(&writer, TEST_KEY_SUBCOMMAND);
	security_key_cbor_put_unsigned(&writer, request->subcommand);
	if (request->key_agreement) {
		security_key_cbor_put_unsigned(&writer, TEST_KEY_KEY_AGREEMENT);
		security_key_cbor_start_map(&writer, 5U);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE_EC2);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_ALGORITHM);
		security_key_cbor_put_integer(&writer,
					      SECURITY_KEY_CTAP_ALGORITHM_ECDH_ES_HKDF_256);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE_P256);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_X);
		security_key_cbor_put_bytes(&writer, &test_platform.public_key[1],
					    SECURITY_KEY_CTAP_COORDINATE_SIZE);
		security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_Y);
		security_key_cbor_put_bytes(
			&writer, &test_platform.public_key[1U + SECURITY_KEY_CTAP_COORDINATE_SIZE],
			SECURITY_KEY_CTAP_COORDINATE_SIZE);
	}
	if (request->parameter != NULL) {
		security_key_cbor_put_unsigned(&writer, TEST_KEY_PARAMETER);
		security_key_cbor_put_bytes(&writer, request->parameter, request->parameter_size);
	}
	if (request->new_pin != NULL) {
		security_key_cbor_put_unsigned(&writer, TEST_KEY_NEW_PIN_ENCRYPTED);
		security_key_cbor_put_bytes(&writer, request->new_pin, request->new_pin_size);
	}
	if (request->pin_hash != NULL) {
		security_key_cbor_put_unsigned(&writer, TEST_KEY_PIN_HASH_ENCRYPTED);
		security_key_cbor_put_bytes(&writer, request->pin_hash, request->pin_hash_size);
	}
	if (request->permissions_present) {
		security_key_cbor_put_unsigned(&writer, TEST_KEY_PERMISSIONS);
		security_key_cbor_put_unsigned(&writer, request->permissions);
	}
	if (request->relying_party_id != NULL) {
		security_key_cbor_put_unsigned(&writer, TEST_KEY_RELYING_PARTY_ID);
		security_key_cbor_put_text(&writer, request->relying_party_id,
					   strlen(request->relying_party_id));
	}
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_COMMAND_TIMEOUT));
	zassert_equal(security_key_test_received.channel, test_channel);
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_CBOR);
	zassert_true(security_key_test_received.length >= 1U);

	return (enum security_key_ctap_status)security_key_test_received.data[0];
}

/**
 * @brief Read the retries left, and whether a power cycle is needed.
 *
 * @param[out] power_cycle_needed powerCycleState, or NULL.
 *
 * @return Retries left.
 */
static uint8_t test_retries(bool *power_cycle_needed)
{
	const struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_RETRIES,
	};

	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(security_key_test_received.length, TEST_RETRIES_RESPONSE_SIZE);
	if (power_cycle_needed != NULL) {
		*power_cycle_needed =
			security_key_test_received.data[TEST_POWER_CYCLE_STATE] == TEST_CBOR_TRUE;
	}

	return security_key_test_received.data[TEST_RETRIES];
}

/**
 * @brief Read the public key of the badge with getKeyAgreement.
 *
 * @param[out] badge_key Public key: 0x04, X, Y.
 */
static void test_read_badge_key(uint8_t *badge_key)
{
	const struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT,
		.protocol = true,
	};

	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(security_key_test_received.length, TEST_KEY_AGREEMENT_RESPONSE_SIZE);
	badge_key[0] = SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED;
	(void)memcpy(&badge_key[1], &security_key_test_received.data[TEST_KEY_AGREEMENT_X],
		     SECURITY_KEY_CTAP_COORDINATE_SIZE);
	(void)memcpy(&badge_key[1U + SECURITY_KEY_CTAP_COORDINATE_SIZE],
		     &security_key_test_received.data[TEST_KEY_AGREEMENT_Y],
		     SECURITY_KEY_CTAP_COORDINATE_SIZE);
}

/**
 * @brief Agree on a secret with the badge, as the platform does before each PIN operation.
 *
 * @param protocol Protocol of the platform.
 */
static void test_agree(uint32_t protocol)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t shared_point[SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE];
	psa_key_id_t platform = PSA_KEY_ID_NULL;
	size_t length = 0U;

	test_platform.protocol = protocol;
	test_read_badge_key(test_platform.badge_key);

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(psa_generate_key(&attributes, &platform), PSA_SUCCESS);
	zassert_equal(psa_export_public_key(platform, test_platform.public_key,
					    sizeof(test_platform.public_key), &length),
		      PSA_SUCCESS);
	zassert_equal(psa_raw_key_agreement(PSA_ALG_ECDH, platform, test_platform.badge_key,
					    sizeof(test_platform.badge_key), shared_point,
					    sizeof(shared_point), &length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(platform);

	zassert_ok(security_key_pin_protocol_derive(protocol, shared_point, &test_platform.secret));
}

/**
 * @brief Encrypt a padded PIN with the shared secret.
 *
 * @param pin PIN bytes.
 * @param size Size of the PIN, at most SECURITY_KEY_CLIENT_PIN_PADDED_SIZE.
 * @param padded_size Size of the padded PIN: SECURITY_KEY_CLIENT_PIN_PADDED_SIZE, or another
 *                    multiple of the block size.
 * @param[out] encrypted newPinEnc.
 * @param[out] encrypted_length Length of newPinEnc.
 */
static void test_encrypt_new_pin(const uint8_t *pin, size_t size, size_t padded_size,
				 uint8_t *encrypted, size_t *encrypted_length)
{
	uint8_t padded[TEST_PADDED_SIZE_MAX] = {0};

	(void)memcpy(padded, pin, size);
	zassert_ok(security_key_pin_protocol_encrypt(
		&test_platform.secret, padded, padded_size, encrypted,
		SECURITY_KEY_CLIENT_PIN_PADDED_SIZE + (2U * SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE),
		encrypted_length));
}

/**
 * @brief Compute the PIN hash of a PIN: the first 16 bytes of its SHA-256.
 *
 * @param pin PIN.
 * @param[out] pin_hash PIN hash, SECURITY_KEY_STORE_PIN_HASH_SIZE bytes.
 */
static void test_pin_hash(const char *pin, uint8_t *pin_hash)
{
	uint8_t digest[32];
	size_t length = 0U;

	zassert_equal(psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)pin, strlen(pin), digest,
				       sizeof(digest), &length),
		      PSA_SUCCESS);
	(void)memcpy(pin_hash, digest, SECURITY_KEY_STORE_PIN_HASH_SIZE);
}

/**
 * @brief Encrypt the PIN hash of a PIN with the shared secret.
 *
 * @param pin PIN.
 * @param[out] encrypted pinHashEnc.
 * @param[out] encrypted_length Length of pinHashEnc.
 */
static void test_encrypt_pin_hash(const char *pin, uint8_t *encrypted, size_t *encrypted_length)
{
	uint8_t pin_hash[SECURITY_KEY_STORE_PIN_HASH_SIZE];

	test_pin_hash(pin, pin_hash);
	zassert_ok(security_key_pin_protocol_encrypt(
		&test_platform.secret, pin_hash, sizeof(pin_hash), encrypted,
		2U * SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE, encrypted_length));
}

/**
 * @brief Send setPIN with a padded PIN of a given size, after a new key agreement.
 *
 * @param pin PIN bytes.
 * @param size Size of the PIN.
 * @param padded_size Size of the padded PIN.
 * @param valid_tag Authenticate newPinEnc with the shared secret, else a tag of zeros.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_set_padded_pin(const uint8_t *pin, size_t size,
							 size_t padded_size, bool valid_tag)
{
	uint8_t encrypted[SECURITY_KEY_CLIENT_PIN_PADDED_SIZE +
			  (2U * SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE)];
	uint8_t tag[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE] = {0};
	size_t encrypted_length = 0U;
	size_t tag_length = (test_platform.protocol == SECURITY_KEY_PIN_PROTOCOL_ONE)
				    ? SECURITY_KEY_PIN_PROTOCOL_ONE_TAG_SIZE
				    : SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE;
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_SET_PIN,
		.protocol = true,
		.key_agreement = true,
	};

	test_agree(test_platform.protocol);
	test_encrypt_new_pin(pin, size, padded_size, encrypted, &encrypted_length);
	if (valid_tag) {
		zassert_ok(security_key_pin_protocol_authenticate(
			test_platform.protocol, test_platform.secret.hmac_key, encrypted,
			encrypted_length, tag, &tag_length));
	}
	request.parameter = tag;
	request.parameter_size = tag_length;
	request.new_pin = encrypted;
	request.new_pin_size = encrypted_length;

	return test_client_pin(&request);
}

/**
 * @brief Set a PIN with setPIN.
 *
 * @param pin PIN.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_set_pin(const char *pin)
{
	return test_set_padded_pin((const uint8_t *)pin, strlen(pin),
				   SECURITY_KEY_CLIENT_PIN_PADDED_SIZE, true);
}

/**
 * @brief Ask for a token with a PIN, after a new key agreement, and decrypt it.
 *
 * @param pin PIN.
 * @param request Request: subcommand, permissions and rpId; the rest is written here.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_get_token_with(const char *pin,
							 struct test_request *request)
{
	uint8_t pin_hash[2U * SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE];
	uint8_t token[SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE + SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE];
	size_t pin_hash_length = 0U;
	size_t token_length = 0U;
	enum security_key_ctap_status status;

	test_agree(test_platform.protocol);
	test_encrypt_pin_hash(pin, pin_hash, &pin_hash_length);
	request->protocol = true;
	request->key_agreement = true;
	request->pin_hash = pin_hash;
	request->pin_hash_size = pin_hash_length;

	status = test_client_pin(request);
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		zassert_ok(security_key_pin_protocol_decrypt(
			&test_platform.secret,
			&security_key_test_received.data[TEST_TOKEN_ENCRYPTED],
			security_key_test_received.length - TEST_TOKEN_ENCRYPTED, token,
			sizeof(token), &token_length));
		zassert_equal(token_length, SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE);
		(void)memcpy(test_platform.token, token, sizeof(test_platform.token));
	}

	return status;
}

/**
 * @brief Ask for a token with getPinToken.
 *
 * @param pin PIN.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_get_token(const char *pin)
{
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN,
	};

	return test_get_token_with(pin, &request);
}

/**
 * @brief Change the PIN with changePIN, after a new key agreement.
 *
 * @param current Current PIN.
 * @param new_pin New PIN.
 * @param valid_tag Authenticate the request with the shared secret, else a tag of zeros.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_change_pin(const char *current, const char *new_pin,
						     bool valid_tag)
{
	uint8_t encrypted[SECURITY_KEY_CLIENT_PIN_PADDED_SIZE +
			  SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE +
			  (2U * SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE)];
	uint8_t tag[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE] = {0};
	size_t new_pin_length = 0U;
	size_t pin_hash_length = 0U;
	size_t tag_length = (test_platform.protocol == SECURITY_KEY_PIN_PROTOCOL_ONE)
				    ? SECURITY_KEY_PIN_PROTOCOL_ONE_TAG_SIZE
				    : SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE;
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_CHANGE_PIN,
		.protocol = true,
		.key_agreement = true,
	};

	test_agree(test_platform.protocol);
	test_encrypt_new_pin((const uint8_t *)new_pin, strlen(new_pin),
			     SECURITY_KEY_CLIENT_PIN_PADDED_SIZE, encrypted, &new_pin_length);
	test_encrypt_pin_hash(current, &encrypted[new_pin_length], &pin_hash_length);
	if (valid_tag) {
		zassert_ok(security_key_pin_protocol_authenticate(
			test_platform.protocol, test_platform.secret.hmac_key, encrypted,
			new_pin_length + pin_hash_length, tag, &tag_length));
	}
	request.parameter = tag;
	request.parameter_size = tag_length;
	request.new_pin = encrypted;
	request.new_pin_size = new_pin_length;
	request.pin_hash = &encrypted[new_pin_length];
	request.pin_hash_size = pin_hash_length;

	return test_client_pin(&request);
}

/**
 * @brief Unconfigure and configure the interface again: a power cycle for ClientPIN.
 */
static void test_power_cycle(void)
{
	fake_security_key_hid_set_ready(false);
	k_sleep(K_MSEC(20));
	fake_security_key_hid_reset();
	fake_security_key_hid_set_ready(true);
	k_sleep(K_MSEC(20));
	test_channel = security_key_test_allocate_channel();
}

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *client_pin_setup(void)
{
	security_key_test_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired and configured, a power cycle, and the
 * platform on protocol two.
 *
 * @param fixture Unused.
 */
static void client_pin_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_security_key_hid_set_ready(false);
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	security_key_test_new_secure_element(true, true);
	(void)memset(&test_platform, 0, sizeof(test_platform));
	test_platform.protocol = SECURITY_KEY_PIN_PROTOCOL_TWO;
	test_power_cycle();
}

/**
 * @brief Check the last event of the PIN of the security key in the security event log.
 *
 * @param type Type of the event.
 * @param value Expected first value.
 */
static void test_assert_last_pin_event(uint8_t type, uint32_t value)
{
	struct test_security_log_report report;

	zassert_true(
		test_security_log_reports_last_of(type, SECURITY_LOG_PIN_SECURITY_KEY, &report),
		"no event %u", type);
	zassert_equal(report.value, value);
}

ZTEST_SUITE(security_key_client_pin, NULL, client_pin_setup, client_pin_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_client_pin, test_new_badge_has_every_retry_and_no_pin)
{
	bool power_cycle_needed = true;

	zassert_equal(test_retries(&power_cycle_needed), SECURITY_KEY_STORE_PIN_ATTEMPTS);
	zassert_false(power_cycle_needed);
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET);
	zassert_true(security_key_test_wait_for_health(true));
}

/** @verifies FR-14 */
ZTEST(security_key_client_pin, test_pin_of_each_protocol_gives_a_token)
{
	static const uint32_t protocols[] = {SECURITY_KEY_PIN_PROTOCOL_ONE,
					     SECURITY_KEY_PIN_PROTOCOL_TWO};
	uint8_t first[SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE];
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN,
		.permissions_present = true,
		.permissions = SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL,
		.relying_party_id = "example.com",
	};

	for (size_t index = 0U; index < ARRAY_SIZE(protocols); index++) {
		security_key_test_new_secure_element(true, true);
		test_platform.protocol = protocols[index];

		zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK, "protocol %u",
			      protocols[index]);
		zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
		(void)memcpy(first, test_platform.token, sizeof(first));
		zassert_equal(test_get_token_with(TEST_PIN, &request), SECURITY_KEY_CTAP_STATUS_OK);
		zassert_true(memcmp(first, test_platform.token, sizeof(first)) != 0,
			     "each token is new");
		zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);
	}
}

ZTEST(security_key_client_pin, test_key_agreement_is_kept_and_needs_a_protocol)
{
	uint8_t first[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	uint8_t again[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	const struct test_request without_protocol = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT,
	};
	const struct test_request other_protocol = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT,
		.protocol = true,
	};

	test_read_badge_key(first);
	test_read_badge_key(again);
	zassert_mem_equal(first, again, sizeof(first));

	zassert_equal(test_client_pin(&without_protocol),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	test_platform.protocol = SECURITY_KEY_PIN_PROTOCOL_TWO + 1U;
	zassert_equal(test_client_pin(&other_protocol), SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	/* A power cycle makes a new key agreement key. */
	test_platform.protocol = SECURITY_KEY_PIN_PROTOCOL_TWO;
	test_power_cycle();
	test_read_badge_key(again);
	zassert_true(memcmp(first, again, sizeof(first)) != 0);
}

ZTEST(security_key_client_pin, test_pin_is_set_once)
{
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_set_pin(TEST_NEW_PIN), SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	/* Security event log: the PIN set once, and nothing for a right PIN. */
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_CHANGED,
							 SECURITY_LOG_PIN_SECURITY_KEY),
		      1U);
	test_assert_last_pin_event(SECURITY_LOG_EVENT_PIN_CHANGED, SECURITY_LOG_PIN_CHANGE_SET);
	zassert_equal(test_security_log_reports_count(), 1U);
}

ZTEST(security_key_client_pin, test_set_pin_needs_its_tag)
{
	zassert_equal(test_set_padded_pin((const uint8_t *)TEST_PIN, strlen(TEST_PIN),
					  SECURITY_KEY_CLIENT_PIN_PADDED_SIZE, false),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET);
}

/** @verifies FR-14 */
ZTEST(security_key_client_pin, test_new_pin_follows_the_policy)
{
	/* "ñññ": 3 code points in 6 bytes, then "ññññ": 4 code points. */
	static const uint8_t three_code_points[] = {0xc3, 0xb1, 0xc3, 0xb1, 0xc3, 0xb1};
	static const uint8_t four_code_points[] = {0xc3, 0xb1, 0xc3, 0xb1, 0xc3, 0xb1, 0xc3, 0xb1};
	uint8_t full[SECURITY_KEY_CLIENT_PIN_PADDED_SIZE];

	(void)memset(full, '7', sizeof(full));

	zassert_equal(test_set_pin("123"), SECURITY_KEY_CTAP_STATUS_PIN_POLICY_VIOLATION);
	zassert_equal(test_set_padded_pin(three_code_points, sizeof(three_code_points),
					  SECURITY_KEY_CLIENT_PIN_PADDED_SIZE, true),
		      SECURITY_KEY_CTAP_STATUS_PIN_POLICY_VIOLATION);
	/* 64 bytes: no 0x00 byte ends the PIN. */
	zassert_equal(
		test_set_padded_pin(full, sizeof(full), SECURITY_KEY_CLIENT_PIN_PADDED_SIZE, true),
		SECURITY_KEY_CTAP_STATUS_PIN_POLICY_VIOLATION);
	/* A padded PIN of 48 bytes. */
	zassert_equal(test_set_padded_pin((const uint8_t *)TEST_PIN, strlen(TEST_PIN),
					  SECURITY_KEY_CLIENT_PIN_PADDED_SIZE -
						  SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE,
					  true),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);
	/* 63 bytes are the longest PIN. */
	zassert_equal(test_set_padded_pin(full, SECURITY_KEY_CLIENT_PIN_SIZE_MAX,
					  SECURITY_KEY_CLIENT_PIN_PADDED_SIZE, true),
		      SECURITY_KEY_CTAP_STATUS_OK);

	security_key_test_new_secure_element(true, true);
	zassert_equal(test_set_padded_pin(four_code_points, sizeof(four_code_points),
					  SECURITY_KEY_CLIENT_PIN_PADDED_SIZE, true),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_get_token("\xc3\xb1\xc3\xb1\xc3\xb1\xc3\xb1"),
		      SECURITY_KEY_CTAP_STATUS_OK);
}

ZTEST(security_key_client_pin, test_new_pin_of_partial_blocks_is_refused)
{
	uint8_t encrypted[SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE + 1U] = {0};
	uint8_t tag[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE];
	size_t tag_length = 0U;
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_SET_PIN,
		.protocol = true,
		.key_agreement = true,
		.parameter = tag,
		.new_pin = encrypted,
		.new_pin_size = sizeof(encrypted),
	};

	/* A newPinEnc that is not whole blocks, with its right tag. */
	test_agree(SECURITY_KEY_PIN_PROTOCOL_TWO);
	zassert_ok(security_key_pin_protocol_authenticate(SECURITY_KEY_PIN_PROTOCOL_TWO,
							  test_platform.secret.hmac_key, encrypted,
							  sizeof(encrypted), tag, &tag_length));
	request.parameter_size = tag_length;

	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET);
}

/** @verifies FR-14 */
ZTEST(security_key_client_pin, test_wrong_pin_spends_a_retry_and_changes_the_key)
{
	struct security_key_store_state store;
	uint8_t before[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];

	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	zassert_equal(test_get_token(TEST_WRONG_PIN), SECURITY_KEY_CTAP_STATUS_PIN_INVALID);
	(void)memcpy(before, test_platform.badge_key, sizeof(before));
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS - 1U);
	zassert_ok(security_key_store_read(&store));
	zassert_equal(store.pin_failures, 1U, "the wrong PIN is kept by the secure element");

	/* The badge made a new key agreement key: the next agreement reads another one. */
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(memcmp(before, test_platform.badge_key, sizeof(before)) != 0);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);

	/* Security event log: the wrong PIN with the retries it left. */
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_WRONG,
							 SECURITY_LOG_PIN_SECURITY_KEY),
		      1U);
	test_assert_last_pin_event(SECURITY_LOG_EVENT_PIN_WRONG,
				   SECURITY_KEY_STORE_PIN_ATTEMPTS - 1U);
}

ZTEST(security_key_client_pin, test_pin_hash_is_compared_whole)
{
	uint8_t pin_hash[SECURITY_KEY_STORE_PIN_HASH_SIZE];
	uint8_t encrypted[2U * SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE];
	size_t encrypted_length = 0U;
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN,
		.protocol = true,
		.key_agreement = true,
		.pin_hash = encrypted,
	};

	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	/* The right PIN hash but for its last byte. */
	test_agree(SECURITY_KEY_PIN_PROTOCOL_TWO);
	test_pin_hash(TEST_PIN, pin_hash);
	pin_hash[sizeof(pin_hash) - 1U] ^= 0x01U;
	zassert_ok(security_key_pin_protocol_encrypt(&test_platform.secret, pin_hash,
						     sizeof(pin_hash), encrypted, sizeof(encrypted),
						     &encrypted_length));
	request.pin_hash_size = encrypted_length;

	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_PIN_INVALID);
}

ZTEST(security_key_client_pin, test_pin_hash_of_the_wrong_length_spends_a_retry)
{
	uint8_t pin_hash[SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE + 1U] = {0};
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN,
		.protocol = true,
		.key_agreement = true,
		.pin_hash = pin_hash,
		.pin_hash_size = sizeof(pin_hash),
	};

	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	test_agree(SECURITY_KEY_PIN_PROTOCOL_TWO);

	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS - 1U);
}

/** @verifies FR-14, FW-25 */
ZTEST(security_key_client_pin, test_three_wrong_pins_in_a_row_need_a_power_cycle)
{
	bool power_cycle_needed = false;

	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	zassert_equal(test_get_token(TEST_WRONG_PIN), SECURITY_KEY_CTAP_STATUS_PIN_INVALID);
	zassert_equal(test_get_token(TEST_WRONG_PIN), SECURITY_KEY_CTAP_STATUS_PIN_INVALID);
	zassert_equal(test_get_token(TEST_WRONG_PIN), SECURITY_KEY_CTAP_STATUS_PIN_AUTH_BLOCKED);

	/* No PIN is checked, and no retry spent, before the power cycle. */
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_PIN_AUTH_BLOCKED);
	zassert_equal(test_change_pin(TEST_PIN, TEST_NEW_PIN, true),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_BLOCKED);
	zassert_equal(test_retries(&power_cycle_needed), SECURITY_KEY_STORE_PIN_ATTEMPTS - 3U);
	zassert_true(power_cycle_needed);

	test_power_cycle();
	zassert_equal(test_retries(&power_cycle_needed), SECURITY_KEY_STORE_PIN_ATTEMPTS - 3U);
	zassert_false(power_cycle_needed);
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);

	/* Security event log: two wrong PINs, then blocked until a power cycle. */
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_WRONG,
							 SECURITY_LOG_PIN_SECURITY_KEY),
		      2U);
	test_assert_last_pin_event(SECURITY_LOG_EVENT_PIN_BLOCKED,
				   SECURITY_LOG_PIN_BLOCK_UNTIL_POWER_CYCLE);
}

/** @verifies FR-14, FW-25 */
ZTEST(security_key_client_pin, test_last_wrong_pin_blocks_the_pin)
{
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	for (size_t attempt = 1U; attempt < SECURITY_KEY_STORE_PIN_ATTEMPTS; attempt++) {
		if ((attempt % SECURITY_KEY_CLIENT_PIN_CONSECUTIVE_FAILURES_MAX) == 0U) {
			test_power_cycle();
		}
		zassert_not_equal(test_get_token(TEST_WRONG_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	}
	test_power_cycle();
	zassert_equal(test_retries(NULL), 1U);
	zassert_equal(test_get_token(TEST_WRONG_PIN), SECURITY_KEY_CTAP_STATUS_PIN_BLOCKED);

	/* Blocked for good: neither a power cycle nor the right PIN unblocks it. */
	test_power_cycle();
	zassert_equal(test_retries(NULL), 0U);
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_PIN_BLOCKED);
	zassert_equal(test_change_pin(TEST_PIN, TEST_NEW_PIN, true),
		      SECURITY_KEY_CTAP_STATUS_PIN_BLOCKED);

	/* Security event log: the last wrong PIN blocks it, and a blocked PIN is no event. */
	test_assert_last_pin_event(SECURITY_LOG_EVENT_PIN_BLOCKED,
				   SECURITY_LOG_PIN_BLOCK_UNTIL_RESET);
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_PIN_BLOCKED,
							 SECURITY_LOG_PIN_SECURITY_KEY),
		      2U, "one until a power cycle, at the fifth wrong PIN, and one for good");
}

/** @verifies FR-14, FW-25 */
ZTEST(security_key_client_pin, test_pin_is_changed)
{
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	zassert_equal(test_change_pin(TEST_PIN, TEST_NEW_PIN, true), SECURITY_KEY_CTAP_STATUS_OK);
	test_assert_last_pin_event(SECURITY_LOG_EVENT_PIN_CHANGED, SECURITY_LOG_PIN_CHANGE_CHANGED);

	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_PIN_INVALID);
	zassert_equal(test_get_token(TEST_NEW_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);
}

ZTEST(security_key_client_pin, test_change_pin_checks_the_current_pin_and_its_tag)
{
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	/* A wrong tag spends no retry; a wrong PIN spends one. */
	zassert_equal(test_change_pin(TEST_PIN, TEST_NEW_PIN, false),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);
	zassert_equal(test_change_pin(TEST_WRONG_PIN, TEST_NEW_PIN, true),
		      SECURITY_KEY_CTAP_STATUS_PIN_INVALID);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS - 1U);

	/* The right PIN with a new PIN that breaks the policy: retries back, PIN kept. */
	zassert_equal(test_change_pin(TEST_PIN, "12", true),
		      SECURITY_KEY_CTAP_STATUS_PIN_POLICY_VIOLATION);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
}

ZTEST(security_key_client_pin, test_token_permissions_are_checked)
{
	static const struct {
		struct test_request request;
		enum security_key_ctap_status status;
	} cases[] = {
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN,
		  .permissions_present = true,
		  .permissions = SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION},
		 SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN,
		  .relying_party_id = "example.com"},
		 SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN,
		  .permissions_present = true},
		 SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN,
		  .permissions_present = true,
		  .permissions = SECURITY_KEY_CTAP_PERMISSION_BIO_ENROLLMENT},
		 SECURITY_KEY_CTAP_STATUS_UNAUTHORIZED_PERMISSION},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN,
		  .permissions_present = true,
		  .permissions = SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION |
				 SECURITY_KEY_CTAP_PERMISSION_LARGE_BLOB_WRITE},
		 SECURITY_KEY_CTAP_STATUS_UNAUTHORIZED_PERMISSION},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN,
		  .permissions_present = true,
		  .permissions = SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG},
		 SECURITY_KEY_CTAP_STATUS_OK},
	};

	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		struct test_request request = cases[index].request;

		zassert_equal(test_get_token_with(TEST_PIN, &request), cases[index].status,
			      "case %zu", index);
	}
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS, "no retry spent");
}

ZTEST(security_key_client_pin, test_requests_need_their_parameters)
{
	static const uint8_t bytes[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE] = {0};
	static const struct {
		struct test_request request;
		enum security_key_ctap_status status;
	} cases[] = {
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_SET_PIN, .protocol = true},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_SET_PIN,
		  .protocol = true,
		  .key_agreement = true,
		  .new_pin = bytes,
		  .new_pin_size = sizeof(bytes)},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_SET_PIN,
		  .protocol = true,
		  .key_agreement = true,
		  .parameter = bytes,
		  .parameter_size = sizeof(bytes)},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_SET_PIN,
		  .key_agreement = true,
		  .parameter = bytes,
		  .parameter_size = sizeof(bytes),
		  .new_pin = bytes,
		  .new_pin_size = sizeof(bytes)},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_CHANGE_PIN,
		  .protocol = true,
		  .key_agreement = true,
		  .parameter = bytes,
		  .parameter_size = sizeof(bytes),
		  .new_pin = bytes,
		  .new_pin_size = sizeof(bytes)},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_CHANGE_PIN, .protocol = true},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN,
		  .protocol = true,
		  .key_agreement = true},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN},
		 SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_UV, .protocol = true},
		 SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND},
		{{.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_UV_RETRIES},
		 SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND},
		{{.subcommand = TEST_UNKNOWN_SUBCOMMAND, .protocol = true},
		 SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND},
	};
	/* changePIN with a newPinEnc longer than a padded PIN of protocol two. */
	uint8_t long_pin[SECURITY_KEY_CLIENT_PIN_PADDED_SIZE +
			 (2U * SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE)] = {0};
	const struct test_request long_change = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_CHANGE_PIN,
		.protocol = true,
		.key_agreement = true,
		.parameter = bytes,
		.parameter_size = sizeof(bytes),
		.new_pin = long_pin,
		.new_pin_size = sizeof(long_pin),
		.pin_hash = bytes,
		.pin_hash_size = SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE,
	};
	static const uint8_t no_subcommand[] = {SECURITY_KEY_CTAP_COMMAND_CLIENT_PIN, 0xa1,
						TEST_KEY_PROTOCOL, SECURITY_KEY_PIN_PROTOCOL_TWO};

	test_agree(SECURITY_KEY_PIN_PROTOCOL_TWO);
	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(test_client_pin(&cases[index].request), cases[index].status,
			      "case %zu", index);
	}
	zassert_equal(test_client_pin(&long_change), SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, no_subcommand,
			       sizeof(no_subcommand));
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT));
	security_key_test_assert_cbor_status(test_channel,
					     SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
}

ZTEST(security_key_client_pin, test_agreement_needs_a_key_of_this_power_cycle_on_the_curve)
{
	uint8_t pin_hash[2U * SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE];
	size_t pin_hash_length = 0U;
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN,
		.protocol = true,
		.key_agreement = true,
	};

	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	/* The platform keeps the key agreement of the previous power cycle: no retry spent. */
	test_agree(SECURITY_KEY_PIN_PROTOCOL_TWO);
	test_power_cycle();
	test_encrypt_pin_hash(TEST_PIN, pin_hash, &pin_hash_length);
	request.pin_hash = pin_hash;
	request.pin_hash_size = pin_hash_length;
	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	/* A point that is not on P-256, once the badge has a key agreement key. */
	test_read_badge_key(test_platform.badge_key);
	(void)memset(&test_platform.public_key[1], 0x01, sizeof(test_platform.public_key) - 1U);
	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);
}

ZTEST(security_key_client_pin, test_unit_without_its_secure_element_has_no_pin)
{
	const struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_RETRIES,
	};

	security_key_test_new_secure_element(false, false);

	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_true(security_key_test_wait_for_health(true), "not a fault");
}

ZTEST(security_key_client_pin, test_fault_of_the_secure_element_clears_the_health)
{
	static const uint8_t get_retries[] = {SECURITY_KEY_CTAP_COMMAND_CLIENT_PIN, 0xa1,
					      TEST_KEY_SUBCOMMAND,
					      SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_RETRIES};
	const struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_RETRIES,
	};

	/* Sent as bytes: test_client_pin() waits less than the retries of the crypto service. */
	stsafe_a120_emulator_refuse_next_transfers(security_key_test_emulator, 1000U);
	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, get_retries,
			       sizeof(get_retries));
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_FAULT_TIMEOUT));
	security_key_test_assert_cbor_status(test_channel, SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_true(security_key_test_wait_for_health(false));
	stsafe_a120_emulator_refuse_next_transfers(security_key_test_emulator, 0U);

	/* The secure element answers again: the next request restores the health. */
	security_key_test_new_secure_element(true, true);
	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(security_key_test_wait_for_health(true));
}

/* How a registration or an authentication carries the user verification. */
enum test_user_verification {
	/* No pinUvAuthParam. */
	TEST_WITHOUT_TOKEN,
	/* pinUvAuthParam: the tag of the client data hash with the last token. */
	TEST_WITH_TOKEN,
	/* An empty pinUvAuthParam: the probe. */
	TEST_PROBE,
	/* pinUvAuthParam as TEST_WITH_TOKEN, without pinUvAuthProtocol. */
	TEST_WITHOUT_PROTOCOL,
};

/* Client data hash of the tests. */
static uint8_t test_client_data_hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];

/**
 * @brief Write pinUvAuthParam and pinUvAuthProtocol.
 *
 * @param writer Writer.
 * @param user_verification What to write.
 * @param parameter_key Key of pinUvAuthParam; pinUvAuthProtocol follows it.
 */
static void test_put_user_verification(struct security_key_cbor_writer *writer,
				       enum test_user_verification user_verification,
				       uint32_t parameter_key)
{
	/* A protocol that the badge does not support still gets a tag, of protocol two. */
	const uint32_t tag_protocol = security_key_pin_protocol_is_supported(test_platform.protocol)
					      ? test_platform.protocol
					      : SECURITY_KEY_PIN_PROTOCOL_TWO;
	uint8_t tag[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE] = {0};
	size_t tag_length = 0U;

	if (user_verification == TEST_WITHOUT_TOKEN) {
		return;
	}
	if (user_verification != TEST_PROBE) {
		zassert_ok(security_key_pin_protocol_authenticate(
			tag_protocol, test_platform.token, test_client_data_hash,
			sizeof(test_client_data_hash), tag, &tag_length));
	}
	security_key_cbor_put_unsigned(writer, parameter_key);
	security_key_cbor_put_bytes(writer, tag, tag_length);
	if (user_verification != TEST_WITHOUT_PROTOCOL) {
		security_key_cbor_put_unsigned(writer, parameter_key + 1U);
		security_key_cbor_put_unsigned(writer, test_platform.protocol);
	}
}

/**
 * @brief Number of map entries that test_put_user_verification() writes.
 *
 * @param user_verification What it writes.
 *
 * @return 0, 1 or 2.
 */
static size_t test_user_verification_count(enum test_user_verification user_verification)
{
	switch (user_verification) {
	case TEST_WITHOUT_TOKEN:
		return 0U;
	case TEST_WITHOUT_PROTOCOL:
		return 1U;
	default:
		return 2U;
	}
}

/**
 * @brief Send authenticatorMakeCredential.
 *
 * @param relying_party Relying party identifier.
 * @param user_verification How the request carries the user verification.
 */
static void test_send_make_credential(const char *relying_party,
				      enum test_user_verification user_verification)
{
	static const uint8_t user_id[] = {0x75, 0x73, 0x65, 0x72};
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_MAKE_CREDENTIAL;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer, 4U + test_user_verification_count(user_verification));
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_bytes(&writer, test_client_data_hash, sizeof(test_client_data_hash));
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
	test_put_user_verification(&writer, user_verification, 8U);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);
}

/**
 * @brief Send authenticatorGetAssertion with one credential in the allow list.
 *
 * @param relying_party Relying party identifier.
 * @param id Credential ID, SECURITY_KEY_CREDENTIAL_ID_SIZE bytes.
 * @param user_presence Ask for the user presence: the "up" option otherwise false.
 * @param user_verification How the request carries the user verification.
 */
static void test_send_get_assertion(const char *relying_party, const uint8_t *id,
				    bool user_presence,
				    enum test_user_verification user_verification)
{
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_GET_ASSERTION;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer,
				    3U + (user_presence ? 0U : 1U) +
					    test_user_verification_count(user_verification));
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_text(&writer, relying_party, strlen(relying_party));
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_put_bytes(&writer, test_client_data_hash, sizeof(test_client_data_hash));
	security_key_cbor_put_unsigned(&writer, 3U);
	security_key_cbor_start_array(&writer, 1U);
	security_key_cbor_start_map(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_bytes(&writer, id, SECURITY_KEY_CREDENTIAL_ID_SIZE);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
	if (!user_presence) {
		security_key_cbor_put_unsigned(&writer, 5U);
		security_key_cbor_start_map(&writer, 1U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "up");
		security_key_cbor_put_bool(&writer, false);
	}
	test_put_user_verification(&writer, user_verification, 6U);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);
}

/**
 * @brief Receive the response of a request, after confirming its user presence when asked.
 *
 * @param user_presence Confirm the user presence that the service asks for.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_answer(bool user_presence)
{
	if (user_presence) {
		security_key_test_wait_for_announcement(
			APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
		security_key_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	}
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_COMMAND_TIMEOUT));
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_CBOR);
	if (!user_presence) {
		zassert_equal(security_key_test_received.keepalives, 0U, "no user asked");
	}

	return (enum security_key_ctap_status)security_key_test_received.data[0];
}

/**
 * @brief Register a credential, and keep its ID.
 *
 * @param relying_party Relying party identifier.
 * @param user_verification How the request carries the user verification.
 * @param[out] id Credential ID, SECURITY_KEY_CREDENTIAL_ID_SIZE bytes.
 *
 * @return Flags of the authenticator data.
 */
static uint8_t test_register(const char *relying_party,
			     enum test_user_verification user_verification, uint8_t *id)
{
	test_send_make_credential(relying_party, user_verification);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_OK);
	(void)memcpy(id, &security_key_test_received.data[TEST_REGISTRATION_ID],
		     SECURITY_KEY_CREDENTIAL_ID_SIZE);

	return security_key_test_received.data[TEST_REGISTRATION_FLAGS];
}

/**
 * @brief Authenticate without the user presence, with the last token.
 *
 * @param relying_party Relying party identifier.
 * @param id Credential ID.
 *
 * @return Status of the response; on success, the flags are checked: UV alone.
 */
static enum security_key_ctap_status test_silent_assertion(const char *relying_party,
							   const uint8_t *id)
{
	enum security_key_ctap_status status;

	test_send_get_assertion(relying_party, id, false, TEST_WITH_TOKEN);
	status = test_answer(false);
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		zassert_equal(security_key_test_received.data[TEST_ASSERTION_FLAGS],
			      SECURITY_KEY_CTAP_FLAG_USER_VERIFIED);
	}

	return status;
}

/**
 * @brief Ask for a token with permissions and, optionally, a relying party.
 *
 * @param permissions SECURITY_KEY_CTAP_PERMISSION_* bits.
 * @param relying_party_id Relying party, or NULL.
 */
static void test_get_token_for(uint32_t permissions, const char *relying_party_id)
{
	struct test_request request = {
		.subcommand = SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN,
		.permissions_present = true,
		.permissions = permissions,
		.relying_party_id = relying_party_id,
	};

	zassert_equal(test_get_token_with(TEST_PIN, &request), SECURITY_KEY_CTAP_STATUS_OK);
}

/**
 * @brief Read GetInfo and check it against the settings.
 *
 * @param settings Expected settings.
 */
static void test_assert_info(const struct security_key_ctap_settings *settings)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};
	static uint8_t expected[SECURITY_KEY_TEST_MESSAGE_SIZE_MAX];
	size_t length = 0U;

	zassert_ok(security_key_ctap_write_info(SECURITY_KEY_TEST_MESSAGE_SIZE_MAX, settings,
						expected, sizeof(expected), &length));
	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, request,
			       sizeof(request));
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(security_key_test_received.length, 1U + length);
	zassert_mem_equal(&security_key_test_received.data[1], expected, length);
}

/**
 * @brief Send authenticatorConfig and receive its response.
 *
 * @param subcommand subCommand.
 * @param parameters_size Size of the byte string in subCommandParams {1: bytes}; 0 for no
 *                        subCommandParams.
 * @param user_verification How the request carries the token: the tag covers 32 bytes of 0xff,
 *                          the command, the subcommand and subCommandParams.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_configure(uint32_t subcommand, size_t parameters_size,
						    enum test_user_verification user_verification)
{
	static const uint8_t zeros[TEST_CONFIG_PARAMETERS_SIZE_MAX] = {0};
	uint8_t message[TEST_CONFIG_MESSAGE_HEAD_SIZE + TEST_CONFIG_PARAMETERS_SIZE_MAX + 4U];
	uint8_t tag[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE] = {0};
	size_t tag_length = 0U;
	size_t parameters_start;
	size_t parameters_length = 0U;
	size_t length = 0U;
	struct security_key_cbor_writer writer;

	zassert_true(parameters_size <= sizeof(zeros));
	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_CONFIG;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer,
				    1U + ((parameters_size != 0U) ? 1U : 0U) +
					    test_user_verification_count(user_verification));
	security_key_cbor_put_unsigned(&writer, TEST_CONFIG_KEY_SUBCOMMAND);
	security_key_cbor_put_unsigned(&writer, subcommand);

	(void)memset(message, 0xff, TEST_CONFIG_PADDING_SIZE);
	message[TEST_CONFIG_PADDING_SIZE] = SECURITY_KEY_CTAP_COMMAND_CONFIG;
	message[TEST_CONFIG_PADDING_SIZE + 1U] = (uint8_t)subcommand;
	if (parameters_size != 0U) {
		security_key_cbor_put_unsigned(&writer, TEST_CONFIG_KEY_PARAMETERS);
		parameters_start = writer.length;
		security_key_cbor_start_map(&writer, 1U);
		security_key_cbor_put_unsigned(&writer, 1U);
		security_key_cbor_put_bytes(&writer, zeros, parameters_size);
		(void)memcpy(&message[TEST_CONFIG_MESSAGE_HEAD_SIZE],
			     &test_request_buffer[1U + parameters_start],
			     writer.length - parameters_start);
		parameters_length = writer.length - parameters_start;
	}
	if (user_verification != TEST_WITHOUT_TOKEN) {
		if (user_verification != TEST_PROBE) {
			zassert_ok(security_key_pin_protocol_authenticate(
				security_key_pin_protocol_is_supported(test_platform.protocol)
					? test_platform.protocol
					: SECURITY_KEY_PIN_PROTOCOL_TWO,
				test_platform.token, message,
				TEST_CONFIG_MESSAGE_HEAD_SIZE + parameters_length, tag,
				&tag_length));
		}
		if (user_verification != TEST_WITHOUT_PROTOCOL) {
			security_key_cbor_put_unsigned(&writer, TEST_CONFIG_KEY_PROTOCOL);
			security_key_cbor_put_unsigned(&writer, test_platform.protocol);
		}
		security_key_cbor_put_unsigned(&writer, TEST_CONFIG_KEY_PARAMETER);
		security_key_cbor_put_bytes(&writer, tag, tag_length);
	}
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);

	return test_answer(false);
}

/**
 * @brief Before each test: as for ClientPIN, a PIN set, and a client data hash.
 *
 * @param fixture Unused.
 */
static void user_verification_before(void *fixture)
{
	client_pin_before(fixture);
	for (size_t index = 0U; index < sizeof(test_client_data_hash); index++) {
		test_client_data_hash[index] = (uint8_t)(0x40U + index);
	}
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
}

ZTEST_SUITE(security_key_user_verification, NULL, client_pin_setup, user_verification_before, NULL,
	    NULL);

/** @verifies FR-14 */
ZTEST(security_key_user_verification, test_token_verifies_the_user_once_per_presence)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL |
				   SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION,
			   TEST_RELYING_PARTY);
	zassert_equal(test_register(TEST_RELYING_PARTY, TEST_WITH_TOKEN, id),
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT | SECURITY_KEY_CTAP_FLAG_USER_VERIFIED |
			      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL);

	/* The user presence spent the token. */
	test_send_get_assertion(TEST_RELYING_PARTY, id, true, TEST_WITH_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	test_send_get_assertion(TEST_RELYING_PARTY, id, true, TEST_WITH_TOKEN);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(security_key_test_received.data[TEST_ASSERTION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT | SECURITY_KEY_CTAP_FLAG_USER_VERIFIED);
}

/** @verifies FR-14 */
ZTEST(security_key_user_verification, test_without_token_the_user_is_not_verified)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	/* makeCredUvNotRqd: a PIN does not force the user verification. */
	zassert_equal(test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id),
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT |
			      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL);
	test_send_get_assertion(TEST_RELYING_PARTY, id, true, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(security_key_test_received.data[TEST_ASSERTION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT);
}

/** @verifies FR-14 */
ZTEST(security_key_user_verification, test_token_is_bound_to_one_relying_party)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t other_id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	(void)test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id);
	(void)test_register(TEST_OTHER_RELYING_PARTY, TEST_WITHOUT_TOKEN, other_id);

	/* Bound when it is given. */
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	zassert_equal(test_silent_assertion(TEST_OTHER_RELYING_PARTY, other_id),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id), SECURITY_KEY_CTAP_STATUS_OK);

	/* Bound by its first use. */
	zassert_equal(test_get_token(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_silent_assertion(TEST_OTHER_RELYING_PARTY, other_id),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_silent_assertion(TEST_OTHER_RELYING_PARTY, other_id),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
}

ZTEST(security_key_user_verification, test_token_needs_the_permission_and_its_tag)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	(void)test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id);

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	test_send_make_credential(TEST_RELYING_PARTY, TEST_WITH_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL, TEST_RELYING_PARTY);
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	/* A tag of another token. */
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	test_platform.token[0] ^= 0x01U;
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	/* A protocol is needed with the tag, and one that the badge supports. */
	test_send_make_credential(TEST_RELYING_PARTY, TEST_WITHOUT_PROTOCOL);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	test_platform.protocol = SECURITY_KEY_PIN_PROTOCOL_TWO + 1U;
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);
}

/** @verifies FR-14 */
ZTEST(security_key_user_verification, test_token_has_a_limited_time)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	/* The life of a token is 10 minutes: too long for the badge target on Renode, where the
	 * tests only measure the stack.
	 */
	Z_TEST_SKIP_IFDEF(CONFIG_BOARD_TESSERA);

	(void)test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id);

	/* Unused within its initial usage time. */
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	k_sleep(K_MSEC(SECURITY_KEY_CLIENT_PIN_TOKEN_INITIAL_USAGE_MS + 1000));
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	/* Used at once: it lasts until the end of its life. */
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id), SECURITY_KEY_CTAP_STATUS_OK);
	k_sleep(K_MSEC(SECURITY_KEY_CLIENT_PIN_TOKEN_LIFETIME_MS - 60000));
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id), SECURITY_KEY_CTAP_STATUS_OK);
	k_sleep(K_MSEC(60000 + 1000));
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
}

ZTEST(security_key_user_verification, test_power_cycle_and_new_pin_forget_the_token)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	(void)test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id);

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	test_power_cycle();
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	zassert_equal(test_change_pin(TEST_PIN, TEST_NEW_PIN, true), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
}

/** @verifies FR-14 */
ZTEST(security_key_user_verification, test_get_info_and_requests_follow_the_settings)
{
	struct security_key_ctap_settings settings = {.pin_set = true};
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_assert_info(&settings);
	(void)test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id);

	/* alwaysUv: a token for every request. */
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG, NULL);
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
	settings.always_uv = true;
	test_assert_info(&settings);

	test_send_make_credential(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);
	test_send_get_assertion(TEST_RELYING_PARTY, id, true, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	zassert_equal(test_silent_assertion(TEST_RELYING_PARTY, id), SECURITY_KEY_CTAP_STATUS_OK);

	/* A new secure element: no PIN. */
	security_key_test_new_secure_element(true, true);
	settings.pin_set = false;
	settings.always_uv = false;
	test_assert_info(&settings);
}

/** @verifies FR-14 */
ZTEST(security_key_user_verification, test_empty_pin_auth_tells_whether_a_pin_is_set)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE] = {0};

	test_send_get_assertion(TEST_RELYING_PARTY, id, true, TEST_PROBE);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_PIN_INVALID);

	security_key_test_new_secure_element(true, true);
	test_send_make_credential(TEST_RELYING_PARTY, TEST_PROBE);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET);

	/* Without a PIN, a tag is refused at once. */
	test_send_make_credential(TEST_RELYING_PARTY, TEST_WITH_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET);
}

/** @verifies FR-14 */
ZTEST(security_key_user_verification, test_always_uv_is_toggled_with_a_config_token)
{
	struct security_key_ctap_settings settings = {.pin_set = true, .always_uv = true};

	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITHOUT_TOKEN),
		SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG, NULL);
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
	test_assert_info(&settings);
	test_send_make_credential(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);

	/* The token is not spent: it turns alwaysUv off again, with subCommandParams. */
	zassert_equal(test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV,
				     TEST_CONFIG_PARAMETERS_ACCEPTED, TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_OK);
	settings.always_uv = false;
	test_assert_info(&settings);
}

ZTEST(security_key_user_verification, test_config_use_keeps_the_token_past_its_initial_time)
{
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG, NULL);
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);

	k_sleep(K_MSEC(SECURITY_KEY_CLIENT_PIN_TOKEN_INITIAL_USAGE_MS + 1000));
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
}

ZTEST(security_key_user_verification, test_config_needs_the_permission_and_its_tag)
{
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL |
				   SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION,
			   NULL);
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG, NULL);
	test_platform.token[SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE - 1U] ^= 0x01U;
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	zassert_equal(test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U,
				     TEST_WITHOUT_PROTOCOL),
		      SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
	test_platform.protocol = SECURITY_KEY_PIN_PROTOCOL_TWO + 1U;
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	/* alwaysUv is still off. */
	test_send_make_credential(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_OK);
}

ZTEST(security_key_user_verification, test_other_config_subcommands_are_refused)
{
	static const uint32_t subcommands[] = {
		SECURITY_KEY_CTAP_CONFIG_ENABLE_ENTERPRISE_ATTESTATION,
		SECURITY_KEY_CTAP_CONFIG_SET_MIN_PIN_LENGTH,
		SECURITY_KEY_CTAP_CONFIG_VENDOR_PROTOTYPE,
	};
	static const uint8_t no_subcommand[] = {SECURITY_KEY_CTAP_COMMAND_CONFIG, 0xa1,
						TEST_CONFIG_KEY_PROTOCOL,
						SECURITY_KEY_PIN_PROTOCOL_TWO};

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG, NULL);
	for (size_t index = 0U; index < ARRAY_SIZE(subcommands); index++) {
		zassert_equal(test_configure(subcommands[index], 0U, TEST_WITH_TOKEN),
			      SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND, "subcommand %u",
			      subcommands[index]);
	}
	/* subCommandParams of 65 bytes. */
	zassert_equal(test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV,
				     TEST_CONFIG_PARAMETERS_ACCEPTED + 1U, TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, no_subcommand,
			       sizeof(no_subcommand));
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER);
}

/** @verifies FR-14 */
ZTEST(security_key_client_pin, test_always_uv_without_pin_needs_a_pin_to_go_back)
{
	struct security_key_ctap_settings settings = {.always_uv = true};

	/* No PIN: alwaysUv is turned on freely. */
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITHOUT_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
	test_assert_info(&settings);
	test_send_make_credential(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);

	/* Turning it off needs a token, so a PIN first. */
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITHOUT_TOKEN),
		SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG, NULL);
	zassert_equal(
		test_configure(SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV, 0U, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
	settings.pin_set = true;
	settings.always_uv = false;
	test_assert_info(&settings);
}

/* Offset of the X coordinate of the public key in the response of a registration. */
#define TEST_REGISTRATION_PUBLIC_KEY_X                                                             \
	(TEST_REGISTRATION_ID + SECURITY_KEY_CREDENTIAL_ID_SIZE + 10U)

/* What a request of credential management holds in subCommandParams. */
struct test_management {
	/* rpIDHash: SHA-256 of this relying party, or NULL. */
	const char *relying_party;
	/* credentialID, or NULL. */
	const uint8_t *credential_id;
	/* user.id, a byte, with user.name; 0 for no user. */
	uint8_t user;
	/* user.name of the user. */
	const char *user_name;
};

/**
 * @brief Tell whether the last message received holds some bytes.
 *
 * @param bytes Bytes.
 * @param size Number of bytes.
 *
 * @retval true  Found.
 * @retval false Not found.
 */
static bool test_received_holds(const uint8_t *bytes, size_t size)
{
	for (size_t offset = 0U; (offset + size) <= security_key_test_received.length; offset++) {
		if (memcmp(&security_key_test_received.data[offset], bytes, size) == 0) {
			return true;
		}
	}

	return false;
}

/**
 * @brief Tell whether the last assertion gave numberOfCredentials: its last key.
 *
 * @param number Expected count.
 *
 * @retval true  numberOfCredentials is the last member, of this value.
 * @retval false It is not.
 */
static bool test_assertion_counts(uint8_t number)
{
	const size_t length = security_key_test_received.length;

	return (length > 2U) && (security_key_test_received.data[length - 2U] == 0x05U) &&
	       (security_key_test_received.data[length - 1U] == number);
}

/**
 * @brief Register a discoverable credential: user.id one byte, user.name "user", displayName
 * "User".
 *
 * @param relying_party Relying party identifier.
 * @param user user.id.
 * @param user_verification How the request carries the user verification.
 */
static void test_send_discoverable_registration(const char *relying_party, uint8_t user,
						enum test_user_verification user_verification)
{
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_MAKE_CREDENTIAL;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer, 5U + test_user_verification_count(user_verification));
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_bytes(&writer, test_client_data_hash, sizeof(test_client_data_hash));
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_text(&writer, relying_party, strlen(relying_party));
	security_key_cbor_put_unsigned(&writer, 3U);
	security_key_cbor_start_map(&writer, 3U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_bytes(&writer, &user, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "name");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "user");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "displayName");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "User");
	security_key_cbor_put_unsigned(&writer, 4U);
	security_key_cbor_start_array(&writer, 1U);
	security_key_cbor_start_map(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "alg");
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_ALGORITHM_ES256);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
	security_key_cbor_put_unsigned(&writer, 7U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "rk");
	security_key_cbor_put_bool(&writer, true);
	test_put_user_verification(&writer, user_verification, 8U);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);
}

/**
 * @brief Register a discoverable credential, after the user presence.
 *
 * @param relying_party Relying party identifier.
 * @param user user.id.
 * @param user_verification How the request carries the user verification.
 * @param[out] id Credential ID, or NULL.
 * @param[out] public_key_x X coordinate of its public key, or NULL.
 */
static void test_register_discoverable(const char *relying_party, uint8_t user,
				       enum test_user_verification user_verification, uint8_t *id,
				       uint8_t *public_key_x)
{
	test_send_discoverable_registration(relying_party, user, user_verification);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_OK, "user %u", user);
	zassert_equal(security_key_test_received.data[TEST_REGISTRATION_ID + 1U],
		      SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE);
	if (id != NULL) {
		(void)memcpy(id, &security_key_test_received.data[TEST_REGISTRATION_ID],
			     SECURITY_KEY_CREDENTIAL_ID_SIZE);
	}
	if (public_key_x != NULL) {
		(void)memcpy(public_key_x,
			     &security_key_test_received.data[TEST_REGISTRATION_PUBLIC_KEY_X],
			     SECURITY_KEY_CTAP_COORDINATE_SIZE);
	}
}

/**
 * @brief Send authenticatorGetAssertion without an allow list.
 *
 * @param relying_party Relying party identifier.
 * @param user_presence Ask for the user presence: the "up" option otherwise false.
 * @param user_verification How the request carries the user verification.
 */
static void test_send_discoverable_assertion(const char *relying_party, bool user_presence,
					     enum test_user_verification user_verification)
{
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_GET_ASSERTION;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer,
				    2U + (user_presence ? 0U : 1U) +
					    test_user_verification_count(user_verification));
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_text(&writer, relying_party, strlen(relying_party));
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_put_bytes(&writer, test_client_data_hash, sizeof(test_client_data_hash));
	if (!user_presence) {
		security_key_cbor_put_unsigned(&writer, 5U);
		security_key_cbor_start_map(&writer, 1U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "up");
		security_key_cbor_put_bool(&writer, false);
	}
	test_put_user_verification(&writer, user_verification, 6U);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);
}

/**
 * @brief Send a command without parameters and receive its response.
 *
 * @param command Command.
 * @param user_presence Confirm the user presence that the service asks for.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_command(uint8_t command, bool user_presence)
{
	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, &command, 1U);

	return test_answer(user_presence);
}

/**
 * @brief Send authenticatorCredentialManagement with the last token.
 *
 * @param subcommand subCommand.
 * @param management subCommandParams, or NULL.
 * @param user_verification How the request carries the token: the tag covers the subcommand,
 *        then subCommandParams.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_manage(uint32_t subcommand,
						 const struct test_management *management,
						 enum test_user_verification user_verification)
{
	uint8_t message[1U + 200U];
	uint8_t hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	uint8_t tag[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE] = {0};
	struct security_key_cbor_writer writer;
	size_t tag_length = 0U;
	size_t start = 0U;
	size_t message_size = 1U;
	size_t length = 0U;

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_CREDENTIAL_MANAGEMENT;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer,
				    1U + ((management != NULL) ? 1U : 0U) +
					    ((user_verification == TEST_WITH_TOKEN) ? 2U : 0U));
	security_key_cbor_put_unsigned(&writer, TEST_CONFIG_KEY_SUBCOMMAND);
	security_key_cbor_put_unsigned(&writer, subcommand);
	message[0] = (uint8_t)subcommand;
	if (management != NULL) {
		security_key_cbor_put_unsigned(&writer, TEST_CONFIG_KEY_PARAMETERS);
		start = writer.length;
		security_key_cbor_start_map(
			&writer, ((management->relying_party != NULL) ? 1U : 0U) +
					 ((management->credential_id != NULL) ? 1U : 0U) +
					 ((management->user != 0U) ? 1U : 0U));
		if (management->relying_party != NULL) {
			zassert_equal(psa_hash_compute(PSA_ALG_SHA_256,
						       (const uint8_t *)management->relying_party,
						       strlen(management->relying_party), hash,
						       sizeof(hash), &length),
				      PSA_SUCCESS);
			security_key_cbor_put_unsigned(&writer, 1U);
			security_key_cbor_put_bytes(&writer, hash, sizeof(hash));
		}
		if (management->credential_id != NULL) {
			security_key_cbor_put_unsigned(&writer, 2U);
			security_key_cbor_start_map(&writer, 2U);
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
			security_key_cbor_put_bytes(&writer, management->credential_id,
						    SECURITY_KEY_CREDENTIAL_ID_SIZE);
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
		}
		if (management->user != 0U) {
			security_key_cbor_put_unsigned(&writer, 3U);
			security_key_cbor_start_map(&writer, 2U);
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
			security_key_cbor_put_bytes(&writer, &management->user, 1U);
			SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "name");
			security_key_cbor_put_text(&writer, management->user_name,
						   strlen(management->user_name));
		}
		zassert_true((writer.length - start) < (sizeof(message) - 1U));
		(void)memcpy(&message[1], &test_request_buffer[1U + start], writer.length - start);
		message_size += writer.length - start;
	}
	if (user_verification == TEST_WITH_TOKEN) {
		zassert_ok(security_key_pin_protocol_authenticate(test_platform.protocol,
								  test_platform.token, message,
								  message_size, tag, &tag_length));
		security_key_cbor_put_unsigned(&writer, TEST_CONFIG_KEY_PROTOCOL);
		security_key_cbor_put_unsigned(&writer, test_platform.protocol);
		security_key_cbor_put_unsigned(&writer, TEST_CONFIG_KEY_PARAMETER);
		security_key_cbor_put_bytes(&writer, tag, tag_length);
	}
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);

	return test_answer(false);
}

/**
 * @brief Before each test: as for ClientPIN, no PIN, and a client data hash.
 *
 * @param fixture Unused.
 */
static void residents_before(void *fixture)
{
	client_pin_before(fixture);
	for (size_t index = 0U; index < sizeof(test_client_data_hash); index++) {
		test_client_data_hash[index] = (uint8_t)(0x60U + index);
	}
}

ZTEST_SUITE(security_key_residents, NULL, client_pin_setup, residents_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_residents, test_discoverable_credentials_sign_without_an_allow_list)
{
	static const uint8_t first_user[] = {0xa1, 0x62, 'i', 'd', 0x41, 0x0a};
	static const uint8_t second_user[] = {0xa1, 0x62, 'i', 'd', 0x41, 0x0b};
	uint8_t first[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t second[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_register_discoverable(TEST_RELYING_PARTY, 0x0aU, TEST_WITHOUT_TOKEN, first, NULL);

	test_send_discoverable_assertion(TEST_RELYING_PARTY, true, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds(first, sizeof(first)));
	zassert_true(test_received_holds(first_user, sizeof(first_user)), "user.id alone");
	zassert_false(test_assertion_counts(1U));

	/* Two accounts: the latest first, then the next one. */
	test_register_discoverable(TEST_RELYING_PARTY, 0x0bU, TEST_WITHOUT_TOKEN, second, NULL);
	test_register_discoverable(TEST_OTHER_RELYING_PARTY, 0x0cU, TEST_WITHOUT_TOKEN, NULL, NULL);
	test_send_discoverable_assertion(TEST_RELYING_PARTY, true, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds(second, sizeof(second)));
	zassert_true(test_received_holds(second_user, sizeof(second_user)));
	zassert_true(test_assertion_counts(2U));

	zassert_equal(test_command(SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION, false),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds(first, sizeof(first)));
	zassert_equal(test_command(SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION, false),
		      SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	test_send_discoverable_assertion("unknown.example", true, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
}

/** @verifies FR-14 */
ZTEST(security_key_residents, test_same_user_is_replaced_and_ten_fit)
{
	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_false(test_assertion_counts(2U), "one credential of the user");

	for (uint8_t user = 0x02U; user <= SECURITY_KEY_STORE_RECORD_COUNT; user++) {
		test_register_discoverable(TEST_RELYING_PARTY, user, TEST_WITHOUT_TOKEN, NULL,
					   NULL);
	}
	test_send_discoverable_registration(TEST_RELYING_PARTY, 0x7fU, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_KEY_STORE_FULL);

	/* The FIDO area keeps them across a power cycle. */
	test_power_cycle();
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_assertion_counts(SECURITY_KEY_STORE_RECORD_COUNT));
}

/** @verifies FR-14 */
ZTEST(security_key_residents, test_pin_needs_a_token_and_shows_the_names)
{
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	test_send_discoverable_registration(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL, TEST_RELYING_PARTY);
	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITH_TOKEN, NULL, NULL);
	zassert_equal(security_key_test_received.data[TEST_REGISTRATION_FLAGS],
		      SECURITY_KEY_CTAP_FLAG_USER_PRESENT | SECURITY_KEY_CTAP_FLAG_USER_VERIFIED |
			      SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL);

	/* Without the user verification, user.id alone; with it, the names too. */
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_false(test_received_holds((const uint8_t *)"User", 4U));
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITH_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds((const uint8_t *)"User", 4U));
	zassert_true(test_received_holds((const uint8_t *)"displayName", 11U));
}

/** @verifies FR-14 */
ZTEST(security_key_residents, test_credentials_are_listed_with_a_management_token)
{
	static const char long_party[] = "a-long-relying-party-identifier.example.com";
	static const uint8_t metadata[] = {0xa2, 0x01, 0x03, 0x02, 0x07};
	static const uint8_t ellipsis[] = {0xe2, 0x80, 0xa6};
	const struct test_management parties = {.relying_party = TEST_RELYING_PARTY};
	uint8_t first_x[SECURITY_KEY_CTAP_COORDINATE_SIZE];
	uint8_t second_x[SECURITY_KEY_CTAP_COORDINATE_SIZE];

	test_register_discoverable(long_party, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, first_x);
	test_register_discoverable(TEST_RELYING_PARTY, 0x02U, TEST_WITHOUT_TOKEN, NULL, second_x);
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_CREDENTIAL_MANAGEMENT, NULL);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA, NULL,
				  TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(security_key_test_received.length, 1U + sizeof(metadata));
	zassert_mem_equal(&security_key_test_received.data[1], metadata, sizeof(metadata));

	/* The relying parties, the latest first; the long identifier truncated. */
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_BEGIN, NULL,
				  TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds((const uint8_t *)TEST_RELYING_PARTY,
					 strlen(TEST_RELYING_PARTY)));
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT, NULL,
				  TEST_WITHOUT_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds(ellipsis, sizeof(ellipsis)));
	zassert_true(test_received_holds((const uint8_t *)".example.com", 12U));
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT, NULL,
				  TEST_WITHOUT_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	/* The credentials of a relying party, with the public keys of their registration. */
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parties, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds(second_x, sizeof(second_x)));
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT,
			    NULL, TEST_WITHOUT_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds(first_x, sizeof(first_x)));
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT,
			    NULL, TEST_WITHOUT_TOKEN),
		SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
}

/** @verifies FR-14 */
ZTEST(security_key_residents, test_deleted_credential_stops_signing)
{
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t other[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	const struct test_management deletion = {.credential_id = id};
	const struct test_management renaming = {
		.credential_id = other, .user = 0x02U, .user_name = "renamed"};

	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, id, NULL);
	test_register_discoverable(TEST_RELYING_PARTY, 0x02U, TEST_WITHOUT_TOKEN, other, NULL);
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_CREDENTIAL_MANAGEMENT, NULL);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL,
				  &deletion, TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL,
				  &deletion, TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);

	/* Not in the discoverable credentials, and not from an allow list either. */
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_false(test_assertion_counts(2U));
	zassert_false(test_received_holds(id, sizeof(id)));
	test_send_get_assertion(TEST_RELYING_PARTY, id, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);

	/* The other one is renamed. */
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_UPDATE_USER, &renaming,
				  TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_OK);
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITH_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds((const uint8_t *)"renamed", 7U));
}

ZTEST(security_key_residents, test_management_token_bound_to_a_relying_party)
{
	const struct test_management parties = {.relying_party = TEST_RELYING_PARTY};
	const struct test_management others = {.relying_party = TEST_OTHER_RELYING_PARTY};

	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
	test_register_discoverable(TEST_OTHER_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA, NULL,
				  TEST_WITHOUT_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED);

	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_CREDENTIAL_MANAGEMENT, TEST_RELYING_PARTY);
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA, NULL,
				  TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &others, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parties, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);

	/* A token of the other permissions. */
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, NULL);
	zassert_equal(test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA, NULL,
				  TEST_WITH_TOKEN),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
}

/** @verifies FR-14 */
ZTEST(security_key_residents, test_reset_erases_the_credentials_and_the_pin)
{
	struct security_key_ctap_settings settings = {0};
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
	(void)test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id);
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	test_power_cycle();
	zassert_equal(test_command(SECURITY_KEY_CTAP_COMMAND_RESET, true),
		      SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_FACTORY_RESET,
							 SECURITY_LOG_FUNCTION_SECURITY_KEY),
		      1U);

	test_assert_info(&settings);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	/* A new master secret: the credential of before is not of this badge any more. */
	test_send_get_assertion(TEST_RELYING_PARTY, id, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	(void)test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id);
}

ZTEST(security_key_residents, test_reset_needs_its_window_and_the_user)
{
	static const uint8_t reset[] = {SECURITY_KEY_CTAP_COMMAND_RESET};

	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, reset,
			       sizeof(reset));
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	security_key_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED);
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_COMMAND_TIMEOUT));
	security_key_test_assert_cbor_status(test_channel,
					     SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED);

	k_sleep(K_MSEC(SECURITY_KEY_CTAP_RESET_WINDOW_MS + 1000));
	zassert_equal(test_command(SECURITY_KEY_CTAP_COMMAND_RESET, false),
		      SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);

	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK, "nothing erased");
}

/* Longest wait for the result of the erase: each access without an answer takes a while. */
#define TEST_ERASE_TIMEOUT_MS (5000 * SECURITY_KEY_TEST_TIME_FACTOR)

/* Time given to the service to do nothing. */
#define TEST_NO_REACTION_MS (100 * SECURITY_KEY_TEST_TIME_FACTOR)

/* More refusals than the transfers of a test: the secure element does not answer. */
#define TEST_SILENT_TRANSFERS 100000U

/* Zone of the STSAFE-A120 that is data zone 0 of the crypto service: the FIDO area. */
#define TEST_FIDO_DEVICE_ZONE 9U

/* Byte of a FIDO area that the service did not write. */
#define TEST_FOREIGN_BYTE 0xA5U

/* Content of the FIDO area in the emulated secure element. */
static uint8_t test_fido_area[SECURITY_KEY_STORE_AREA_SIZE];

/**
 * @brief Publish a step of the erase of the user data, as the application does.
 *
 * @param step Step.
 */
static void test_publish_erase(enum user_data_erase_step step)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.user_data_erase_step = (uint8_t)step,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Read the result of the service in the erase.
 *
 * @return Result.
 */
static enum user_data_erase_result test_erase_result(void)
{
	struct security_key_state_message state;

	zassert_ok(zbus_chan_read(&security_key_state_channel, &state, K_MSEC(100)));

	return state.erase_result;
}

/**
 * @brief Wait for the result of the service in the erase.
 *
 * @return Result, USER_DATA_ERASE_RESULT_NONE without one in time.
 */
static enum user_data_erase_result test_wait_for_erase(void)
{
	for (int elapsed = 0; elapsed < TEST_ERASE_TIMEOUT_MS; elapsed++) {
		const enum user_data_erase_result result = test_erase_result();

		if (result != USER_DATA_ERASE_RESULT_NONE) {
			return result;
		}
		k_sleep(K_MSEC(1));
	}

	return USER_DATA_ERASE_RESULT_NONE;
}

/**
 * @brief Wait until the crypto service reports that the secure element does not answer.
 *
 * @retval true  Reported.
 * @retval false Not in time.
 */
static bool test_wait_for_crypto_fault(void)
{
	struct crypto_state_message state;

	for (int elapsed = 0; elapsed < TEST_ERASE_TIMEOUT_MS; elapsed++) {
		zassert_ok(zbus_chan_read(&crypto_state_channel, &state, K_MSEC(100)));
		if (!state.healthy) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

/**
 * @brief Tell whether the FIDO area of the emulated secure element holds zeros only.
 *
 * @retval true  It does.
 * @retval false It holds data.
 */
static bool test_fido_area_is_zero(void)
{
	zassert_ok(stsafe_a120_emulator_read_zone(security_key_test_emulator, TEST_FIDO_DEVICE_ZONE,
						  SECURITY_KEY_STORE_AREA_OFFSET, test_fido_area,
						  sizeof(test_fido_area)));
	for (size_t index = 0U; index < sizeof(test_fido_area); index++) {
		if (test_fido_area[index] != 0U) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Tell whether the emulated secure element holds the master secret.
 *
 * @retval true  It does.
 * @retval false The slot is empty.
 */
static bool test_master_secret_is_present(void)
{
	struct stsafe_a120_emulator_symmetric_key_slot slot;

	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(
		security_key_test_emulator, SECURITY_KEY_CREDENTIAL_SECRET_SLOT, &slot));

	return slot.present;
}

/**
 * @brief After each test: the secure element answers, and the application is in Run.
 *
 * @param fixture Unused.
 */
static void erase_after(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_refuse_next_transfers(security_key_test_emulator, 0U);
	security_key_test_publish_application_state(false);
	k_sleep(K_MSEC(TEST_NO_REACTION_MS));
}

ZTEST_SUITE(security_key_erase, NULL, client_pin_setup, residents_before, erase_after, NULL);

/** @verifies REG-08, FW-26, FR-14 */
ZTEST(security_key_erase, test_services_step_erases_the_credentials_and_the_pin)
{
	const struct security_key_ctap_settings settings = {0};
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
	test_register_discoverable(TEST_RELYING_PARTY, 0x02U, TEST_WITHOUT_TOKEN, NULL, NULL);
	(void)test_register(TEST_RELYING_PARTY, TEST_WITHOUT_TOKEN, id);
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	test_publish_erase(USER_DATA_ERASE_STEP_BEGIN);
	k_sleep(K_MSEC(TEST_NO_REACTION_MS));
	zassert_equal(test_erase_result(), USER_DATA_ERASE_RESULT_NONE);
	zassert_false(test_fido_area_is_zero());
	zassert_true(test_master_secret_is_present());

	/* Long after the window of authenticatorReset. */
	k_sleep(K_MSEC(SECURITY_KEY_CTAP_RESET_WINDOW_MS + 1000));
	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	zassert_true(test_fido_area_is_zero());
	zassert_false(test_master_secret_is_present());

	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);
	k_sleep(K_MSEC(TEST_NO_REACTION_MS));
	zassert_equal(test_erase_result(), USER_DATA_ERASE_RESULT_NONE);

	/* As a new badge. */
	security_key_test_publish_application_state(false);
	k_sleep(K_MSEC(TEST_NO_REACTION_MS));
	test_assert_info(&settings);
	zassert_equal(test_retries(NULL), SECURITY_KEY_STORE_PIN_ATTEMPTS);
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	test_send_get_assertion(TEST_RELYING_PARTY, id, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
}

/** @verifies REG-08, FW-26 */
ZTEST(security_key_erase, test_area_that_is_not_valid_is_erased)
{
	(void)memset(test_fido_area, TEST_FOREIGN_BYTE, sizeof(test_fido_area));
	zassert_ok(stsafe_a120_emulator_write_zone(
		security_key_test_emulator, TEST_FIDO_DEVICE_ZONE, SECURITY_KEY_STORE_AREA_OFFSET,
		test_fido_area, sizeof(test_fido_area)));
	zassert_false(test_master_secret_is_present(), "no credential was made");

	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	zassert_true(test_fido_area_is_zero());
}

/** @verifies REG-08, FW-26 */
ZTEST(security_key_erase, test_area_is_erased_when_the_master_secret_is_not)
{
	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		security_key_test_emulator, STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_NEVER, false, false));

	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_FAILED);
	zassert_true(test_master_secret_is_present());
	zassert_true(test_fido_area_is_zero());
}

/** @verifies REG-08, FW-26 */
ZTEST(security_key_erase, test_secure_element_without_an_answer_fails_and_a_later_erase_succeeds)
{
	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);

	stsafe_a120_emulator_refuse_next_transfers(security_key_test_emulator,
						   TEST_SILENT_TRANSFERS);
	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_FAILED);
	zassert_true(security_key_test_wait_for_health(false));

	/* The crypto service gave up on the access, which still runs to its end. */
	zassert_true(test_wait_for_crypto_fault());
	stsafe_a120_emulator_refuse_next_transfers(security_key_test_emulator, 0U);
	security_key_test_publish_application_state(false);
	k_sleep(K_MSEC(TEST_NO_REACTION_MS));
	zassert_equal(test_erase_result(), USER_DATA_ERASE_RESULT_NONE);

	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	zassert_true(test_fido_area_is_zero());
	zassert_false(test_master_secret_is_present());
	zassert_true(security_key_test_wait_for_health(true));
}

/** @verifies REG-08, FW-26 */
ZTEST(security_key_erase, test_command_that_waits_for_the_user_is_cancelled)
{
	test_send_discoverable_registration(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN);
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);

	test_publish_erase(USER_DATA_ERASE_STEP_BEGIN);

	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_COMMAND_TIMEOUT));
	security_key_test_assert_cbor_status(test_channel,
					     SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED);
	security_key_test_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);

	/* A late confirmation makes no credential. */
	security_key_test_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	zassert_equal(security_key_test_receive(SECURITY_KEY_TEST_SILENCE), -EAGAIN);
	zassert_true(test_fido_area_is_zero());
}

/** @verifies REG-08, FW-26 */
ZTEST(security_key_erase, test_no_command_is_run_until_the_erase_ends)
{
	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);

	test_send_discoverable_registration(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
	zassert_equal(test_command(SECURITY_KEY_CTAP_COMMAND_RESET, false),
		      SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED);
	zassert_true(test_fido_area_is_zero());
	zassert_false(test_master_secret_is_present());

	security_key_test_publish_application_state(false);
	k_sleep(K_MSEC(TEST_NO_REACTION_MS));
	test_register_discoverable(TEST_RELYING_PARTY, 0x01U, TEST_WITHOUT_TOKEN, NULL, NULL);
}

/* The key of hmac-secret in an extensions map, with its text head. */
static const uint8_t test_hmac_secret_key[] = {0x6b, 'h', 'm', 'a', 'c', '-',
					       's',  'e', 'c', 'r', 'e', 't'};

/* An hmac-secret request of the tests. */
struct test_hmac_request {
	/* Credential of the allow list, or NULL for the discoverable credentials. */
	const uint8_t *id;
	/* Salts: one or two of 32 bytes, or another size. */
	const uint8_t *salts;
	/* Size of the salts. */
	size_t salts_size;
	/* pinUvAuthProtocol, 0 to leave it out: protocol one then. */
	uint32_t protocol;
	/* Spoil saltAuth. */
	bool wrong_tag;
	/* Agree on a new secret first: getKeyAgreement. */
	bool agree;
	/* The "up" option false. */
	bool silent;
	/* How the request carries the user verification. */
	enum test_user_verification user_verification;
};

/**
 * @brief Find the value of a byte string after a key in the last response.
 *
 * @param key Key with its text head.
 * @param key_size Size of the key.
 * @param[out] value The bytes, in the response.
 * @param[out] size Size of the bytes.
 *
 * @retval true  Found: the key, then a byte string of one length byte.
 * @retval false Not found.
 */
static bool test_find_bytes_after(const uint8_t *key, size_t key_size, const uint8_t **value,
				  size_t *size)
{
	const uint8_t *const data = security_key_test_received.data;

	for (size_t offset = 0U; (offset + key_size + 2U) <= security_key_test_received.length;
	     offset++) {
		if ((memcmp(&data[offset], key, key_size) == 0) &&
		    (data[offset + key_size] == 0x58U)) {
			*size = data[offset + key_size + 1U];
			*value = &data[offset + key_size + 2U];
			return true;
		}
	}

	return false;
}

/**
 * @brief Send a registration with extensions.
 *
 * @param relying_party Relying party identifier.
 * @param user user.id, for a discoverable credential; 0 for a non-discoverable one.
 * @param cred_protect credProtect level, 0 to leave it out.
 * @param hmac_secret Ask for hmac-secret.
 * @param user_verification How the request carries the user verification.
 */
static void test_send_extended_registration(const char *relying_party, uint8_t user,
					    uint32_t cred_protect, bool hmac_secret,
					    enum test_user_verification user_verification)
{
	static const uint8_t default_user = 0x75U;
	struct security_key_cbor_writer writer;
	size_t length = 0U;

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_MAKE_CREDENTIAL;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(&writer,
				    5U + ((user != 0U) ? 1U : 0U) +
					    test_user_verification_count(user_verification));
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_put_bytes(&writer, test_client_data_hash, sizeof(test_client_data_hash));
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_text(&writer, relying_party, strlen(relying_party));
	security_key_cbor_put_unsigned(&writer, 3U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_bytes(&writer, (user != 0U) ? &user : &default_user, 1U);
	security_key_cbor_put_unsigned(&writer, 4U);
	security_key_cbor_start_array(&writer, 1U);
	security_key_cbor_start_map(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "alg");
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_ALGORITHM_ES256);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
	security_key_cbor_put_unsigned(&writer, 6U);
	security_key_cbor_start_map(&writer,
				    ((cred_protect != 0U) ? 1U : 0U) + (hmac_secret ? 1U : 0U));
	if (cred_protect != 0U) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "credProtect");
		security_key_cbor_put_unsigned(&writer, cred_protect);
	}
	if (hmac_secret) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "hmac-secret");
		security_key_cbor_put_bool(&writer, true);
	}
	if (user != 0U) {
		security_key_cbor_put_unsigned(&writer, 7U);
		security_key_cbor_start_map(&writer, 1U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "rk");
		security_key_cbor_put_bool(&writer, true);
	}
	test_put_user_verification(&writer, user_verification, 8U);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);
}

/**
 * @brief Register a credential with extensions, after the user presence, and keep its ID.
 *
 * @param relying_party Relying party identifier.
 * @param user user.id, for a discoverable credential; 0 for a non-discoverable one.
 * @param cred_protect credProtect level, 0 to leave it out.
 * @param hmac_secret Ask for hmac-secret.
 * @param user_verification How the request carries the user verification.
 * @param[out] id Credential ID.
 */
static void test_register_extended(const char *relying_party, uint8_t user, uint32_t cred_protect,
				   bool hmac_secret, enum test_user_verification user_verification,
				   uint8_t *id)
{
	test_send_extended_registration(relying_party, user, cred_protect, hmac_secret,
					user_verification);
	zassert_equal(test_answer(true), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(security_key_test_received.data[TEST_REGISTRATION_FLAGS] &
			      SECURITY_KEY_CTAP_FLAG_EXTENSIONS,
		      SECURITY_KEY_CTAP_FLAG_EXTENSIONS);
	(void)memcpy(id, &security_key_test_received.data[TEST_REGISTRATION_ID],
		     SECURITY_KEY_CREDENTIAL_ID_SIZE);
}

/**
 * @brief Ask for hmac-secret in an authentication, then decrypt its outputs.
 *
 * @param request The request.
 * @param[out] outputs Decrypted outputs, 64 bytes of room.
 * @param[out] outputs_length Their length.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status test_hmac_secret(const struct test_hmac_request *request,
						      uint8_t *outputs, size_t *outputs_length)
{
	const uint32_t protocol =
		(request->protocol != 0U) ? request->protocol : SECURITY_KEY_PIN_PROTOCOL_ONE;
	uint8_t salt_encrypted[SECURITY_KEY_CTAP_HMAC_SECRET_SALT_ENCRYPTED_SIZE_MAX + 16U];
	uint8_t salt_authentication[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE];
	struct security_key_cbor_writer writer;
	size_t salt_encrypted_length = 0U;
	size_t salt_authentication_length = 0U;
	const uint8_t *encrypted = NULL;
	size_t encrypted_size = 0U;
	size_t length = 0U;
	enum security_key_ctap_status status;

	if (request->agree) {
		test_agree(protocol);
	}
	zassert_ok(security_key_pin_protocol_encrypt(
		&test_platform.secret, request->salts, request->salts_size, salt_encrypted,
		sizeof(salt_encrypted), &salt_encrypted_length));
	zassert_ok(security_key_pin_protocol_authenticate(
		protocol, test_platform.secret.hmac_key, salt_encrypted, salt_encrypted_length,
		salt_authentication, &salt_authentication_length));
	if (request->wrong_tag) {
		salt_authentication[0] ^= 0x01U;
	}

	test_request_buffer[0] = SECURITY_KEY_CTAP_COMMAND_GET_ASSERTION;
	security_key_cbor_writer_init(&writer, &test_request_buffer[1],
				      sizeof(test_request_buffer) - 1U);
	security_key_cbor_start_map(
		&writer, 3U + ((request->id != NULL) ? 1U : 0U) + (request->silent ? 1U : 0U) +
				 test_user_verification_count(request->user_verification));
	security_key_cbor_put_unsigned(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, TEST_RELYING_PARTY);
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_put_bytes(&writer, test_client_data_hash, sizeof(test_client_data_hash));
	if (request->id != NULL) {
		security_key_cbor_put_unsigned(&writer, 3U);
		security_key_cbor_start_array(&writer, 1U);
		security_key_cbor_start_map(&writer, 2U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
		security_key_cbor_put_bytes(&writer, request->id, SECURITY_KEY_CREDENTIAL_ID_SIZE);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");
	}
	security_key_cbor_put_unsigned(&writer, 4U);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "hmac-secret");
	security_key_cbor_start_map(&writer, (request->protocol != 0U) ? 4U : 3U);
	security_key_cbor_put_unsigned(&writer, 1U);
	security_key_cbor_start_map(&writer, 5U);
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE);
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE_EC2);
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_ALGORITHM);
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_ALGORITHM_ECDH_ES_HKDF_256);
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE);
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_CURVE_P256);
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_X);
	security_key_cbor_put_bytes(&writer, &test_platform.public_key[1],
				    SECURITY_KEY_CTAP_COORDINATE_SIZE);
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_COSE_Y);
	security_key_cbor_put_bytes(
		&writer, &test_platform.public_key[1U + SECURITY_KEY_CTAP_COORDINATE_SIZE],
		SECURITY_KEY_CTAP_COORDINATE_SIZE);
	security_key_cbor_put_unsigned(&writer, 2U);
	security_key_cbor_put_bytes(&writer, salt_encrypted, salt_encrypted_length);
	security_key_cbor_put_unsigned(&writer, 3U);
	security_key_cbor_put_bytes(&writer, salt_authentication, salt_authentication_length);
	if (request->protocol != 0U) {
		security_key_cbor_put_unsigned(&writer, 4U);
		security_key_cbor_put_unsigned(&writer, request->protocol);
	}
	if (request->silent) {
		security_key_cbor_put_unsigned(&writer, 5U);
		security_key_cbor_start_map(&writer, 1U);
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "up");
		security_key_cbor_put_bool(&writer, false);
	}
	test_put_user_verification(&writer, request->user_verification, 6U);
	zassert_ok(security_key_cbor_finish(&writer, &length));

	security_key_test_send(test_channel, SECURITY_KEY_CTAPHID_COMMAND_CBOR, test_request_buffer,
			       1U + length);
	status = test_answer(!request->silent);
	*outputs_length = 0U;
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		zassert_true(test_find_bytes_after(test_hmac_secret_key,
						   sizeof(test_hmac_secret_key), &encrypted,
						   &encrypted_size));
		zassert_ok(security_key_pin_protocol_decrypt(&test_platform.secret, encrypted,
							     encrypted_size, outputs, 64U,
							     outputs_length));
		zassert_equal(*outputs_length, request->salts_size);
	}

	return status;
}

ZTEST_SUITE(security_key_extensions, NULL, client_pin_setup, residents_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_extensions, test_hmac_secret_outputs_are_stable_per_credential)
{
	static const uint32_t protocols[] = {0U, SECURITY_KEY_PIN_PROTOCOL_ONE,
					     SECURITY_KEY_PIN_PROTOCOL_TWO};
	static const uint8_t hmac_secret_true[] = {0x6b, 'h', 'm', 'a', 'c', '-', 's',
						   'e',  'c', 'r', 'e', 't', 0xf5};
	uint8_t salts[64];
	uint8_t swapped[64];
	uint8_t first[64];
	uint8_t outputs[64];
	size_t length = 0U;
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t other[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	struct test_hmac_request request = {
		.id = id, .salts = salts, .salts_size = 32U, .agree = true};

	for (size_t index = 0U; index < sizeof(salts); index++) {
		salts[index] = (uint8_t)index;
		swapped[(index + 32U) % 64U] = (uint8_t)index;
	}
	test_register_extended(TEST_RELYING_PARTY, 0U, 0U, true, TEST_WITHOUT_TOKEN, id);
	zassert_true(test_received_holds(hmac_secret_true, sizeof(hmac_secret_true)));
	test_register_extended(TEST_RELYING_PARTY, 0U, 0U, true, TEST_WITHOUT_TOKEN, other);

	zassert_equal(test_hmac_secret(&request, first, &length), SECURITY_KEY_CTAP_STATUS_OK);

	/* The same salt gives the same output, with every protocol and a new secret. */
	for (size_t index = 0U; index < ARRAY_SIZE(protocols); index++) {
		request.protocol = protocols[index];
		zassert_equal(test_hmac_secret(&request, outputs, &length),
			      SECURITY_KEY_CTAP_STATUS_OK, "protocol %u", protocols[index]);
		zassert_mem_equal(outputs, first, 32U, "protocol %u", protocols[index]);
	}

	/* Two salts: one output each, in their order. */
	request.salts_size = 64U;
	zassert_equal(test_hmac_secret(&request, outputs, &length), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(outputs, first, 32U);
	(void)memcpy(first, outputs, sizeof(first));
	request.salts = swapped;
	zassert_equal(test_hmac_secret(&request, outputs, &length), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(outputs, &first[32], 32U);
	zassert_mem_equal(&outputs[32], first, 32U);

	/* Another credential, other outputs. */
	request.id = other;
	request.salts = salts;
	zassert_equal(test_hmac_secret(&request, outputs, &length), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(memcmp(outputs, first, 32U) != 0);
}

/** @verifies FR-14 */
ZTEST(security_key_extensions, test_hmac_secret_depends_on_the_user_verification)
{
	uint8_t salts[32] = {0x5a};
	uint8_t without[64];
	uint8_t with[64];
	size_t length = 0U;
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	struct test_hmac_request request = {
		.id = id, .salts = salts, .salts_size = sizeof(salts), .agree = true};

	test_register_extended(TEST_RELYING_PARTY, 0x01U, 0U, true, TEST_WITHOUT_TOKEN, id);
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	zassert_equal(test_hmac_secret(&request, without, &length), SECURITY_KEY_CTAP_STATUS_OK);
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	request.user_verification = TEST_WITH_TOKEN;
	request.protocol = SECURITY_KEY_PIN_PROTOCOL_TWO;
	zassert_equal(test_hmac_secret(&request, with, &length), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(memcmp(without, with, 32U) != 0, "CredRandomWithUV");

	/* The discoverable credential too, without an allow list. */
	request.id = NULL;
	request.user_verification = TEST_WITHOUT_TOKEN;
	zassert_equal(test_hmac_secret(&request, with, &length), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(with, without, 32U);
}

ZTEST(security_key_extensions, test_hmac_secret_refusals)
{
	uint8_t salts[48] = {0x11};
	uint8_t outputs[64];
	size_t length = 0U;
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	struct test_hmac_request request = {
		.id = id, .salts = salts, .salts_size = 32U, .agree = true, .wrong_tag = true};

	test_register_extended(TEST_RELYING_PARTY, 0U, 0U, true, TEST_WITHOUT_TOKEN, id);

	/* After the user presence: a wrong saltAuth, salts of 48 bytes. */
	zassert_equal(test_hmac_secret(&request, outputs, &length),
		      SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID);
	request.wrong_tag = false;
	request.salts_size = sizeof(salts);
	zassert_equal(test_hmac_secret(&request, outputs, &length),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);

	/* Without the user presence: refused at once. */
	request.salts_size = 32U;
	request.silent = true;
	zassert_equal(test_hmac_secret(&request, outputs, &length),
		      SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_OPTION);

	/* A secret of the previous power cycle. */
	request.silent = false;
	request.agree = false;
	test_power_cycle();
	zassert_equal(test_hmac_secret(&request, outputs, &length),
		      SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER);
}

/** @verifies FR-14 */
ZTEST(security_key_extensions, test_cred_protect_is_kept_and_enforced)
{
	static const uint8_t level_two[] = {0x6b, 'c', 'r', 'e', 'd', 'P', 'r',
					    'o',  't', 'e', 'c', 't', 0x02};
	static const uint8_t level_three[] = {0x0a, 0x03};
	const struct test_management parties = {.relying_party = TEST_RELYING_PARTY};
	uint8_t required[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t with_list[SECURITY_KEY_CREDENTIAL_ID_SIZE];

	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL, TEST_RELYING_PARTY);
	test_register_extended(TEST_RELYING_PARTY, 0x01U, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED,
			       false, TEST_WITH_TOKEN, required);
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL, TEST_RELYING_PARTY);
	test_register_extended(TEST_RELYING_PARTY, 0x02U,
			       SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL_WITH_ID_LIST, false,
			       TEST_WITH_TOKEN, with_list);
	zassert_true(test_received_holds(level_two, sizeof(level_two)));

	/* Without the user verification: not discoverable, the required one not in a list. */
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	test_send_get_assertion(TEST_RELYING_PARTY, required, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS);
	test_send_get_assertion(TEST_RELYING_PARTY, with_list, false, TEST_WITHOUT_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);

	/* With it: both. */
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION, TEST_RELYING_PARTY);
	test_send_discoverable_assertion(TEST_RELYING_PARTY, false, TEST_WITH_TOKEN);
	zassert_equal(test_answer(false), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_assertion_counts(2U));

	/* The management gives the level. */
	test_get_token_for(SECURITY_KEY_CTAP_PERMISSION_CREDENTIAL_MANAGEMENT, NULL);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN,
			    &parties, TEST_WITH_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_equal(
		test_manage(SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT,
			    NULL, TEST_WITHOUT_TOKEN),
		SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(test_received_holds(level_three, sizeof(level_three)));
}
