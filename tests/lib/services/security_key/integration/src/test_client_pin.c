/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security key service: authenticatorClientPIN over the FIDO HID
 * interface, with the PIN in the FIDO area of the emulated STSAFE-A120. The tests play the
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
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/drivers/stsafe_a120_emulator.h>

#include "fake_security_key_hid.h"
#include "security_key_cbor.h"
#include "security_key_client_pin.h"
#include "security_key_ctap_codes.h"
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
	zassert_ok(security_key_test_receive(K_SECONDS(2)));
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

/** @verifies FR-14 */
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
}

/** @verifies FR-14 */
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
}

/** @verifies FR-14 */
ZTEST(security_key_client_pin, test_pin_is_changed)
{
	zassert_equal(test_set_pin(TEST_PIN), SECURITY_KEY_CTAP_STATUS_OK);

	zassert_equal(test_change_pin(TEST_PIN, TEST_NEW_PIN, true), SECURITY_KEY_CTAP_STATUS_OK);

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
	zassert_ok(security_key_test_receive(K_SECONDS(5)));
	security_key_test_assert_cbor_status(test_channel, SECURITY_KEY_CTAP_STATUS_OTHER);
	zassert_true(security_key_test_wait_for_health(false));
	stsafe_a120_emulator_refuse_next_transfers(security_key_test_emulator, 0U);

	/* The secure element answers again: the next request restores the health. */
	security_key_test_new_secure_element(true, true);
	zassert_equal(test_client_pin(&request), SECURITY_KEY_CTAP_STATUS_OK);
	zassert_true(security_key_test_wait_for_health(true));
}
