/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security key service: the PIN/UV auth protocols, against reference
 * vectors (pin_vectors.h) and against a platform played by the tests with PSA, and the FIDO area
 * of the secure element on the STSAFE-A120 emulator.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include "pin_vectors.h"
#include "security_key_ctap_response.h"
#include "security_key_pin_protocol.h"
#include "security_key_store.h"
#include "security_key_test.h"

/* A protocol number that CTAP 2.1 does not define. */
#define TEST_UNSUPPORTED_PROTOCOL 3U

/* Size of the plaintext of the vectors. */
#define TEST_PLAINTEXT_SIZE 64U

/* Message of the tag vectors. */
static const uint8_t test_message[] = "Tessera message";

/* Size of the message without its terminating NUL. */
#define TEST_MESSAGE_SIZE (sizeof(test_message) - 1U)

/* Key agreement key of the badge. */
static struct security_key_pin_protocol_key_agreement test_key_agreement;

/**
 * @brief Z of the vectors: 0x20 to 0x3f.
 *
 * @param[out] shared_point Z.
 */
static void test_shared_point(uint8_t *shared_point)
{
	for (size_t index = 0U; index < SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE; index++) {
		shared_point[index] = (uint8_t)(0x20U + index);
	}
}

/**
 * @brief Plaintext of the vectors: 0x00 to 0x3f.
 *
 * @param[out] plaintext Plaintext, TEST_PLAINTEXT_SIZE bytes.
 */
static void test_plaintext(uint8_t *plaintext)
{
	for (size_t index = 0U; index < TEST_PLAINTEXT_SIZE; index++) {
		plaintext[index] = (uint8_t)index;
	}
}

/**
 * @brief A secret of the vectors.
 *
 * @param protocol Protocol.
 * @param[out] secret Secret.
 */
static void test_vector_secret(uint32_t protocol, struct security_key_pin_protocol_secret *secret)
{
	uint8_t shared_point[SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE];

	test_shared_point(shared_point);
	zassert_ok(security_key_pin_protocol_derive(protocol, shared_point, secret));
}

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *pin_setup(void)
{
	security_key_test_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired, and no key agreement key.
 *
 * @param fixture Unused.
 */
static void pin_before(void *fixture)
{
	ARG_UNUSED(fixture);

	security_key_test_new_secure_element(true, false);
	security_key_pin_protocol_destroy(&test_key_agreement);
}

ZTEST_SUITE(security_key_pin, NULL, pin_setup, pin_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_pin, test_secrets_follow_the_derivation_of_each_protocol)
{
	struct security_key_pin_protocol_secret secret;
	uint8_t shared_point[SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE];

	test_vector_secret(SECURITY_KEY_PIN_PROTOCOL_ONE, &secret);
	zassert_mem_equal(secret.hmac_key, pin_vector_protocol_one_key, sizeof(secret.hmac_key));
	zassert_mem_equal(secret.aes_key, pin_vector_protocol_one_key, sizeof(secret.aes_key));

	test_vector_secret(SECURITY_KEY_PIN_PROTOCOL_TWO, &secret);
	zassert_mem_equal(secret.hmac_key, pin_vector_protocol_two_hmac_key,
			  sizeof(secret.hmac_key));
	zassert_mem_equal(secret.aes_key, pin_vector_protocol_two_aes_key, sizeof(secret.aes_key));

	test_shared_point(shared_point);
	zassert_equal(
		security_key_pin_protocol_derive(TEST_UNSUPPORTED_PROTOCOL, shared_point, &secret),
		-EINVAL);
	zassert_false(security_key_pin_protocol_is_supported(TEST_UNSUPPORTED_PROTOCOL));
}

/** @verifies FR-14 */
ZTEST(security_key_pin, test_protocol_one_encrypts_with_an_iv_of_zeros)
{
	struct security_key_pin_protocol_secret secret;
	uint8_t plaintext[TEST_PLAINTEXT_SIZE];
	uint8_t ciphertext[sizeof(pin_vector_protocol_one_ciphertext)];
	uint8_t decrypted[TEST_PLAINTEXT_SIZE];
	size_t length = 0U;

	test_vector_secret(SECURITY_KEY_PIN_PROTOCOL_ONE, &secret);
	test_plaintext(plaintext);

	zassert_ok(security_key_pin_protocol_encrypt(&secret, plaintext, sizeof(plaintext),
						     ciphertext, sizeof(ciphertext), &length));
	zassert_equal(length, sizeof(pin_vector_protocol_one_ciphertext));
	zassert_mem_equal(ciphertext, pin_vector_protocol_one_ciphertext, length);

	zassert_ok(security_key_pin_protocol_decrypt(&secret, ciphertext, length, decrypted,
						     sizeof(decrypted), &length));
	zassert_equal(length, sizeof(plaintext));
	zassert_mem_equal(decrypted, plaintext, length);
}

/** @verifies FR-14 */
ZTEST(security_key_pin, test_protocol_two_puts_a_random_iv_before_the_ciphertext)
{
	struct security_key_pin_protocol_secret secret;
	uint8_t plaintext[TEST_PLAINTEXT_SIZE];
	uint8_t first[sizeof(pin_vector_protocol_two_ciphertext)];
	uint8_t second[sizeof(pin_vector_protocol_two_ciphertext)];
	uint8_t decrypted[TEST_PLAINTEXT_SIZE];
	size_t length = 0U;

	test_vector_secret(SECURITY_KEY_PIN_PROTOCOL_TWO, &secret);
	test_plaintext(plaintext);

	/* The ciphertext of the vector, with its IV. */
	zassert_ok(security_key_pin_protocol_decrypt(&secret, pin_vector_protocol_two_ciphertext,
						     sizeof(pin_vector_protocol_two_ciphertext),
						     decrypted, sizeof(decrypted), &length));
	zassert_equal(length, sizeof(plaintext));
	zassert_mem_equal(decrypted, plaintext, length);

	/* Two encryptions of one plaintext: two IVs, and each one decrypts. */
	zassert_ok(security_key_pin_protocol_encrypt(&secret, plaintext, sizeof(plaintext), first,
						     sizeof(first), &length));
	zassert_equal(length, SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE + sizeof(plaintext));
	zassert_ok(security_key_pin_protocol_encrypt(&secret, plaintext, sizeof(plaintext), second,
						     sizeof(second), &length));
	zassert_true(memcmp(first, second, SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE) != 0);
	zassert_ok(security_key_pin_protocol_decrypt(&secret, second, length, decrypted,
						     sizeof(decrypted), &length));
	zassert_mem_equal(decrypted, plaintext, sizeof(plaintext));
}

ZTEST(security_key_pin, test_lengths_that_are_not_whole_blocks_are_refused)
{
	struct security_key_pin_protocol_secret secret;
	uint8_t buffer[TEST_PLAINTEXT_SIZE + SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE] = {0};
	size_t length = 0U;

	test_vector_secret(SECURITY_KEY_PIN_PROTOCOL_ONE, &secret);
	zassert_equal(security_key_pin_protocol_encrypt(&secret, buffer, 15U, buffer,
							sizeof(buffer), &length),
		      -EINVAL);
	zassert_equal(security_key_pin_protocol_encrypt(&secret, buffer, 0U, buffer, sizeof(buffer),
							&length),
		      -EINVAL);
	zassert_equal(security_key_pin_protocol_decrypt(&secret, buffer, 17U, buffer,
							sizeof(buffer), &length),
		      -EINVAL);
	zassert_equal(security_key_pin_protocol_encrypt(&secret, buffer, 32U, buffer, 16U, &length),
		      -ENOMEM);

	test_vector_secret(SECURITY_KEY_PIN_PROTOCOL_TWO, &secret);
	/* An IV without a block. */
	zassert_equal(security_key_pin_protocol_decrypt(&secret, buffer,
							SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE,
							buffer, sizeof(buffer), &length),
		      -EINVAL);
	zassert_equal(security_key_pin_protocol_encrypt(&secret, buffer, 32U, buffer, 32U, &length),
		      -ENOMEM, "no room for the IV");
}

/** @verifies FR-14 */
ZTEST(security_key_pin, test_tags_have_the_size_of_their_protocol)
{
	uint8_t tag[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE];
	size_t length = 0U;

	zassert_ok(security_key_pin_protocol_authenticate(SECURITY_KEY_PIN_PROTOCOL_ONE,
							  pin_vector_protocol_one_key, test_message,
							  TEST_MESSAGE_SIZE, tag, &length));
	zassert_equal(length, SECURITY_KEY_PIN_PROTOCOL_ONE_TAG_SIZE);
	zassert_mem_equal(tag, pin_vector_protocol_one_tag, length);

	zassert_ok(security_key_pin_protocol_authenticate(
		SECURITY_KEY_PIN_PROTOCOL_TWO, pin_vector_protocol_two_hmac_key, test_message,
		TEST_MESSAGE_SIZE, tag, &length));
	zassert_equal(length, SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE);
	zassert_mem_equal(tag, pin_vector_protocol_two_tag, length);

	zassert_equal(security_key_pin_protocol_authenticate(
			      TEST_UNSUPPORTED_PROTOCOL, pin_vector_protocol_one_key, test_message,
			      TEST_MESSAGE_SIZE, tag, &length),
		      -EINVAL);
}

/** @verifies FR-14 */
ZTEST(security_key_pin, test_tags_are_verified)
{
	uint8_t wrong[SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE];

	zassert_true(security_key_pin_protocol_verify(
		SECURITY_KEY_PIN_PROTOCOL_ONE, pin_vector_protocol_one_key, test_message,
		TEST_MESSAGE_SIZE, pin_vector_protocol_one_tag,
		sizeof(pin_vector_protocol_one_tag)));
	zassert_true(security_key_pin_protocol_verify(
		SECURITY_KEY_PIN_PROTOCOL_TWO, pin_vector_protocol_two_hmac_key, test_message,
		TEST_MESSAGE_SIZE, pin_vector_protocol_two_tag,
		sizeof(pin_vector_protocol_two_tag)));

	/* One bit changed, the tag of the other protocol, the full tag for protocol one. */
	(void)memcpy(wrong, pin_vector_protocol_two_tag, sizeof(wrong));
	wrong[31] ^= 0x01U;
	zassert_false(security_key_pin_protocol_verify(
		SECURITY_KEY_PIN_PROTOCOL_TWO, pin_vector_protocol_two_hmac_key, test_message,
		TEST_MESSAGE_SIZE, wrong, sizeof(wrong)));
	zassert_false(security_key_pin_protocol_verify(
		SECURITY_KEY_PIN_PROTOCOL_ONE, pin_vector_protocol_one_key, test_message,
		TEST_MESSAGE_SIZE, pin_vector_protocol_two_tag,
		sizeof(pin_vector_protocol_two_tag)));
}

/** @verifies FR-14 */
ZTEST(security_key_pin, test_platform_and_badge_agree_on_a_secret)
{
	static const uint32_t protocols[] = {SECURITY_KEY_PIN_PROTOCOL_ONE,
					     SECURITY_KEY_PIN_PROTOCOL_TWO};
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t badge_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	uint8_t platform_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	uint8_t shared_point[SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE];
	struct security_key_pin_protocol_secret badge_secret;
	struct security_key_pin_protocol_secret platform_secret;
	psa_key_id_t platform = PSA_KEY_ID_NULL;
	size_t length = 0U;

	zassert_ok(security_key_pin_protocol_public_key(&test_key_agreement, badge_key));

	/* The platform: its own key pair, and ECDH with the public key of the badge. */
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(psa_generate_key(&attributes, &platform), PSA_SUCCESS);
	zassert_equal(psa_export_public_key(platform, platform_key, sizeof(platform_key), &length),
		      PSA_SUCCESS);
	zassert_equal(psa_raw_key_agreement(PSA_ALG_ECDH, platform, badge_key, sizeof(badge_key),
					    shared_point, sizeof(shared_point), &length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(platform);

	for (size_t index = 0U; index < ARRAY_SIZE(protocols); index++) {
		zassert_ok(security_key_pin_protocol_derive(protocols[index], shared_point,
							    &platform_secret));
		zassert_ok(security_key_pin_protocol_agree(&test_key_agreement, protocols[index],
							   platform_key, &badge_secret));
		zassert_mem_equal(&badge_secret, &platform_secret, sizeof(badge_secret),
				  "protocol %u", protocols[index]);
	}
}

ZTEST(security_key_pin, test_agreement_needs_a_key_and_a_point_of_the_curve)
{
	uint8_t point[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE] = {0x04U};
	struct security_key_pin_protocol_secret secret;

	/* No key agreement key yet. */
	zassert_equal(security_key_pin_protocol_agree(
			      &test_key_agreement, SECURITY_KEY_PIN_PROTOCOL_TWO, point, &secret),
		      -EINVAL);

	zassert_ok(security_key_pin_protocol_regenerate(&test_key_agreement));
	/* (0, 0) is not on P-256. */
	zassert_equal(security_key_pin_protocol_agree(
			      &test_key_agreement, SECURITY_KEY_PIN_PROTOCOL_TWO, point, &secret),
		      -EINVAL);
	zassert_equal(security_key_pin_protocol_agree(&test_key_agreement,
						      TEST_UNSUPPORTED_PROTOCOL, point, &secret),
		      -EINVAL);
}

ZTEST(security_key_pin, test_new_key_agreement_key_replaces_the_previous_one)
{
	uint8_t first[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	uint8_t second[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	uint8_t again[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];

	zassert_ok(security_key_pin_protocol_public_key(&test_key_agreement, first));
	zassert_ok(security_key_pin_protocol_public_key(&test_key_agreement, again));
	zassert_mem_equal(first, again, sizeof(first), "the key is kept between reads");

	zassert_ok(security_key_pin_protocol_regenerate(&test_key_agreement));
	zassert_ok(security_key_pin_protocol_public_key(&test_key_agreement, second));
	zassert_true(memcmp(first, second, sizeof(first)) != 0);
}

ZTEST(security_key_pin, test_state_bytes_follow_the_layout)
{
	struct security_key_store_state state = {
		.always_uv = true,
		.pin_set = true,
		.pin_failures = 3U,
	};
	struct security_key_store_state decoded;
	uint8_t bytes[SECURITY_KEY_STORE_STATE_SIZE];

	for (size_t index = 0U; index < SECURITY_KEY_STORE_PIN_HASH_SIZE; index++) {
		state.pin_hash[index] = (uint8_t)(0xc0U + index);
	}

	security_key_store_encode(&state, bytes);

	zassert_equal(bytes[0], SECURITY_KEY_STORE_VERSION);
	zassert_equal(bytes[1], SECURITY_KEY_STORE_FLAG_ALWAYS_UV);
	zassert_equal(bytes[8], SECURITY_KEY_STORE_PIN_SET);
	zassert_equal(bytes[9], 3U);
	zassert_mem_equal(&bytes[10], state.pin_hash, SECURITY_KEY_STORE_PIN_HASH_SIZE);
	zassert_ok(security_key_store_decode(bytes, &decoded));
	zassert_mem_equal(&decoded, &state, sizeof(state));
	zassert_equal(security_key_store_pin_retries(&decoded),
		      SECURITY_KEY_STORE_PIN_ATTEMPTS - 3U);
}

ZTEST(security_key_pin, test_blank_area_is_a_state_without_pin)
{
	static const uint8_t blank[SECURITY_KEY_STORE_STATE_SIZE];
	struct security_key_store_state state;

	zassert_ok(security_key_store_decode(blank, &state));

	zassert_false(state.pin_set);
	zassert_false(state.always_uv);
	zassert_equal(security_key_store_pin_retries(&state), SECURITY_KEY_STORE_PIN_ATTEMPTS);
}

ZTEST(security_key_pin, test_damaged_states_are_refused)
{
	static const struct {
		size_t offset;
		uint8_t value;
	} damages[] = {
		{0U, SECURITY_KEY_STORE_VERSION + 1U},
		{1U, 0x80U},
		{2U, 0x01U},
		{8U, SECURITY_KEY_STORE_PIN_SET + 1U},
		{9U, SECURITY_KEY_STORE_PIN_ATTEMPTS + 1U},
		{SECURITY_KEY_STORE_STATE_SIZE - 1U, 0x01U},
	};
	const struct security_key_store_state valid = {0};
	struct security_key_store_state state;
	uint8_t bytes[SECURITY_KEY_STORE_STATE_SIZE];

	for (size_t index = 0U; index < ARRAY_SIZE(damages); index++) {
		security_key_store_encode(&valid, bytes);
		bytes[damages[index].offset] = damages[index].value;
		zassert_equal(security_key_store_decode(bytes, &state), -EBADMSG, "damage %zu",
			      index);
	}

	/* A blank version with something else than zeros. */
	(void)memset(bytes, 0, sizeof(bytes));
	bytes[9] = 1U;
	zassert_equal(security_key_store_decode(bytes, &state), -EBADMSG);
}

ZTEST(security_key_pin, test_state_is_kept_by_the_secure_element)
{
	struct security_key_store_state state = {.pin_set = true, .pin_failures = 1U};
	struct security_key_store_state read;

	zassert_ok(security_key_store_read(&read));
	zassert_false(read.pin_set, "a new secure element holds no PIN");

	(void)memset(state.pin_hash, 0xa5, sizeof(state.pin_hash));
	zassert_ok(security_key_store_write(&state));
	zassert_ok(security_key_store_read(&read));
	zassert_mem_equal(&read, &state, sizeof(state));
}

ZTEST(security_key_pin, test_state_needs_a_paired_unit)
{
	const struct security_key_store_state state = {0};
	struct security_key_store_state read;

	security_key_test_new_secure_element(false, false);

	zassert_equal(security_key_store_read(&read), -EPERM);
	zassert_equal(security_key_store_write(&state), -EPERM);
}

ZTEST(security_key_pin, test_records_and_their_erase_are_kept_by_the_secure_element)
{
	const struct security_key_store_state state = {.pin_set = true, .pin_failures = 2U};
	struct security_key_store_state read_state;
	uint8_t record[SECURITY_KEY_STORE_RECORD_SIZE];
	uint8_t read[SECURITY_KEY_STORE_RECORD_SIZE];
	static const uint8_t zeros[SECURITY_KEY_STORE_RECORD_SIZE];
	const size_t last = SECURITY_KEY_STORE_RECORD_COUNT - 1U;

	(void)memset(record, 0x5a, sizeof(record));
	zassert_ok(security_key_store_write(&state));
	zassert_ok(security_key_store_write_record(0U, record));
	zassert_ok(security_key_store_write_record(last, record));
	zassert_ok(security_key_store_read_record(last, read));
	zassert_mem_equal(read, record, sizeof(record));
	zassert_ok(security_key_store_read_record(1U, read));
	zassert_mem_equal(read, zeros, sizeof(zeros), "a record never written is free");

	zassert_ok(security_key_store_erase());
	zassert_ok(security_key_store_read_record(0U, read));
	zassert_mem_equal(read, zeros, sizeof(zeros));
	zassert_ok(security_key_store_read_record(last, read));
	zassert_mem_equal(read, zeros, sizeof(zeros));
	zassert_ok(security_key_store_read(&read_state));
	zassert_false(read_state.pin_set, "the state is erased too");

	security_key_test_new_secure_element(false, false);
	zassert_equal(security_key_store_read_record(0U, read), -EPERM);
	zassert_equal(security_key_store_write_record(0U, record), -EPERM);
	zassert_equal(security_key_store_erase(), -EPERM);
}
