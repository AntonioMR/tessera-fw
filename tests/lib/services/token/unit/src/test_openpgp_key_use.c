/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the commands of the OpenPGP application that use the keys
 * (PSO:COMPUTE DIGITAL SIGNATURE, PSO:DECIPHER, INTERNAL AUTHENTICATE) and their user interaction
 * flags, on a fake of the cryptographic interface.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/token.h>

#include "fake_crypto.h"
#include "token_apdu.h"
#include "token_area.h"
#include "token_data.h"
#include "token_key.h"
#include "token_openpgp.h"
#include "token_pin.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* Offset of the signature counter in the response of GET DATA 7A: 7A 05 93 03. */
#define TEST_SIGNATURE_COUNTER_OFFSET 4U

/* Algorithm attributes of the tests. */
static const uint8_t test_ecdh_p521[] = {0x12, 0x2B, 0x81, 0x04, 0x00, 0x23};
static const uint8_t test_ecdh_curve25519[] = {0x12, 0x2B, 0x06, 0x01, 0x04, 0x01,
					       0x97, 0x55, 0x01, 0x05, 0x01};

/* User interaction flags with the button: off, on, and on until a factory reset. */
static const uint8_t test_flag_off[] = {0x00, 0x20};
static const uint8_t test_flag_on[] = {0x01, 0x20};
static const uint8_t test_flag_permanent[] = {0x02, 0x20};

/* A private key on NIST P-256. */
static const uint8_t test_p256_private[32] = {0x1C, 0x3F, 0x5A, 0x77, 0x02, 0x9B, 0x41, 0xE8,
					      0x66, 0x0D, 0xC4, 0x93, 0x2E, 0x58, 0xB1, 0x0A,
					      0x7D, 0x34, 0xF0, 0x85, 0x9E, 0x21, 0x4C, 0x6B,
					      0xD3, 0x17, 0xA8, 0x50, 0x3E, 0xC9, 0x62, 0x04};

/* A hash of the longest length; shorter hashes are its first bytes. */
static const uint8_t test_hash[TOKEN_KEY_HASH_SIZE_MAX] = {
	0x3C, 0x91, 0x07, 0xD4, 0x6A, 0xE2, 0x58, 0x1F, 0xB3, 0x40, 0x9D, 0x26, 0xC8,
	0x7B, 0x05, 0xEA, 0x81, 0x13, 0x6F, 0xD9, 0x2A, 0xB4, 0x47, 0x0C, 0xF5, 0x98,
	0x3E, 0x61, 0xA7, 0x1D, 0xC0, 0x52, 0x14, 0x8E, 0x7B, 0x23, 0xD5, 0x69, 0x0F,
	0xA2, 0x4C, 0xB7, 0x31, 0xE8, 0x5A, 0x96, 0x0D, 0xC3, 0x78, 0x2F, 0xE1, 0x44,
	0x9B, 0x06, 0x6D, 0xBA, 0x53, 0x18, 0xF7, 0x8C, 0x21, 0xD4, 0x67, 0x3E};

/* Application of the session of the tests. */
static struct token_openpgp_session test_session;

/* Response data of the last command, and its length. */
static uint8_t test_data[TOKEN_APDU_DATA_SIZE_MAX];
static size_t test_length;

/* Health of the last response, and whether its command waits for the user. */
static enum token_openpgp_health test_health;
static bool test_waits;

/* Data field of a cipher DO being built, and its length. */
static uint8_t test_cipher[TOKEN_APDU_SHORT_DATA_SIZE_MAX];
static size_t test_cipher_length;

/**
 * @brief Run a command of the application, before or after the confirmation of the user.
 *
 * @param instruction Instruction.
 * @param parameter_1 P1.
 * @param parameter_2 P2.
 * @param data Data field, NULL without data.
 * @param data_length Length of the data field.
 * @param confirmed The user confirmed the command: token_openpgp_handle_confirmed().
 *
 * @return Status word of the response.
 */
static uint16_t test_run(uint8_t instruction, uint8_t parameter_1, uint8_t parameter_2,
			 const void *data, size_t data_length, bool confirmed)
{
	const struct token_apdu_command command = {
		.instruction = instruction,
		.parameter_1 = parameter_1,
		.parameter_2 = parameter_2,
		.data = data,
		.data_length = data_length,
	};
	struct token_openpgp_response response = {
		.data = test_data,
		.size = sizeof(test_data),
		.confirmation = TOKEN_OPENPGP_CONFIRMATION_KEY_USE,
	};

	(void)memset(test_data, 0xEE, sizeof(test_data));
	if (confirmed) {
		token_openpgp_handle_confirmed(&test_session, &command, &response);
	} else {
		token_openpgp_handle(&test_session, &command, &response);
	}
	test_length = response.length;
	test_health = response.health;
	test_waits = (response.confirmation == TOKEN_OPENPGP_CONFIRMATION_KEY_USE);

	return response.status_word;
}

/**
 * @brief Run a command of the application, before any confirmation.
 *
 * @param instruction Instruction.
 * @param parameter_1 P1.
 * @param parameter_2 P2.
 * @param data Data field, NULL without data.
 * @param data_length Length of the data field.
 *
 * @return Status word of the response.
 */
static uint16_t test_command(uint8_t instruction, uint8_t parameter_1, uint8_t parameter_2,
			     const void *data, size_t data_length)
{
	return test_run(instruction, parameter_1, parameter_2, data, data_length, false);
}

/**
 * @brief PSO:COMPUTE DIGITAL SIGNATURE of the first bytes of test_hash.
 *
 * @param hash_length Length of the hash.
 * @param confirmed The user confirmed the command.
 *
 * @return Status word.
 */
static uint16_t test_sign(size_t hash_length, bool confirmed)
{
	return test_run(TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION,
			(uint8_t)(TOKEN_OPENPGP_PSO_COMPUTE_DIGITAL_SIGNATURE >> 8),
			(uint8_t)TOKEN_OPENPGP_PSO_COMPUTE_DIGITAL_SIGNATURE, test_hash,
			hash_length, confirmed);
}

/**
 * @brief INTERNAL AUTHENTICATE of the first bytes of test_hash.
 *
 * @param hash_length Length of the hash.
 * @param confirmed The user confirmed the command.
 *
 * @return Status word.
 */
static uint16_t test_authenticate(size_t hash_length, bool confirmed)
{
	return test_run(TOKEN_OPENPGP_INSTRUCTION_INTERNAL_AUTHENTICATE, 0x00U, 0x00U, test_hash,
			hash_length, confirmed);
}

/**
 * @brief PSO:DECIPHER of the cipher DO built in test_cipher.
 *
 * @param confirmed The user confirmed the command.
 *
 * @return Status word.
 */
static uint16_t test_decipher(bool confirmed)
{
	return test_run(TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION,
			(uint8_t)(TOKEN_OPENPGP_PSO_DECIPHER >> 8),
			(uint8_t)TOKEN_OPENPGP_PSO_DECIPHER, test_cipher, test_cipher_length,
			confirmed);
}

/**
 * @brief Append a header of a data object to test_cipher: its tag of one or two bytes, then its
 * length, short or 81 and one byte.
 *
 * @param tag Tag.
 * @param length Length of the value.
 */
static void test_append_header(uint16_t tag, size_t length)
{
	if (tag > UINT8_MAX) {
		test_cipher[test_cipher_length++] = (uint8_t)(tag >> 8);
	}
	test_cipher[test_cipher_length++] = (uint8_t)tag;
	if (length > 0x7FU) {
		test_cipher[test_cipher_length++] = 0x81U;
	}
	test_cipher[test_cipher_length++] = (uint8_t)length;
}

/**
 * @brief Size of a header of a data object.
 *
 * @param tag Tag.
 * @param length Length of the value.
 *
 * @return Bytes of the tag and of the length.
 */
static size_t test_header_size(uint16_t tag, size_t length)
{
	return ((tag > UINT8_MAX) ? 2U : 1U) + ((length > 0x7FU) ? 2U : 1U);
}

/**
 * @brief Build the cipher DO of PSO:DECIPHER, as GnuPG sends it: A6 7F49 86 and the point.
 *
 * @param point Public key of the peer.
 * @param length Length of the public key.
 */
static void test_build_cipher(const uint8_t *point, size_t length)
{
	const size_t template_length = test_header_size(0x86U, length) + length;
	const size_t cipher_length = test_header_size(0x7F49U, template_length) + template_length;

	test_cipher_length = 0U;
	test_append_header(0xA6U, cipher_length);
	test_append_header(0x7F49U, template_length);
	test_append_header(0x86U, length);
	zassert_true(test_cipher_length + length <= sizeof(test_cipher));
	(void)memcpy(&test_cipher[test_cipher_length], point, length);
	test_cipher_length += length;
}

/**
 * @brief PUT DATA, which must succeed.
 *
 * @param tag Tag.
 * @param data Value.
 * @param length Length of the value.
 */
static void test_put_data(uint16_t tag, const void *data, size_t length)
{
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, (uint8_t)(tag >> 8),
				   (uint8_t)tag, data, length),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/**
 * @brief VERIFY a PIN.
 *
 * @param reference P2: 81, 82 or 83.
 * @param pin PIN, NULL to read the state of the PIN.
 *
 * @return Status word.
 */
static uint16_t test_verify(uint8_t reference, const char *pin)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_PRESENT,
			    reference, pin, (pin != NULL) ? strlen(pin) : 0U);
}

/**
 * @brief The signature counter, read with GET DATA 7A.
 *
 * @return Counter.
 */
static uint32_t test_signature_counter(void)
{
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GET_DATA, 0x00U,
				   (uint8_t)TOKEN_DATA_TAG_SECURITY_SUPPORT, NULL, 0U),
		      TOKEN_APDU_STATUS_SUCCESS);

	return sys_get_be24(&test_data[TEST_SIGNATURE_COUNTER_OFFSET]);
}

/**
 * @brief Verify the signature of the last response with the key of a private key slot.
 *
 * @param slot Private key slot.
 * @param hash_length Length of the signed hash: the first bytes of test_hash.
 * @param signature_length Expected length of the signature.
 */
static void test_check_signature(size_t slot, size_t hash_length, size_t signature_length)
{
	zassert_equal(test_length, signature_length);
	zassert_equal(psa_verify_hash(fake_crypto.private_key[slot].key, PSA_ALG_ECDSA_ANY,
				      test_hash, hash_length, test_data, test_length),
		      PSA_SUCCESS);
}

/**
 * @brief Generate a key, as GENERATE ASYMMETRIC KEY PAIR does.
 *
 * @param key Key.
 */
static void test_generate(enum token_key key)
{
	uint8_t public_key[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t length = 0U;

	zassert_ok(token_key_generate(key, public_key, sizeof(public_key), &length));
}

/**
 * @brief Compute the shared secret of a new key pair of a peer and the decryption key of the
 * card, on the local PSA engine, and build the cipher DO with the public key of the peer.
 *
 * @param type Type of the key pair of the peer.
 * @param bits Bits of the key pair.
 * @param[out] secret Shared secret, TOKEN_KEY_SHARED_SECRET_SIZE_MAX bytes.
 *
 * @return Length of the shared secret.
 */
static size_t test_prepare_peer(psa_key_type_t type, size_t bits, uint8_t *secret)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t card_public[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	uint8_t peer_public[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t card_length = 0U;
	size_t peer_length = 0U;
	size_t length = 0U;

	zassert_ok(token_key_read_public(TOKEN_KEY_DECRYPTION, card_public, sizeof(card_public),
					 &card_length));
	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(psa_generate_key(&attributes, &key), PSA_SUCCESS);
	zassert_equal(psa_export_public_key(key, peer_public, sizeof(peer_public), &peer_length),
		      PSA_SUCCESS);
	zassert_equal(psa_raw_key_agreement(PSA_ALG_ECDH, key, card_public, card_length, secret,
					    TOKEN_KEY_SHARED_SECRET_SIZE_MAX, &length),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);
	test_build_cipher(peer_public, peer_length);

	return length;
}

/**
 * @brief Set the first PINs of the tests, as the setup of the module does.
 */
static void test_set_up(void)
{
	const struct token_setup_pins pins = {
		.user_pin = (const uint8_t *)TEST_USER_PIN,
		.user_pin_length = strlen(TEST_USER_PIN),
		.admin_pin = (const uint8_t *)TEST_ADMIN_PIN,
		.admin_pin_length = strlen(TEST_ADMIN_PIN),
	};

	zassert_ok(token_store_load());
	zassert_ok(token_pin_set_up(&pins));
}

/**
 * @brief Before each test: a paired and configured unit in the factory state, a selected
 * application.
 *
 * @param fixture Unused.
 */
static void openpgp_key_use_before(void *fixture)
{
	static const uint8_t name[] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01};

	ARG_UNUSED(fixture);

	fake_crypto_reset();
	token_store_forget();
	token_openpgp_reset(&test_session);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT, TOKEN_OPENPGP_SELECT_BY_NAME,
				   TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE, name, sizeof(name)),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_cipher_length = 0U;
}

ZTEST_SUITE(token_openpgp_key_use, NULL, NULL, openpgp_key_use_before, NULL, NULL);

/** @verifies FR-04 */
ZTEST(token_openpgp_key_use, test_signature_needs_pw1_for_one_signature)
{
	/* The factory state. */
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);

	/* PW1 for a signature, not PW1 for the other commands. */
	test_set_up();
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* No key yet: PW1 stays verified. */
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_SIGN], 0U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* A signature, counted. */
	test_generate(TOKEN_KEY_SIGNATURE);
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_SUCCESS);
	zassert_false(test_waits);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	test_check_signature(TOKEN_KEY_SLOT_SIGNATURE, 32U, 64U);
	zassert_equal(test_signature_counter(), 1U);

	/* PW1 lasts for one signature: the first byte of the PW status bytes is 00. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | TOKEN_AREA_PIN_RETRIES);
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_signature_counter(), 1U);

	/* PW1 for the other commands is still verified. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_key_use, test_several_signatures_after_one_verification)
{
	static const uint8_t several = 0x01U;
	static const size_t hash_lengths[] = {TOKEN_OPENPGP_HASH_SIZE_MIN, 32U, 48U,
					      TOKEN_KEY_HASH_SIZE_MAX};

	test_set_up();
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_put_data(TOKEN_DATA_TAG_PW_STATUS, &several, sizeof(several));
	test_generate(TOKEN_KEY_SIGNATURE);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	for (size_t index = 0U; index < ARRAY_SIZE(hash_lengths); index++) {
		zassert_equal(test_sign(hash_lengths[index], false), TOKEN_APDU_STATUS_SUCCESS);
		test_check_signature(TOKEN_KEY_SLOT_SIGNATURE, hash_lengths[index], 64U);
	}
	zassert_equal(test_signature_counter(), ARRAY_SIZE(hash_lengths));
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_key_use, test_malformed_signature_is_refused)
{
	test_set_up();
	test_generate(TOKEN_KEY_SIGNATURE);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	fake_crypto_clear_log();

	/* Another operation of PSO. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION, 0x9EU,
				   0x9BU, test_hash, 32U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION, 0x86U,
				   0x80U, test_hash, 32U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);

	/* A hash too short, too long, or none. */
	zassert_equal(test_sign(TOKEN_OPENPGP_HASH_SIZE_MIN - 1U, false),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_sign(TOKEN_KEY_HASH_SIZE_MAX + 1U, false),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_sign(0U, false), TOKEN_APDU_STATUS_WRONG_LENGTH);

	/* Nothing signed or counted, and PW1 is still verified. */
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_SIGN], 0U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_equal(test_sign(TOKEN_OPENPGP_HASH_SIZE_MIN, false), TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_key_use, test_internal_authenticate_signs_with_the_authentication_key)
{
	static const uint8_t ecdsa_p384[] = {0x13, 0x2B, 0x81, 0x04, 0x00, 0x22};

	zassert_equal(test_authenticate(32U, false), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);

	test_set_up();
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION, ecdsa_p384, sizeof(ecdsa_p384));

	/* PW1 for the other commands, not PW1 for a signature. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_authenticate(32U, false),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_authenticate(32U, false), TOKEN_APDU_STATUS_DATA_NOT_FOUND);

	test_generate(TOKEN_KEY_AUTHENTICATION);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_INTERNAL_AUTHENTICATE, 0x00U, 0x01U,
				   test_hash, 32U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_INTERNAL_AUTHENTICATE, 0x01U, 0x00U,
				   test_hash, 32U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_authenticate(TOKEN_OPENPGP_HASH_SIZE_MIN - 1U, false),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);

	/* Two authentications with the authentication key: no counter, PW1 stays verified. */
	fake_crypto_clear_log();
	zassert_equal(test_authenticate(48U, false), TOKEN_APDU_STATUS_SUCCESS);
	test_check_signature(TOKEN_KEY_SLOT_AUTHENTICATION, 48U, 96U);
	zassert_equal(test_authenticate(TOKEN_KEY_HASH_SIZE_MAX, false), TOKEN_APDU_STATUS_SUCCESS);
	test_check_signature(TOKEN_KEY_SLOT_AUTHENTICATION, TOKEN_KEY_HASH_SIZE_MAX, 96U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_SIGN], 2U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	for (size_t index = 0U; index < fake_crypto.log_count; index++) {
		zassert_equal(fake_crypto.log[index].offset,
			      TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TOKEN_KEY_SLOT_AUTHENTICATION));
	}
	zassert_equal(test_signature_counter(), 0U);

	/* PW1 for a signature is not used up by an authentication. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_key_use, test_decipher_answers_the_shared_secret)
{
	uint8_t expected[TOKEN_KEY_SHARED_SECRET_SIZE_MAX];
	size_t expected_length;

	test_set_up();
	zassert_ok(token_key_import_decryption(test_p256_private, sizeof(test_p256_private), NULL,
					       0U));
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* NIST P-256: the x coordinate. */
	expected_length = test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U,
					    expected);
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 32U);
	zassert_equal(test_length, expected_length);
	zassert_mem_equal(test_data, expected, expected_length);

	/* NIST P-521: lengths of two bytes in the cipher DO. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U, test_ecdh_p521,
		      sizeof(test_ecdh_p521));
	test_generate(TOKEN_KEY_DECRYPTION);
	expected_length = test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 521U,
					    expected);
	zassert_equal(test_cipher[1], 0x81U);
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 66U);
	zassert_mem_equal(test_data, expected, expected_length);

	/* Curve25519: the secret of X25519. */
	test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U, test_ecdh_curve25519,
		      sizeof(test_ecdh_curve25519));
	test_generate(TOKEN_KEY_DECRYPTION);
	expected_length = test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY),
					    255U, expected);
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 32U);
	zassert_mem_equal(test_data, expected, expected_length);

	/* PW1 stays verified, and no local key is left. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(fake_crypto.local_keys, 0);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_key_use, test_malformed_decipher_is_refused)
{
	uint8_t secret[TOKEN_KEY_SHARED_SECRET_SIZE_MAX];
	uint8_t point[65];

	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);

	test_set_up();
	zassert_ok(token_key_import_decryption(test_p256_private, sizeof(test_p256_private), NULL,
					       0U));
	(void)test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, secret);

	/* PW1 for the other commands, not PW1 for a signature. */
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	fake_crypto_clear_log();

	/* A cipher DO with another tag, a byte after it, or none. */
	test_cipher[0] = 0xA7U;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);
	test_cipher[0] = 0xA6U;
	test_cipher[test_cipher_length++] = 0x00U;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);
	test_cipher_length = 0U;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);

	/* A cipher DO longer than its data, or without a public key template. */
	(void)test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, secret);
	test_cipher_length--;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);
	test_cipher_length = 0U;
	test_append_header(0xA6U, 4U);
	test_append_header(0x86U, 2U);
	test_cipher[test_cipher_length++] = 0x04U;
	test_cipher[test_cipher_length++] = 0x01U;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);

	/* A template with another tag, or with a byte after the point. */
	(void)test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, secret);
	test_cipher[3] = 0x4AU;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);
	test_cipher[3] = 0x49U;
	test_cipher[5] = 0x85U;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);

	/* A valid point with a byte after it, in the template (A6 46 7F49 43 86 41), or after the
	 * template, in the cipher DO.
	 */
	(void)test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, secret);
	test_cipher[1]++;
	test_cipher[4]++;
	test_cipher[test_cipher_length++] = 0x00U;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);
	(void)test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, secret);
	test_cipher[1]++;
	test_cipher[test_cipher_length++] = 0x00U;
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_AEAD_DECRYPT], 0U);

	/* A point of another length, or not on the curve. */
	(void)memset(point, 0x01, sizeof(point));
	point[0] = 0x04U;
	test_build_cipher(point, sizeof(point) - 1U);
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_AEAD_DECRYPT], 0U);
	test_build_cipher(point, sizeof(point));
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_length, 0U);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	zassert_equal(fake_crypto.local_keys, 0);

	/* No part of a secret is left in the response buffer. */
	for (size_t index = 0U; index < TOKEN_KEY_SHARED_SECRET_SIZE_MAX; index++) {
		zassert_equal(test_data[index], 0U);
	}

	/* No decryption key. */
	zassert_ok(token_key_delete(TOKEN_KEY_DECRYPTION));
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_DATA_NOT_FOUND);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_key_use, test_user_interaction_waits_for_the_user)
{
	uint8_t secret[TOKEN_KEY_SHARED_SECRET_SIZE_MAX];

	test_set_up();
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_put_data(TOKEN_DATA_TAG_USER_INTERACTION_SIGNATURE, test_flag_on,
		      sizeof(test_flag_on));
	test_put_data(TOKEN_DATA_TAG_USER_INTERACTION_SIGNATURE + 1U, test_flag_on,
		      sizeof(test_flag_on));
	test_put_data(TOKEN_DATA_TAG_USER_INTERACTION_AUTHENTICATION, test_flag_permanent,
		      sizeof(test_flag_permanent));

	/* The checks come first: no wait for a command that fails. */
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_false(test_waits);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	zassert_false(test_waits);
	test_generate(TOKEN_KEY_SIGNATURE);
	zassert_equal(test_sign(TOKEN_KEY_HASH_SIZE_MAX + 1U, false),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_false(test_waits);
	fake_crypto_clear_log();

	/* The signature waits: nothing signed, counted or used up. */
	(void)test_sign(32U, false);
	zassert_true(test_waits);
	zassert_equal(test_length, 0U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_SIGN], 0U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* Confirmed, it runs. */
	zassert_equal(test_sign(32U, true), TOKEN_APDU_STATUS_SUCCESS);
	zassert_false(test_waits);
	test_check_signature(TOKEN_KEY_SLOT_SIGNATURE, 32U, 64U);
	zassert_equal(test_signature_counter(), 1U);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, NULL),
		      TOKEN_APDU_STATUS_PIN_NOT_VERIFIED | TOKEN_AREA_PIN_RETRIES);

	/* The decipher waits for its own flag. */
	zassert_ok(token_key_import_decryption(test_p256_private, sizeof(test_p256_private), NULL,
					       0U));
	(void)test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, secret);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	fake_crypto_clear_log();
	(void)test_decipher(false);
	zassert_true(test_waits);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_AEAD_DECRYPT], 0U);
	zassert_equal(test_decipher(true), TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(test_data, secret, 32U);

	/* The authentication waits for a flag on until a factory reset. */
	test_generate(TOKEN_KEY_AUTHENTICATION);
	(void)test_authenticate(32U, false);
	zassert_true(test_waits);
	zassert_equal(test_authenticate(32U, true), TOKEN_APDU_STATUS_SUCCESS);
	test_check_signature(TOKEN_KEY_SLOT_AUTHENTICATION, 32U, 64U);

	/* A flag switched off: no wait. */
	test_put_data(TOKEN_DATA_TAG_USER_INTERACTION_SIGNATURE + 1U, test_flag_off,
		      sizeof(test_flag_off));
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_SUCCESS);
	zassert_false(test_waits);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_key_use, test_faults_of_the_use_of_keys)
{
	uint8_t secret[TOKEN_KEY_SHARED_SECRET_SIZE_MAX];
	static const uint8_t several = 0x01U;

	test_set_up();
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_put_data(TOKEN_DATA_TAG_PW_STATUS, &several, sizeof(several));
	test_generate(TOKEN_KEY_SIGNATURE);
	zassert_ok(token_key_import_decryption(test_p256_private, sizeof(test_p256_private), NULL,
					       0U));
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* The secure element does not sign. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_SIGN, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	zassert_equal(test_length, 0U);
	fake_crypto_fail(FAKE_CRYPTO_CALL_SIGN, PSA_SUCCESS, 0U);

	/* The counter is not stored: no signature. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	fake_crypto_clear_log();
	zassert_equal(test_sign(32U, false), TOKEN_APDU_STATUS_MEMORY_FAILURE);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_SIGN], 0U);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);

	/* The secure element does not decrypt the decryption key. */
	(void)test_prepare_peer(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256U, secret);
	fake_crypto_fail(FAKE_CRYPTO_CALL_AEAD_DECRYPT, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	fake_crypto_fail(FAKE_CRYPTO_CALL_AEAD_DECRYPT, PSA_SUCCESS, 0U);
	zassert_equal(fake_crypto.local_keys, 0);

	/* It works again. */
	zassert_equal(test_decipher(false), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	zassert_mem_equal(test_data, secret, 32U);
}
