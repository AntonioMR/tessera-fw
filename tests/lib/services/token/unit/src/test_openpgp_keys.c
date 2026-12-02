/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the commands of the keys of the OpenPGP application
 * (GENERATE ASYMMETRIC KEY PAIR, the key import, PUT DATA of the algorithm attributes, GET
 * CHALLENGE), on a fake of the cryptographic interface.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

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

/* Control reference templates of the keys. */
static const uint8_t test_signature[] = {0xB6, 0x00};
static const uint8_t test_decryption[] = {0xB8, 0x00};
static const uint8_t test_authentication[] = {0xA4, 0x00};

/* Algorithm attributes of the tests. */
static const uint8_t test_ecdsa_p256[] = {0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
static const uint8_t test_ecdsa_p521[] = {0x13, 0x2B, 0x81, 0x04, 0x00, 0x23};
static const uint8_t test_ecdh_p384[] = {0x12, 0x2B, 0x81, 0x04, 0x00, 0x22};
static const uint8_t test_ecdh_p521[] = {0x12, 0x2B, 0x81, 0x04, 0x00, 0x23};
static const uint8_t test_ecdh_curve25519[] = {0x12, 0x2B, 0x06, 0x01, 0x04, 0x01,
					       0x97, 0x55, 0x01, 0x05, 0x01};

/* A private key on NIST P-256. */
static const uint8_t test_p256_private[32] = {0x1C, 0x3F, 0x5A, 0x77, 0x02, 0x9B, 0x41, 0xE8,
					      0x66, 0x0D, 0xC4, 0x93, 0x2E, 0x58, 0xB1, 0x0A,
					      0x7D, 0x34, 0xF0, 0x85, 0x9E, 0x21, 0x4C, 0x6B,
					      0xD3, 0x17, 0xA8, 0x50, 0x3E, 0xC9, 0x62, 0x04};

/* Application of the session of the tests. */
static struct token_openpgp_session test_session;

/* Response data of the last command, and its length. */
static uint8_t test_data[TOKEN_APDU_DATA_SIZE_MAX];
static size_t test_length;

/* Health of the last response. */
static enum token_openpgp_health test_health;

/* Data field of a key import being built, and its length. */
static uint8_t test_import[TOKEN_APDU_DATA_SIZE_MAX];
static size_t test_import_length;

/**
 * @brief Run a command of the application.
 *
 * @param instruction Instruction.
 * @param parameter_1 P1.
 * @param parameter_2 P2.
 * @param data Data field, NULL without data.
 * @param data_length Length of the data field.
 * @param expected_length Ne, 0 without Le.
 *
 * @return Status word of the response.
 */
static uint16_t test_command_expecting(uint8_t instruction, uint8_t parameter_1,
				       uint8_t parameter_2, const void *data, size_t data_length,
				       size_t expected_length)
{
	const struct token_apdu_command command = {
		.instruction = instruction,
		.parameter_1 = parameter_1,
		.parameter_2 = parameter_2,
		.data = data,
		.data_length = data_length,
		.expected_length = expected_length,
	};
	struct token_openpgp_response response = {
		.data = test_data,
		.size = sizeof(test_data),
	};

	(void)memset(test_data, 0, sizeof(test_data));
	token_openpgp_handle(&test_session, &command, &response);
	test_length = response.length;
	test_health = response.health;

	return response.status_word;
}

/**
 * @brief Run a command of the application, without Le.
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
	return test_command_expecting(instruction, parameter_1, parameter_2, data, data_length, 0U);
}

/**
 * @brief GENERATE ASYMMETRIC KEY PAIR.
 *
 * @param mode P1: 80 to generate, 81 to read.
 * @param reference Control reference template.
 * @param length Length of the template.
 *
 * @return Status word.
 */
static uint16_t test_generate(uint8_t mode, const uint8_t *reference, size_t length)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_GENERATE, mode, 0x00U, reference, length);
}

/**
 * @brief PUT DATA.
 *
 * @param tag Tag.
 * @param data Value, NULL for none.
 * @param length Length of the value.
 *
 * @return Status word.
 */
static uint16_t test_put_data(uint16_t tag, const void *data, size_t length)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_PUT_DATA, (uint8_t)(tag >> 8), (uint8_t)tag,
			    data, length);
}

/**
 * @brief GET DATA of a DO whose value the test reads.
 *
 * @param tag Tag.
 */
static void test_get_data(uint16_t tag)
{
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GET_DATA, (uint8_t)(tag >> 8),
				   (uint8_t)tag, NULL, 0U),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/**
 * @brief The key information of a key, read with GET DATA DE.
 *
 * @param key Key.
 *
 * @return Key information.
 */
static uint8_t test_key_information(enum token_key key)
{
	test_get_data(TOKEN_DATA_TAG_KEY_INFORMATION);

	return test_data[(2U * (size_t)key) + 1U];
}

/**
 * @brief The key import, P1 P2 3FFF.
 *
 * @param data Data field.
 * @param length Length of the data field.
 *
 * @return Status word.
 */
static uint16_t test_import_key(const uint8_t *data, size_t length)
{
	return test_command(TOKEN_OPENPGP_INSTRUCTION_IMPORT_KEY, 0x3FU, 0xFFU, data, length);
}

/**
 * @brief Append bytes to the key import being built.
 *
 * @param bytes Bytes.
 * @param length Number of bytes.
 */
static void test_append(const uint8_t *bytes, size_t length)
{
	zassert_true(test_import_length + length <= sizeof(test_import));
	(void)memcpy(&test_import[test_import_length], bytes, length);
	test_import_length += length;
}

/**
 * @brief Append a length of a data object: short, or 81 and one byte.
 *
 * @param length Length.
 */
static void test_append_length(size_t length)
{
	const uint8_t long_length[] = {0x81U, (uint8_t)length};
	const uint8_t short_length = (uint8_t)length;

	if (length > 0x7FU) {
		test_append(long_length, sizeof(long_length));
	} else {
		test_append(&short_length, 1U);
	}
}

/**
 * @brief Build the key import of an elliptic curve key, as GnuPG sends it.
 *
 * @param reference Control reference template.
 * @param private_key Private key.
 * @param private_length Length of the private key.
 * @param public_key Public key, NULL for none.
 * @param public_length Length of the public key.
 */
static void test_build_import(const uint8_t *reference, const uint8_t *private_key,
			      size_t private_length, const uint8_t *public_key,
			      size_t public_length)
{
	static const uint8_t extended_header_list = 0x4DU;
	static const uint8_t private_template[] = {0x7F, 0x48};
	static const uint8_t key_data[] = {0x5F, 0x48};
	static const uint8_t private_tag = 0x92U;
	static const uint8_t public_tag = 0x99U;
	size_t template_length = 2U + ((private_length > 0x7FU) ? 1U : 0U);
	size_t list_length;

	if (public_key != NULL) {
		template_length += 2U + ((public_length > 0x7FU) ? 1U : 0U);
	}
	list_length = 2U + 2U + 1U + template_length + 2U +
		      (((private_length + public_length) > 0x7FU) ? 2U : 1U) + private_length +
		      public_length;

	test_import_length = 0U;
	test_append(&extended_header_list, 1U);
	test_append_length(list_length);
	test_append(reference, 2U);
	test_append(private_template, sizeof(private_template));
	test_append_length(template_length);
	test_append(&private_tag, 1U);
	test_append_length(private_length);
	if (public_key != NULL) {
		test_append(&public_tag, 1U);
		test_append_length(public_length);
	}
	test_append(key_data, sizeof(key_data));
	test_append_length(private_length + public_length);
	test_append(private_key, private_length);
	if (public_key != NULL) {
		test_append(public_key, public_length);
	}
}

/**
 * @brief VERIFY a PIN.
 *
 * @param reference P2: 81, 82 or 83.
 * @param pin PIN.
 */
static void test_verify(uint8_t reference, const char *pin)
{
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_PRESENT,
				   reference, pin, strlen(pin)),
		      TOKEN_APDU_STATUS_SUCCESS);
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
 * @brief Set up the card and verify PW3.
 */
static void test_set_up_as_admin(void)
{
	test_set_up();
	test_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN);
}

/**
 * @brief Before each test: a paired and configured unit in the factory state, a selected
 * application.
 *
 * @param fixture Unused.
 */
static void openpgp_keys_before(void *fixture)
{
	static const uint8_t name[] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01};

	ARG_UNUSED(fixture);

	fake_crypto_reset();
	token_store_forget();
	token_openpgp_reset(&test_session);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_SELECT, TOKEN_OPENPGP_SELECT_BY_NAME,
				   TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE, name, sizeof(name)),
		      TOKEN_APDU_STATUS_SUCCESS);
}

ZTEST_SUITE(token_openpgp_keys, NULL, NULL, openpgp_keys_before, NULL, NULL);

/** @verifies FR-04 */
ZTEST(token_openpgp_keys, test_keys_need_an_operational_card_and_pw3)
{
	test_build_import(test_decryption, test_p256_private, sizeof(test_p256_private), NULL, 0U);

	/* The factory state. */
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_READ, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE, test_ecdsa_p521,
				    sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);

	/* Without PW3: PW1 does not do. */
	test_set_up();
	test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN, TEST_USER_PIN);
	test_verify(TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE, TEST_USER_PIN);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE, test_ecdsa_p521,
				    sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 0U);

	/* Reading a public key needs no PIN: there is none yet. */
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_READ, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_DATA_NOT_FOUND);

	/* A unit that is not paired. */
	token_store_forget();
	fake_crypto.paired = false;
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_READ, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_keys, test_generate_answers_the_public_key_template)
{
	uint8_t generated[TOKEN_APDU_DATA_SIZE_MAX];
	size_t generated_length;
	static const uint8_t header[] = {0x7F, 0x49, 0x43, 0x86, 0x41, 0x04};
	static const uint8_t reference[] = {0xB6, 0x03, 0x84, 0x01, 0x01};

	test_set_up_as_admin();
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 2U + 1U + 2U + 65U);
	zassert_mem_equal(test_data, header, sizeof(header));
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);
	(void)memcpy(generated, test_data, test_length);
	generated_length = test_length;

	/* P1 81 reads it, with or without the key reference. */
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_READ, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, generated_length);
	zassert_mem_equal(test_data, generated, generated_length);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, reference, sizeof(reference)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(test_data, generated, generated_length);
	zassert_equal(test_key_information(TOKEN_KEY_SIGNATURE), TOKEN_AREA_KEY_GENERATED);

	/* After the end of the PW3 verification too. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_VERIFY, TOKEN_OPENPGP_VERIFY_RESET,
				   TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, NULL, 0U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_READ, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(test_data, generated, generated_length);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_keys, test_generate_on_each_curve)
{
	static const uint8_t p521_header[] = {0x7F, 0x49, 0x81, 0x88, 0x86, 0x81, 0x85, 0x04};
	static const uint8_t curve25519_header[] = {0x7F, 0x49, 0x22, 0x86, 0x20};
	static const uint8_t p384_header[] = {0x7F, 0x49, 0x63, 0x86, 0x61, 0x04};

	test_set_up_as_admin();

	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION, test_ecdsa_p521,
				    sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_authentication,
				    sizeof(test_authentication)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 7U + 133U);
	zassert_mem_equal(test_data, p521_header, sizeof(p521_header));

	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U, test_ecdh_p384,
				    sizeof(test_ecdh_p384)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_decryption, sizeof(test_decryption)),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 5U + 97U);
	zassert_mem_equal(test_data, p384_header, sizeof(p384_header));

	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U, test_ecdh_curve25519,
				    sizeof(test_ecdh_curve25519)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_decryption, sizeof(test_decryption)),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 5U + 32U);
	zassert_mem_equal(test_data, curve25519_header, sizeof(curve25519_header));
	zassert_equal(test_key_information(TOKEN_KEY_DECRYPTION), TOKEN_AREA_KEY_GENERATED);
}

/** @verifies SW-06 */
ZTEST(token_openpgp_keys, test_malformed_generate_is_refused)
{
	static const uint8_t wrong_tag[] = {0xB7, 0x00};
	static const uint8_t wrong_reference[] = {0xB6, 0x03, 0x84, 0x01, 0x02};
	static const uint8_t wrong_reference_tag[] = {0xB6, 0x03, 0x83, 0x01, 0x01};
	static const uint8_t wrong_reference_length[] = {0xB6, 0x03, 0x84, 0x02, 0x01};
	static const uint8_t short_template[] = {0xB6, 0x02, 0x84, 0x01};
	static const uint8_t long_template[] = {0xB6, 0x04, 0x84, 0x01, 0x01, 0x00};
	static const uint8_t truncated[] = {0xB6, 0x03, 0x84, 0x01};
	static const uint8_t trailing[] = {0xB6, 0x00, 0x00};
	static const uint8_t no_length[] = {0xB6};
	static const struct {
		const uint8_t *data;
		size_t length;
	} malformed[] = {
		{NULL, 0U},
		{wrong_tag, sizeof(wrong_tag)},
		{wrong_reference, sizeof(wrong_reference)},
		{wrong_reference_tag, sizeof(wrong_reference_tag)},
		{wrong_reference_length, sizeof(wrong_reference_length)},
		{short_template, sizeof(short_template)},
		{long_template, sizeof(long_template)},
		{truncated, sizeof(truncated)},
		{trailing, sizeof(trailing)},
		{no_length, sizeof(no_length)},
	};

	test_set_up_as_admin();

	for (size_t index = 0U; index < ARRAY_SIZE(malformed); index++) {
		zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_NEW, malformed[index].data,
					    malformed[index].length),
			      TOKEN_APDU_STATUS_WRONG_DATA, "template %u", (unsigned int)index);
	}

	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GENERATE, 0x82U, 0x00U, test_signature,
				   sizeof(test_signature)),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_GENERATE, TOKEN_OPENPGP_GENERATE_NEW,
				   0x01U, test_signature, sizeof(test_signature)),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 0U);
}

/** @verifies FR-05 */
ZTEST(token_openpgp_keys, test_decryption_key_is_imported)
{
	uint8_t public_key[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t public_length = 0U;

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(
		psa_import_key(&attributes, test_p256_private, sizeof(test_p256_private), &key),
		PSA_SUCCESS);
	zassert_equal(psa_export_public_key(key, public_key, sizeof(public_key), &public_length),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);

	test_set_up_as_admin();

	/* Without the public key. */
	test_build_import(test_decryption, test_p256_private, sizeof(test_p256_private), NULL, 0U);
	zassert_equal(test_import_key(test_import, test_import_length), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_key_information(TOKEN_KEY_DECRYPTION), TOKEN_AREA_KEY_IMPORTED);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, test_decryption,
				    sizeof(test_decryption)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(&test_data[5], public_key, public_length);

	/* With the public key, and with a public key of another key. */
	test_build_import(test_decryption, test_p256_private, sizeof(test_p256_private), public_key,
			  public_length);
	zassert_equal(test_import_key(test_import, test_import_length), TOKEN_APDU_STATUS_SUCCESS);
	public_key[public_length - 1U] ^= 0x01U;
	test_build_import(test_decryption, test_p256_private, sizeof(test_p256_private), public_key,
			  public_length);
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);

	/* The keys of the secure element are not imported. */
	test_build_import(test_signature, test_p256_private, sizeof(test_p256_private), NULL, 0U);
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	test_build_import(test_authentication, test_p256_private, sizeof(test_p256_private), NULL,
			  0U);
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 0U);
}

/** @verifies FR-05 */
ZTEST(token_openpgp_keys, test_import_with_long_lengths)
{
	uint8_t private_key[66];
	uint8_t public_key[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t public_length = 0U;

	(void)memset(private_key, 0x5A, sizeof(private_key));
	private_key[0] = 0x01U;
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	zassert_equal(psa_import_key(&attributes, private_key, sizeof(private_key), &key),
		      PSA_SUCCESS);
	zassert_equal(psa_export_public_key(key, public_key, sizeof(public_key), &public_length),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);
	zassert_equal(public_length, 133U);

	test_set_up_as_admin();
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U, test_ecdh_p521,
				    sizeof(test_ecdh_p521)),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* 99 81 85, 5F48 81 C7 and 4D 81 xx. */
	test_build_import(test_decryption, private_key, sizeof(private_key), public_key,
			  public_length);
	zassert_equal(test_import[1], 0x81U);
	zassert_equal(test_import_key(test_import, test_import_length), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_generate(TOKEN_OPENPGP_GENERATE_READ, test_decryption,
				    sizeof(test_decryption)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_mem_equal(&test_data[7], public_key, public_length);
}

/** @verifies SW-06 */
ZTEST(token_openpgp_keys, test_malformed_import_is_refused)
{
	size_t valid_length;
	uint8_t valid[TOKEN_APDU_DATA_SIZE_MAX];
	uint8_t changed[TOKEN_APDU_DATA_SIZE_MAX];
	/* Offsets in the import of a P-256 private key without public key: 4D 2A B8 00 7F48 02 92
	 * 20 5F48 20 d.
	 */
	static const struct {
		size_t offset;
		uint8_t value;
	} changes[] = {
		{0U, 0x4CU},  /* Not an extended header list. */
		{1U, 0x83U},  /* A length of three bytes. */
		{1U, 0x80U},  /* An indefinite length. */
		{1U, 0x2BU},  /* Longer than the data. */
		{1U, 0x29U},  /* Shorter than its content. */
		{4U, 0x7EU},  /* Not a private key template. */
		{6U, 0x01U},  /* A template of one byte. */
		{7U, 0x93U},  /* Not the private key of an elliptic curve. */
		{8U, 0x21U},  /* Key data shorter than the template says. */
		{9U, 0x5EU},  /* Not the key data. */
		{11U, 0x1FU}, /* Key data shorter than the template says. */
		{11U, 0x21U}, /* Key data longer than the data. */
	};
	static const uint8_t long_private_length[] = {0x92, 0x82, 0x00, 0x20};

	test_set_up_as_admin();
	test_build_import(test_decryption, test_p256_private, sizeof(test_p256_private), NULL, 0U);
	(void)memcpy(valid, test_import, test_import_length);
	valid_length = test_import_length;
	zassert_equal(valid[0], 0x4DU);
	zassert_equal(valid[1], valid_length - 2U);

	for (size_t index = 0U; index < ARRAY_SIZE(changes); index++) {
		(void)memcpy(changed, valid, valid_length);
		changed[changes[index].offset] = changes[index].value;
		zassert_equal(test_import_key(changed, valid_length), TOKEN_APDU_STATUS_WRONG_DATA,
			      "change %u", (unsigned int)index);
	}

	/* A byte after the list, the data cut, no data. */
	(void)memcpy(changed, valid, valid_length);
	changed[valid_length] = 0x00U;
	zassert_equal(test_import_key(changed, valid_length + 1U), TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_import_key(valid, valid_length - 1U), TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_import_key(valid, 3U), TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_import_key(NULL, 0U), TOKEN_APDU_STATUS_WRONG_DATA);

	/* Another tag than the public key in the template: 4D L B8 00 7F48 04 92 20 99 01. */
	test_build_import(test_decryption, test_p256_private, sizeof(test_p256_private),
			  test_p256_private, 1U);
	zassert_equal(test_import[9], 0x99U);
	test_import[9] = 0x9AU;
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_WRONG_DATA);

	/* A shorter private key is an MPI without its leading zeros; a longer one is refused. */
	test_build_import(test_decryption, test_p256_private, 16U, NULL, 0U);
	zassert_equal(test_import_key(test_import, test_import_length), TOKEN_APDU_STATUS_SUCCESS);
	test_build_import(test_decryption, valid, 33U, NULL, 0U);
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_WRONG_DATA);

	/* A length of two bytes is read. */
	(void)memcpy(changed, valid, 7U);
	changed[1] = valid[1] + 2U;
	changed[6] = valid[6] + 2U;
	(void)memcpy(&changed[7], long_private_length, sizeof(long_private_length));
	(void)memcpy(&changed[7U + sizeof(long_private_length)], &valid[9], valid_length - 9U);
	zassert_equal(test_import_key(changed, valid_length + 2U), TOKEN_APDU_STATUS_SUCCESS);

	/* A byte after the key data, in the list. */
	(void)memcpy(changed, valid, valid_length);
	changed[1] = valid[1] + 1U;
	changed[valid_length] = 0x00U;
	zassert_equal(test_import_key(changed, valid_length + 1U), TOKEN_APDU_STATUS_WRONG_DATA);

	/* An entry after the public key in the template: 7F48 06 92 20 99 00 9A 00. */
	(void)memcpy(changed, valid, 7U);
	changed[1] = valid[1] + 4U;
	changed[6] = 0x06U;
	changed[7] = 0x92U;
	changed[8] = 0x20U;
	changed[9] = 0x99U;
	changed[10] = 0x00U;
	changed[11] = 0x9AU;
	changed[12] = 0x00U;
	(void)memcpy(&changed[13], &valid[9], valid_length - 9U);
	zassert_equal(test_import_key(changed, valid_length + 4U), TOKEN_APDU_STATUS_WRONG_DATA);

	/* Key data longer than the template says. */
	(void)memcpy(changed, valid, valid_length);
	changed[1] = valid[1] + 1U;
	changed[11] = valid[11] + 1U;
	changed[valid_length] = 0x00U;
	zassert_equal(test_import_key(changed, valid_length + 1U), TOKEN_APDU_STATUS_WRONG_DATA);

	/* Wrong P1 P2. */
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_IMPORT_KEY, 0x3FU, 0xFEU, valid,
				   valid_length),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command(TOKEN_OPENPGP_INSTRUCTION_IMPORT_KEY, 0x00U, 0xFFU, valid,
				   valid_length),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_keys, test_new_attributes_delete_the_key)
{
	test_set_up_as_admin();
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_decryption, sizeof(test_decryption)),
		TOKEN_APDU_STATUS_SUCCESS);
	fake_crypto_clear_log();

	/* The attributes that the key has: nothing changes. */
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE, test_ecdsa_p256,
				    sizeof(test_ecdsa_p256)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_DESTROY], 0U);
	zassert_equal(test_key_information(TOKEN_KEY_SIGNATURE), TOKEN_AREA_KEY_GENERATED);

	/* Other attributes: the key is deleted first, the attributes written last. */
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE, test_ecdsa_p521,
				    sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].offset,
		      TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_ATTRIBUTES_OFFSET);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_DESTROY], 1U);
	zassert_equal(test_key_information(TOKEN_KEY_SIGNATURE), TOKEN_AREA_KEY_ABSENT);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_READ, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_DATA_NOT_FOUND);
	test_get_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE);
	zassert_equal(test_length, sizeof(test_ecdsa_p521));
	zassert_mem_equal(test_data, test_ecdsa_p521, sizeof(test_ecdsa_p521));

	/* The decryption key too; the other keys stay. */
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U, test_ecdh_curve25519,
				    sizeof(test_ecdh_curve25519)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_key_information(TOKEN_KEY_DECRYPTION), TOKEN_AREA_KEY_ABSENT);
	zassert_equal(fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_DECRYPTION_KEY_OFFSET],
		      0U);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION, test_ecdsa_p521,
				    sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_DESTROY], 1U);
}

/** @verifies SW-06 */
ZTEST(token_openpgp_keys, test_unsupported_attributes_are_refused)
{
	uint8_t too_long[TOKEN_AREA_ATTRIBUTES_SIZE_MAX + 1U];

	(void)memcpy(too_long, test_ecdh_curve25519, sizeof(test_ecdh_curve25519));
	too_long[TOKEN_AREA_ATTRIBUTES_SIZE_MAX] = 0xFFU;

	test_set_up_as_admin();
	fake_crypto_clear_log();
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE, test_ecdh_p384,
				    sizeof(test_ecdh_p384)),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION, test_ecdh_curve25519,
				    sizeof(test_ecdh_curve25519)),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U, test_ecdsa_p521,
				    sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(
		test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U, too_long, sizeof(too_long)),
		TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE, NULL, 0U),
		      TOKEN_APDU_STATUS_WRONG_DATA);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_keys, test_faults_of_the_keys)
{
	test_set_up_as_admin();

	/* The secure element does not answer. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_GENERATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	fake_crypto_fail(FAKE_CRYPTO_CALL_GENERATE, PSA_SUCCESS, 0U);
	zassert_equal(
		test_generate(TOKEN_OPENPGP_GENERATE_NEW, test_signature, sizeof(test_signature)),
		TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_HEALTHY);

	/* The deletion of the key fails: the attributes stay. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_DESTROY, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE, test_ecdsa_p521,
				    sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	fake_crypto_fail(FAKE_CRYPTO_CALL_DESTROY, PSA_SUCCESS, 0U);
	test_get_data(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE);
	zassert_mem_equal(test_data, test_ecdsa_p256, sizeof(test_ecdsa_p256));

	/* The secure element does not store the attributes, or the imported key. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_put_data(TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION, test_ecdsa_p521,
				    sizeof(test_ecdsa_p521)),
		      TOKEN_APDU_STATUS_MEMORY_FAILURE);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
	test_build_import(test_decryption, test_p256_private, sizeof(test_p256_private), NULL, 0U);
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_MEMORY_FAILURE);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);

	/* The wrapping key slot holds another kind of key. */
	fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].foreign = true;
	zassert_equal(test_import_key(test_import, test_import_length),
		      TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS);
	zassert_equal(test_health, TOKEN_OPENPGP_HEALTH_FAULTY);
}

/** @verifies FR-04 */
ZTEST(token_openpgp_keys, test_get_challenge_gives_random_bytes)
{
	uint8_t first[8];

	/* In the factory state too. */
	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x00U,
					     NULL, 0U, sizeof(first)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, sizeof(first));
	(void)memcpy(first, test_data, sizeof(first));
	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x00U,
					     NULL, 0U, sizeof(first)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(memcmp(first, test_data, sizeof(first)) != 0);

	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x00U,
					     NULL, 0U, 255U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 255U);
	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x00U,
					     NULL, 0U, 1U),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_length, 1U);

	/* No Le, Le 00 (256 bytes), data, wrong P1 P2. */
	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x00U,
					     NULL, 0U, 0U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x00U,
					     NULL, 0U, 256U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x00U,
					     first, 1U, 8U),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x01U, 0x00U,
					     NULL, 0U, 8U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_command_expecting(TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE, 0x00U, 0x01U,
					     NULL, 0U, 8U),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_length, 0U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM], 0U);
}
