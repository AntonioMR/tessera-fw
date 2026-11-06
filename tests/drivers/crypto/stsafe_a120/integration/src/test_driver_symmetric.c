/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 driver against its emulator: symmetric key slots. The
 * results are checked against PSA and published test vectors.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/drivers/stsafe_a120.h>

#include "stsafe_a120_bus.h"
#include "stsafe_a120_test.h"

/* Slots of the tests. */
#define TEST_SLOT        2U
#define TEST_SECOND_SLOT 9U

/* AES-128 key of NIST SP 800-38A, and a 256-bit key. */
static const uint8_t test_aes_128_key[] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
					   0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t test_aes_256_key[] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
					   0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
					   0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
					   0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};

/* Message of the tests: three blocks. */
static const uint8_t test_message[48] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d,
					 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57,
					 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
					 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
					 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef};

/* Additional data and nonces of the authenticated encryptions. */
static const uint8_t test_additional_data[] = {'b', 'a', 'd', 'g', 'e'};
static const uint8_t test_nonce[STSAFE_A120_CCM_NONCE_SIZE] = {
	0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac};

/* RFC 5869 test case 1: input key, salt, information and output key of HKDF-SHA-256. */
static const uint8_t test_hkdf_input_key[22] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
						0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
						0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
static const uint8_t test_hkdf_salt[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
					 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
static const uint8_t test_hkdf_info[] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
					 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
static const uint8_t test_hkdf_output[] = {
	0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
	0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
	0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};

/**
 * @brief Allow the plaintext method in every slot, as production does.
 */
static void test_open_every_slot(void)
{
	for (uint8_t slot = 0; slot < STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT; slot++) {
		zassert_ok(stsafe_a120_emulator_set_symmetric_key_provisioning(
			stsafe_a120_test_emulator, slot,
			STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT));
	}
}

/**
 * @brief Describe an erasable AES key with both usages of its mode.
 *
 * @param slot Slot number.
 * @param mode CCM, CMAC, ECB or GCM.
 * @param key_length 16 or 32 bytes.
 * @param tag_length Tag length or shortest MAC.
 *
 * @return The description.
 */
static struct stsafe_a120_symmetric_key test_aes_key(uint8_t slot,
						     enum stsafe_a120_symmetric_key_mode mode,
						     size_t key_length, uint8_t tag_length)
{
	struct stsafe_a120_symmetric_key key = {
		.slot = slot,
		.lock = STSAFE_A120_SYMMETRIC_KEY_ERASABLE,
		.type = (key_length == 16U) ? STSAFE_A120_SYMMETRIC_KEY_AES_128
					    : STSAFE_A120_SYMMETRIC_KEY_AES_256,
		.mode = mode,
		.tag_length = tag_length,
		.key_length = (uint8_t)key_length,
	};

	key.usage = (mode == STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC)
			    ? (STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION |
			       STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION)
			    : (STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION |
			       STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION);

	return key;
}

/**
 * @brief Import a volatile PSA key, as a host that shares the key would.
 *
 * @param type Key type.
 * @param key Key.
 * @param key_length Length of the key.
 * @param algorithm Algorithm.
 * @param usage Usage.
 *
 * @return The key.
 */
static psa_key_id_t test_import(psa_key_type_t type, const uint8_t *key, size_t key_length,
				psa_algorithm_t algorithm, psa_key_usage_t usage)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t identifier = PSA_KEY_ID_NULL;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	psa_set_key_type(&attributes, type);
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, algorithm);
	zassert_equal(psa_import_key(&attributes, key, key_length, &identifier), PSA_SUCCESS);
	psa_reset_key_attributes(&attributes);

	return identifier;
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_plaintext_provisioning_is_allowed_once)
{
	struct stsafe_a120_symmetric_key_provisioning provisioning;

	zassert_ok(stsafe_a120_read_symmetric_key_provisioning(stsafe_a120_test_device, TEST_SLOT,
							       &provisioning));
	zassert_true(provisioning.change_right);
	zassert_false(provisioning.plaintext);

	zassert_ok(stsafe_a120_allow_symmetric_key_plaintext(stsafe_a120_test_device, TEST_SLOT));
	zassert_ok(stsafe_a120_read_symmetric_key_provisioning(stsafe_a120_test_device, TEST_SLOT,
							       &provisioning));
	zassert_true(provisioning.plaintext);
	zassert_false(provisioning.change_right);
	zassert_false(provisioning.derived);
	zassert_false(provisioning.wrapped);
	zassert_false(provisioning.key_establishment);

	/* Allowed already: nothing to change. */
	zassert_ok(stsafe_a120_allow_symmetric_key_plaintext(stsafe_a120_test_device, TEST_SLOT));

	/* A slot whose change right was spent on other fields stays closed. */
	zassert_ok(stsafe_a120_emulator_set_symmetric_key_provisioning(
		stsafe_a120_test_emulator, TEST_SECOND_SLOT,
		STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_DERIVED));
	zassert_equal(stsafe_a120_allow_symmetric_key_plaintext(stsafe_a120_test_device,
								TEST_SECOND_SLOT),
		      -EACCES);

	zassert_equal(stsafe_a120_allow_symmetric_key_plaintext(
			      stsafe_a120_test_device, STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT),
		      -EINVAL);
	zassert_equal(stsafe_a120_read_symmetric_key_provisioning(
			      stsafe_a120_test_device, STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT,
			      &provisioning),
		      -EINVAL);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_keys_of_every_mode_are_written_and_described)
{
	const uint8_t secret[32] = {0x5a, 0x01, 0x02, 0x03};
	struct stsafe_a120_symmetric_key written[] = {
		test_aes_key(0, STSAFE_A120_SYMMETRIC_KEY_MODE_ECB, 16U, 0U),
		test_aes_key(1, STSAFE_A120_SYMMETRIC_KEY_MODE_CCM, 32U, 16U),
		test_aes_key(4, STSAFE_A120_SYMMETRIC_KEY_MODE_GCM, 16U, 12U),
		test_aes_key(7, STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC, 32U, 8U),
		{.slot = 12U,
		 .lock = STSAFE_A120_SYMMETRIC_KEY_LOCKED,
		 .type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET,
		 .mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC,
		 .usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION,
		 .tag_length = 32U,
		 .key_length = 20U},
		{.slot = 15U,
		 .lock = STSAFE_A120_SYMMETRIC_KEY_ERASABLE,
		 .type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET,
		 .mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF,
		 .usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION,
		 .derived_key_to_host = true,
		 .key_length = 32U},
	};
	struct stsafe_a120_symmetric_key table[STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT];
	size_t count = 0;
	size_t next = 0;

	test_open_every_slot();
	for (size_t index = 0; index < ARRAY_SIZE(written); index++) {
		zassert_ok(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &written[index],
							   secret),
			   "key %zu", index);
	}

	zassert_ok(stsafe_a120_read_symmetric_key_table(stsafe_a120_test_device, table,
							ARRAY_SIZE(table), &count));
	zassert_equal(count, STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT);
	for (size_t slot = 0; slot < count; slot++) {
		zassert_equal(table[slot].slot, slot);
		if ((next < ARRAY_SIZE(written)) && (written[next].slot == slot)) {
			const struct stsafe_a120_symmetric_key *expected = &written[next++];

			zassert_true(table[slot].present, "slot %zu", slot);
			zassert_equal(table[slot].lock, expected->lock, "slot %zu", slot);
			zassert_equal(table[slot].type, expected->type, "slot %zu", slot);
			zassert_equal(table[slot].mode, expected->mode, "slot %zu", slot);
			zassert_equal(table[slot].usage, expected->usage, "slot %zu", slot);
			zassert_equal(table[slot].tag_length, expected->tag_length, "slot %zu",
				      slot);
			zassert_equal(table[slot].derived_key_to_host,
				      expected->derived_key_to_host, "slot %zu", slot);
			zassert_equal(table[slot].key_length, expected->key_length, "slot %zu",
				      slot);
		} else {
			zassert_false(table[slot].present, "slot %zu", slot);
		}
	}

	/* The table does not fit in a shorter array. */
	zassert_equal(stsafe_a120_read_symmetric_key_table(stsafe_a120_test_device, table,
							   ARRAY_SIZE(table) - 1U, &count),
		      -ENOBUFS);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_key_writes_that_are_refused)
{
	struct stsafe_a120_symmetric_key key =
		test_aes_key(TEST_SLOT, STSAFE_A120_SYMMETRIC_KEY_MODE_ECB, 16U, 0U);
	struct stsafe_a120_emulator_statistics statistics;
	struct stsafe_a120_symmetric_key inconsistent;

	/* The slot forbids the plaintext method. */
	zassert_equal(
		stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key, test_aes_128_key),
		-EACCES);

	/* A slot that holds a key. */
	test_open_every_slot();
	zassert_ok(
		stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key, test_aes_128_key));
	zassert_equal(
		stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key, test_aes_128_key),
		-EACCES);

	/* Inconsistent descriptions are refused before any command. */
	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	inconsistent = key;
	inconsistent.type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET;
	zassert_equal(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &inconsistent,
						      test_aes_128_key),
		      -EINVAL);
	inconsistent = key;
	inconsistent.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION;
	zassert_equal(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &inconsistent,
						      test_aes_128_key),
		      -EINVAL);
	inconsistent = key;
	inconsistent.key_length = 24U;
	zassert_equal(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &inconsistent,
						      test_aes_128_key),
		      -EINVAL);
	inconsistent = key;
	inconsistent.slot = STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT;
	zassert_equal(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &inconsistent,
						      test_aes_128_key),
		      -EINVAL);
	{
		struct stsafe_a120_emulator_statistics after;

		stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &after);
		zassert_equal(after.commands, statistics.commands, "a command was sent");
	}

	/* A description the device refuses: an odd CCM tag. */
	inconsistent = test_aes_key(TEST_SECOND_SLOT, STSAFE_A120_SYMMETRIC_KEY_MODE_CCM, 16U, 7U);
	zassert_equal(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &inconsistent,
						      test_aes_128_key),
		      -EINVAL);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_ecb_matches_psa)
{
	struct stsafe_a120_symmetric_key key =
		test_aes_key(TEST_SLOT, STSAFE_A120_SYMMETRIC_KEY_MODE_ECB, 32U, 0U);
	uint8_t expected[sizeof(test_message)];
	uint8_t output[sizeof(test_message)];
	size_t expected_length = 0;
	psa_key_id_t local;

	test_open_every_slot();
	zassert_ok(
		stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key, test_aes_256_key));
	local = test_import(PSA_KEY_TYPE_AES, test_aes_256_key, sizeof(test_aes_256_key),
			    PSA_ALG_ECB_NO_PADDING, PSA_KEY_USAGE_ENCRYPT);
	zassert_equal(psa_cipher_encrypt(local, PSA_ALG_ECB_NO_PADDING, test_message,
					 sizeof(test_message), expected, sizeof(expected),
					 &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(local);

	zassert_ok(stsafe_a120_encrypt_ecb(stsafe_a120_test_device, TEST_SLOT, test_message, output,
					   sizeof(test_message)));
	zassert_mem_equal(output, expected, sizeof(expected));
	zassert_ok(stsafe_a120_decrypt_ecb(stsafe_a120_test_device, TEST_SLOT, expected, output,
					   sizeof(expected)));
	zassert_mem_equal(output, test_message, sizeof(test_message));

	/* Whole blocks, at most one frame. */
	zassert_equal(stsafe_a120_encrypt_ecb(stsafe_a120_test_device, TEST_SLOT, test_message,
					      output, 15U),
		      -EINVAL);
	zassert_equal(stsafe_a120_encrypt_ecb(stsafe_a120_test_device, TEST_SLOT, test_message,
					      output, 0U),
		      -EINVAL);
	zassert_equal(stsafe_a120_encrypt_ecb(stsafe_a120_test_device, TEST_SLOT, test_message,
					      output, STSAFE_A120_ECB_SIZE_MAX + 16U),
		      -EINVAL);
}

/**
 * @brief Encrypt with CCM or GCM through the driver and with PSA, compare, then decrypt with the
 * right tag and with a wrong one.
 *
 * @param mode CCM or GCM.
 * @param nonce_length Length of the nonce.
 * @param message_length Length of the message: 0 for an authentication only.
 */
static void test_aead_round_trip(enum stsafe_a120_symmetric_key_mode mode, size_t nonce_length,
				 size_t message_length)
{
	const bool ccm = (mode == STSAFE_A120_SYMMETRIC_KEY_MODE_CCM);
	const psa_algorithm_t algorithm = ccm ? PSA_ALG_CCM : PSA_ALG_GCM;
	struct stsafe_a120_symmetric_key key = test_aes_key(TEST_SLOT, mode, 16U, 16U);
	const struct stsafe_a120_aead aead = {
		.slot = TEST_SLOT,
		.mode = mode,
		.nonce = test_nonce,
		.nonce_length = nonce_length,
		.additional_data = test_additional_data,
		.additional_data_length = sizeof(test_additional_data),
		.tag_length = 16U,
	};
	uint8_t expected[sizeof(test_message) + 16U];
	uint8_t ciphertext[sizeof(test_message)];
	uint8_t plaintext[sizeof(test_message)];
	uint8_t tag[16];
	size_t expected_length = 0;
	bool authentic = false;
	psa_key_id_t local;

	zassert_ok(
		stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key, test_aes_128_key));
	local = test_import(PSA_KEY_TYPE_AES, test_aes_128_key, sizeof(test_aes_128_key), algorithm,
			    PSA_KEY_USAGE_ENCRYPT);
	zassert_equal(psa_aead_encrypt(local, algorithm, test_nonce, nonce_length,
				       test_additional_data, sizeof(test_additional_data),
				       test_message, message_length, expected, sizeof(expected),
				       &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(local);

	zassert_ok(stsafe_a120_encrypt_aead(stsafe_a120_test_device, &aead, test_message,
					    message_length, ciphertext, tag));
	zassert_mem_equal(ciphertext, expected, message_length);
	zassert_mem_equal(tag, &expected[message_length], sizeof(tag));

	zassert_ok(stsafe_a120_decrypt_aead(stsafe_a120_test_device, &aead, ciphertext,
					    message_length, tag, plaintext, &authentic));
	zassert_true(authentic);
	zassert_mem_equal(plaintext, test_message, message_length);

	/* A wrong tag: not authentic, no plaintext. */
	tag[0] ^= 0x01U;
	zassert_ok(stsafe_a120_decrypt_aead(stsafe_a120_test_device, &aead, ciphertext,
					    message_length, tag, plaintext, &authentic));
	zassert_false(authentic);
	for (size_t index = 0; index < message_length; index++) {
		zassert_equal(plaintext[index], 0, "plaintext of a wrong tag");
	}
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_ccm_matches_psa)
{
	test_open_every_slot();
	test_aead_round_trip(STSAFE_A120_SYMMETRIC_KEY_MODE_CCM, STSAFE_A120_CCM_NONCE_SIZE,
			     sizeof(test_message));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_gcm_matches_psa)
{
	test_open_every_slot();
	test_aead_round_trip(STSAFE_A120_SYMMETRIC_KEY_MODE_GCM, 12U, sizeof(test_message));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_gcm_authenticates_without_data)
{
	test_open_every_slot();
	test_aead_round_trip(STSAFE_A120_SYMMETRIC_KEY_MODE_GCM, 12U, 0U);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_aead_parameters_are_checked)
{
	static uint8_t long_data[STSAFE_A120_AEAD_SIZE_MAX + 1U];
	struct stsafe_a120_aead aead = {
		.slot = TEST_SLOT,
		.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_CCM,
		.nonce = test_nonce,
		.nonce_length = 12U,
		.tag_length = 16U,
	};
	uint8_t tag[16];

	/* CCM takes 13-byte nonces only; GCM needs something to authenticate. */
	zassert_equal(stsafe_a120_encrypt_aead(stsafe_a120_test_device, &aead, test_message,
					       sizeof(test_message), long_data, tag),
		      -EINVAL);
	aead.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_GCM;
	zassert_equal(stsafe_a120_encrypt_aead(stsafe_a120_test_device, &aead, NULL, 0, NULL, tag),
		      -EINVAL);

	/* Too long, a tag out of range, another mode. */
	zassert_equal(stsafe_a120_encrypt_aead(stsafe_a120_test_device, &aead, long_data,
					       sizeof(long_data), long_data, tag),
		      -EINVAL);
	aead.tag_length = 2U;
	zassert_equal(stsafe_a120_encrypt_aead(stsafe_a120_test_device, &aead, test_message,
					       sizeof(test_message), long_data, tag),
		      -EINVAL);
	aead.tag_length = 16U;
	aead.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_ECB;
	zassert_equal(stsafe_a120_encrypt_aead(stsafe_a120_test_device, &aead, test_message,
					       sizeof(test_message), long_data, tag),
		      -EINVAL);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_cmac_and_hmac_match_psa)
{
	struct stsafe_a120_symmetric_key cmac_key =
		test_aes_key(TEST_SLOT, STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC, 16U, 16U);
	const struct stsafe_a120_symmetric_key hmac_key = {
		.slot = TEST_SECOND_SLOT,
		.lock = STSAFE_A120_SYMMETRIC_KEY_ERASABLE,
		.type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET,
		.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC,
		.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION |
			 STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION,
		.tag_length = 32U,
		.key_length = sizeof(test_aes_256_key),
	};
	uint8_t expected[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	uint8_t mac[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	size_t expected_length = 0;
	bool authentic = false;
	psa_key_id_t local;

	test_open_every_slot();
	zassert_ok(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &cmac_key,
						   test_aes_128_key));
	zassert_ok(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &hmac_key,
						   test_aes_256_key));

	/* CMAC. */
	local = test_import(PSA_KEY_TYPE_AES, test_aes_128_key, sizeof(test_aes_128_key),
			    PSA_ALG_CMAC, PSA_KEY_USAGE_SIGN_MESSAGE);
	zassert_equal(psa_mac_compute(local, PSA_ALG_CMAC, test_message, sizeof(test_message),
				      expected, sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(local);
	zassert_ok(stsafe_a120_compute_mac(stsafe_a120_test_device, TEST_SLOT, test_message,
					   sizeof(test_message), mac, expected_length));
	zassert_mem_equal(mac, expected, expected_length);
	zassert_ok(stsafe_a120_verify_mac(stsafe_a120_test_device, TEST_SLOT, test_message,
					  sizeof(test_message), mac, expected_length, &authentic));
	zassert_true(authentic);
	mac[3] ^= 0x10U;
	zassert_ok(stsafe_a120_verify_mac(stsafe_a120_test_device, TEST_SLOT, test_message,
					  sizeof(test_message), mac, expected_length, &authentic));
	zassert_false(authentic);

	/* HMAC-SHA-256. */
	local = test_import(PSA_KEY_TYPE_HMAC, test_aes_256_key, sizeof(test_aes_256_key),
			    PSA_ALG_HMAC(PSA_ALG_SHA_256), PSA_KEY_USAGE_SIGN_MESSAGE);
	zassert_equal(psa_mac_compute(local, PSA_ALG_HMAC(PSA_ALG_SHA_256), test_message,
				      sizeof(test_message), expected, sizeof(expected),
				      &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(local);
	zassert_ok(stsafe_a120_compute_mac(stsafe_a120_test_device, TEST_SECOND_SLOT, test_message,
					   sizeof(test_message), mac, expected_length));
	zassert_mem_equal(mac, expected, expected_length);
	zassert_ok(stsafe_a120_verify_mac(stsafe_a120_test_device, TEST_SECOND_SLOT, test_message,
					  sizeof(test_message), mac, expected_length, &authentic));
	zassert_true(authentic);

	/* Lengths out of range. */
	zassert_equal(stsafe_a120_compute_mac(stsafe_a120_test_device, TEST_SLOT, test_message, 0,
					      mac, 16U),
		      -EINVAL);
	zassert_equal(stsafe_a120_compute_mac(stsafe_a120_test_device, TEST_SLOT, test_message,
					      STSAFE_A120_MAC_MESSAGE_SIZE_MAX + 1U, mac, 16U),
		      -EINVAL);
	zassert_equal(stsafe_a120_compute_mac(stsafe_a120_test_device, TEST_SLOT, test_message,
					      sizeof(test_message), mac,
					      STSAFE_A120_MAC_SIZE_MAX + 1U),
		      -EINVAL);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_derived_key_matches_rfc_5869)
{
	struct stsafe_a120_symmetric_key key = {
		.slot = TEST_SLOT,
		.lock = STSAFE_A120_SYMMETRIC_KEY_ERASABLE,
		.type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET,
		.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF,
		.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION,
		.derived_key_to_host = true,
		.key_length = sizeof(test_hkdf_input_key),
	};
	psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
	uint8_t output[sizeof(test_hkdf_output)];
	uint8_t expected[32];

	test_open_every_slot();
	zassert_ok(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key,
						   test_hkdf_input_key));

	zassert_ok(stsafe_a120_derive_key(stsafe_a120_test_device, TEST_SLOT, test_hkdf_salt,
					  sizeof(test_hkdf_salt), test_hkdf_info,
					  sizeof(test_hkdf_info), output, sizeof(output)));
	zassert_mem_equal(output, test_hkdf_output, sizeof(test_hkdf_output));

	/* Without salt nor information: HKDF uses zeros as salt. */
	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	zassert_equal(psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256)),
		      PSA_SUCCESS);
	zassert_equal(psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SECRET,
						     test_hkdf_input_key,
						     sizeof(test_hkdf_input_key)),
		      PSA_SUCCESS);
	zassert_equal(
		psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_INFO, NULL, 0),
		PSA_SUCCESS);
	zassert_equal(psa_key_derivation_output_bytes(&operation, expected, sizeof(expected)),
		      PSA_SUCCESS);
	(void)psa_key_derivation_abort(&operation);
	zassert_ok(stsafe_a120_derive_key(stsafe_a120_test_device, TEST_SLOT, NULL, 0, NULL, 0,
					  output, sizeof(expected)));
	zassert_mem_equal(output, expected, sizeof(expected));

	/* A secret whose derived keys stay in the device. */
	key.slot = TEST_SECOND_SLOT;
	key.derived_key_to_host = false;
	zassert_ok(stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key,
						   test_hkdf_input_key));
	zassert_equal(stsafe_a120_derive_key(stsafe_a120_test_device, TEST_SECOND_SLOT, NULL, 0,
					     NULL, 0, output, sizeof(expected)),
		      -EACCES);

	/* Lengths out of range. */
	zassert_equal(stsafe_a120_derive_key(stsafe_a120_test_device, TEST_SLOT, NULL, 0, NULL, 0,
					     output, 0),
		      -EINVAL);
	zassert_equal(stsafe_a120_derive_key(stsafe_a120_test_device, TEST_SLOT, test_hkdf_salt,
					     STSAFE_A120_DERIVATION_INPUT_SIZE_MAX, test_hkdf_info,
					     1, output, sizeof(expected)),
		      -EINVAL);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_keys_serve_their_slot_mode_and_usages)
{
	struct stsafe_a120_symmetric_key key =
		test_aes_key(TEST_SLOT, STSAFE_A120_SYMMETRIC_KEY_MODE_ECB, 16U, 0U);
	uint8_t output[sizeof(test_message)];
	bool authentic = true;

	test_open_every_slot();
	key.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION;
	zassert_ok(
		stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key, test_aes_128_key));

	/* An empty slot. */
	zassert_equal(stsafe_a120_encrypt_ecb(stsafe_a120_test_device, TEST_SECOND_SLOT,
					      test_message, output, 16U),
		      -ENOENT);
	zassert_equal(stsafe_a120_verify_mac(stsafe_a120_test_device, TEST_SECOND_SLOT,
					     test_message, 16U, output, 16U, &authentic),
		      -ENOENT);
	zassert_false(authentic);

	/* Encryption only, ECB only. */
	zassert_equal(stsafe_a120_decrypt_ecb(stsafe_a120_test_device, TEST_SLOT, test_message,
					      output, 16U),
		      -EACCES);
	zassert_equal(stsafe_a120_compute_mac(stsafe_a120_test_device, TEST_SLOT, test_message, 16U,
					      output, 16U),
		      -EINVAL);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_symmetric, test_erase_frees_the_slot_unless_locked)
{
	struct stsafe_a120_symmetric_key key =
		test_aes_key(TEST_SLOT, STSAFE_A120_SYMMETRIC_KEY_MODE_ECB, 16U, 0U);
	struct stsafe_a120_symmetric_key table[STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT];
	size_t count = 0;

	test_open_every_slot();
	zassert_ok(
		stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key, test_aes_128_key));
	zassert_ok(stsafe_a120_erase_symmetric_key(stsafe_a120_test_device, TEST_SLOT));
	zassert_ok(stsafe_a120_read_symmetric_key_table(stsafe_a120_test_device, table,
							ARRAY_SIZE(table), &count));
	zassert_false(table[TEST_SLOT].present);

	/* The slot takes a key again; a locked key stays. */
	key.lock = STSAFE_A120_SYMMETRIC_KEY_LOCKED;
	zassert_ok(
		stsafe_a120_write_symmetric_key(stsafe_a120_test_device, &key, test_aes_128_key));
	zassert_equal(stsafe_a120_erase_symmetric_key(stsafe_a120_test_device, TEST_SLOT), -EACCES);
	zassert_equal(stsafe_a120_erase_symmetric_key(stsafe_a120_test_device,
						      STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT),
		      -EINVAL);
}

/**
 * @brief Suite setup before each test: new device in the emulator, and a driver that has just
 * booted.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_driver_symmetric_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	stsafe_a120_forget_device(stsafe_a120_test_device);
}

/**
 * @brief Suite teardown after each test: release the power references a failed test kept.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_driver_symmetric_after(void *fixture)
{
	ARG_UNUSED(fixture);

	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

ZTEST_SUITE(stsafe_a120_driver_symmetric, NULL, NULL, stsafe_a120_driver_symmetric_before,
	    stsafe_a120_driver_symmetric_after, NULL);
