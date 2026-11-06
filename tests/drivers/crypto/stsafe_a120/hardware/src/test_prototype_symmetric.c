/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests of the STSAFE-A120 driver on the prototype: the symmetric key slots of the real device,
 * through the public driver API only.
 *
 * The key tests allow Write symmetric key plaintext in symmetric key slot 15, for good (the
 * configuration of production allows it in every slot), and write erasable keys in it, which they
 * erase at the end: run them on a development unit only. Each result is compared with PSA on the
 * unit. They print the timings of the commands (NFR-04) and what the documentation does not give:
 * the table record of each mode, and whether an unlocked key is written over.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/drivers/stsafe_a120.h>

/* Symmetric key slot of the key tests: the last one. */
#define STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT 15U

static const struct device *const stsafe_a120_prototype_symmetric_device =
	DEVICE_DT_GET(DT_NODELABEL(stsafe));

/* Key of the tests: AES-128, AES-256, or a generic secret of 20 or 32 bytes from its start. */
static const uint8_t stsafe_a120_prototype_key[32] = {
	0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
	0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
	0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};

/* Message of the tests: three blocks. */
static const uint8_t stsafe_a120_prototype_message[48] = {
	0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11,
	0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
	0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46,
	0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef};

/* Nonce of the authenticated encryptions: 13 bytes for CCM, the first 12 for GCM. */
static const uint8_t stsafe_a120_prototype_nonce[STSAFE_A120_CCM_NONCE_SIZE] = {
	0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac};

/**
 * @brief Print the description of a symmetric key slot.
 *
 * @param key Slot read from the symmetric key table.
 */
static void stsafe_a120_prototype_print_key(const struct stsafe_a120_symmetric_key *key)
{
	if (!key->present) {
		TC_PRINT("Symmetric key slot %u: empty, lock %d\n", key->slot, (int)key->lock);
		return;
	}
	TC_PRINT("Symmetric key slot %u: lock %d, type %d, mode %d, usage 0x%02x, tag %u, "
		 "to host %d, length %u\n",
		 key->slot, (int)key->lock, (int)key->type, (int)key->mode, key->usage,
		 key->tag_length, (int)key->derived_key_to_host, key->key_length);
}

/**
 * @brief Read the symmetric key table and return the description of the slot of the tests.
 *
 * @param[out] key Slot of the tests.
 */
static void stsafe_a120_prototype_read_slot(struct stsafe_a120_symmetric_key *key)
{
	struct stsafe_a120_symmetric_key table[STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT];
	size_t count = 0;

	zassert_ok(stsafe_a120_read_symmetric_key_table(stsafe_a120_prototype_symmetric_device,
							table, ARRAY_SIZE(table), &count));
	zassert_equal(count, STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT);
	*key = table[STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT];
}

/**
 * @brief Write a key in the slot of the tests, then check its record in the table.
 *
 * @param key Description of the key, slot of the tests.
 */
static void stsafe_a120_prototype_write(const struct stsafe_a120_symmetric_key *key)
{
	struct stsafe_a120_symmetric_key read;
	int64_t start = k_uptime_get();

	zassert_ok(stsafe_a120_write_symmetric_key(stsafe_a120_prototype_symmetric_device, key,
						   stsafe_a120_prototype_key));
	TC_PRINT("Write symmetric key, mode %d, with power-up: %lld ms\n", (int)key->mode,
		 k_uptime_get() - start);

	stsafe_a120_prototype_read_slot(&read);
	stsafe_a120_prototype_print_key(&read);
	zassert_true(read.present);
	zassert_equal(read.mode, key->mode);
	zassert_equal(read.usage, key->usage);
	zassert_equal(read.tag_length, key->tag_length);
	zassert_equal(read.key_length, key->key_length);
}

/**
 * @brief Erase the key of the slot of the tests.
 */
static void stsafe_a120_prototype_erase(void)
{
	int64_t start = k_uptime_get();

	zassert_ok(stsafe_a120_erase_symmetric_key(stsafe_a120_prototype_symmetric_device,
						   STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT));
	TC_PRINT("Erase symmetric key with power-up: %lld ms\n", k_uptime_get() - start);
}

/**
 * @brief Import the key of the tests into PSA on the unit.
 *
 * @param type Key type.
 * @param length Length of the key.
 * @param algorithm Algorithm.
 * @param usage Usage.
 *
 * @return The key.
 */
static psa_key_id_t stsafe_a120_prototype_import(psa_key_type_t type, size_t length,
						 psa_algorithm_t algorithm, psa_key_usage_t usage)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t identifier = PSA_KEY_ID_NULL;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	psa_set_key_type(&attributes, type);
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, algorithm);
	zassert_equal(psa_import_key(&attributes, stsafe_a120_prototype_key, length, &identifier),
		      PSA_SUCCESS);
	psa_reset_key_attributes(&attributes);

	return identifier;
}

/**
 * @brief Encrypt and decrypt in CCM or GCM mode on the device, and compare with PSA.
 *
 * @param mode CCM or GCM.
 */
static void stsafe_a120_prototype_aead(enum stsafe_a120_symmetric_key_mode mode)
{
	const bool ccm = (mode == STSAFE_A120_SYMMETRIC_KEY_MODE_CCM);
	const psa_algorithm_t algorithm = ccm ? PSA_ALG_CCM : PSA_ALG_GCM;
	const struct stsafe_a120_symmetric_key key = {
		.slot = STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT,
		.lock = STSAFE_A120_SYMMETRIC_KEY_ERASABLE,
		.type = STSAFE_A120_SYMMETRIC_KEY_AES_128,
		.mode = mode,
		.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION |
			 STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION,
		.tag_length = 16U,
		.key_length = 16U,
	};
	const struct stsafe_a120_aead aead = {
		.slot = STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT,
		.mode = mode,
		.nonce = stsafe_a120_prototype_nonce,
		.nonce_length = ccm ? STSAFE_A120_CCM_NONCE_SIZE : 12U,
		.tag_length = 16U,
	};
	uint8_t expected[sizeof(stsafe_a120_prototype_message) + 16U];
	uint8_t ciphertext[sizeof(stsafe_a120_prototype_message)];
	uint8_t plaintext[sizeof(stsafe_a120_prototype_message)];
	uint8_t tag[16];
	size_t expected_length = 0;
	bool authentic = false;
	psa_key_id_t local;
	int64_t start;

	stsafe_a120_prototype_write(&key);
	local = stsafe_a120_prototype_import(PSA_KEY_TYPE_AES, 16U, algorithm,
					     PSA_KEY_USAGE_ENCRYPT);
	zassert_equal(psa_aead_encrypt(local, algorithm, aead.nonce, aead.nonce_length, NULL, 0,
				       stsafe_a120_prototype_message,
				       sizeof(stsafe_a120_prototype_message), expected,
				       sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(local);

	start = k_uptime_get();
	zassert_ok(stsafe_a120_encrypt_aead(
		stsafe_a120_prototype_symmetric_device, &aead, stsafe_a120_prototype_message,
		sizeof(stsafe_a120_prototype_message), ciphertext, tag));
	TC_PRINT("Encrypt %s 48 bytes with power-up: %lld ms\n", ccm ? "CCM" : "GCM",
		 k_uptime_get() - start);
	zassert_mem_equal(ciphertext, expected, sizeof(ciphertext));
	zassert_mem_equal(tag, &expected[sizeof(ciphertext)], sizeof(tag));

	zassert_ok(stsafe_a120_decrypt_aead(stsafe_a120_prototype_symmetric_device, &aead,
					    ciphertext, sizeof(ciphertext), tag, plaintext,
					    &authentic));
	zassert_true(authentic);
	zassert_mem_equal(plaintext, stsafe_a120_prototype_message, sizeof(plaintext));

	tag[0] ^= 0x01U;
	zassert_ok(stsafe_a120_decrypt_aead(stsafe_a120_prototype_symmetric_device, &aead,
					    ciphertext, sizeof(ciphertext), tag, plaintext,
					    &authentic));
	zassert_false(authentic);

	stsafe_a120_prototype_erase();
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype_symmetric, test_symmetric_key_table_and_control_fields_are_read)
{
	struct stsafe_a120_symmetric_key table[STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT];
	struct stsafe_a120_symmetric_key_provisioning provisioning;
	struct stsafe_a120_zone_access access;
	size_t count = 0;

	zassert_ok(stsafe_a120_read_symmetric_key_table(stsafe_a120_prototype_symmetric_device,
							table, ARRAY_SIZE(table), &count));
	zassert_equal(count, STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT, "%zu slots", count);
	for (size_t slot = 0; slot < count; slot++) {
		stsafe_a120_prototype_print_key(&table[slot]);
		zassert_ok(stsafe_a120_read_symmetric_key_provisioning(
			stsafe_a120_prototype_symmetric_device, (uint8_t)slot, &provisioning));
		TC_PRINT("  control fields: change right %d, plaintext %d, derived %d, wrapped %d, "
			 "key establishment %d\n",
			 (int)provisioning.change_right, (int)provisioning.plaintext,
			 (int)provisioning.derived, (int)provisioning.wrapped,
			 (int)provisioning.key_establishment);
	}

	/* The access conditions of the zones (AN6053 table 4). */
	for (uint8_t zone = 0; zone < 12U; zone++) {
		zassert_ok(stsafe_a120_read_zone_access(stsafe_a120_prototype_symmetric_device,
							zone, &access));
		TC_PRINT("Zone %u: read %d (change right %d), update %d (change right %d)\n", zone,
			 (int)access.read, (int)access.read_change_right, (int)access.update,
			 (int)access.update_change_right);
	}
}

/** @verifies FR-04, FR-05, NFR-04, SW-09 */
ZTEST(stsafe_a120_prototype_symmetric, test_symmetric_keys_compute_as_psa)
{
	struct stsafe_a120_symmetric_key key = {
		.slot = STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT,
		.lock = STSAFE_A120_SYMMETRIC_KEY_ERASABLE,
		.type = STSAFE_A120_SYMMETRIC_KEY_AES_256,
		.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_ECB,
		.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION |
			 STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION,
		.key_length = 32U,
	};
	uint8_t ecb_expected[sizeof(stsafe_a120_prototype_message)];
	uint8_t expected[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	uint8_t output[sizeof(stsafe_a120_prototype_message)];
	size_t expected_length = 0;
	struct stsafe_a120_symmetric_key read;
	bool authentic = false;
	psa_key_id_t local;
	int64_t start;

	zassert_ok(stsafe_a120_allow_symmetric_key_plaintext(stsafe_a120_prototype_symmetric_device,
							     STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT));
	stsafe_a120_prototype_read_slot(&read);
	if (read.present) {
		/* Left by a failed run. */
		stsafe_a120_prototype_erase();
	}

	/* AES-256 ECB. */
	stsafe_a120_prototype_write(&key);
	local = stsafe_a120_prototype_import(PSA_KEY_TYPE_AES, 32U, PSA_ALG_ECB_NO_PADDING,
					     PSA_KEY_USAGE_ENCRYPT);
	zassert_equal(psa_cipher_encrypt(local, PSA_ALG_ECB_NO_PADDING,
					 stsafe_a120_prototype_message,
					 sizeof(stsafe_a120_prototype_message), ecb_expected,
					 sizeof(ecb_expected), &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(local);
	start = k_uptime_get();
	zassert_ok(stsafe_a120_encrypt_ecb(stsafe_a120_prototype_symmetric_device,
					   STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT,
					   stsafe_a120_prototype_message, output, sizeof(output)));
	TC_PRINT("Encrypt ECB 48 bytes with power-up: %lld ms\n", k_uptime_get() - start);
	zassert_mem_equal(output, ecb_expected, sizeof(ecb_expected));
	stsafe_a120_prototype_erase();

	/* AES-128 CCM and GCM. */
	stsafe_a120_prototype_aead(STSAFE_A120_SYMMETRIC_KEY_MODE_CCM);
	stsafe_a120_prototype_aead(STSAFE_A120_SYMMETRIC_KEY_MODE_GCM);

	/* HMAC with a generic secret of 20 bytes: SHA-256 is the hypothesis of the driver. */
	key.type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET;
	key.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC;
	key.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION |
		    STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION;
	key.tag_length = 32U;
	key.key_length = 20U;
	stsafe_a120_prototype_write(&key);
	local = stsafe_a120_prototype_import(PSA_KEY_TYPE_HMAC, 20U, PSA_ALG_HMAC(PSA_ALG_SHA_256),
					     PSA_KEY_USAGE_SIGN_MESSAGE);
	zassert_equal(psa_mac_compute(local, PSA_ALG_HMAC(PSA_ALG_SHA_256),
				      stsafe_a120_prototype_message,
				      sizeof(stsafe_a120_prototype_message), expected,
				      sizeof(expected), &expected_length),
		      PSA_SUCCESS);
	(void)psa_destroy_key(local);
	start = k_uptime_get();
	zassert_ok(stsafe_a120_compute_mac(
		stsafe_a120_prototype_symmetric_device, STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT,
		stsafe_a120_prototype_message, sizeof(stsafe_a120_prototype_message), output, 32U));
	TC_PRINT("Generate MAC HMAC with power-up: %lld ms\n", k_uptime_get() - start);
	zassert_mem_equal(output, expected, expected_length, "not HMAC-SHA-256");
	zassert_ok(stsafe_a120_verify_mac(
		stsafe_a120_prototype_symmetric_device, STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT,
		stsafe_a120_prototype_message, sizeof(stsafe_a120_prototype_message), output, 32U,
		&authentic));
	zassert_true(authentic);
	stsafe_a120_prototype_erase();

	/* HKDF-SHA-256 with a generic secret of 32 bytes, the derived key to the host. */
	key.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF;
	key.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION;
	key.tag_length = 0U;
	key.derived_key_to_host = true;
	key.key_length = 32U;
	stsafe_a120_prototype_write(&key);
	{
		psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
		static const uint8_t salt[] = {'s', 'a', 'l', 't'};
		static const uint8_t info[] = {'i', 'n', 'f', 'o'};

		zassert_equal(psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256)),
			      PSA_SUCCESS);
		zassert_equal(psa_key_derivation_input_bytes(&operation,
							     PSA_KEY_DERIVATION_INPUT_SALT, salt,
							     sizeof(salt)),
			      PSA_SUCCESS);
		zassert_equal(psa_key_derivation_input_bytes(&operation,
							     PSA_KEY_DERIVATION_INPUT_SECRET,
							     stsafe_a120_prototype_key, 32U),
			      PSA_SUCCESS);
		zassert_equal(psa_key_derivation_input_bytes(&operation,
							     PSA_KEY_DERIVATION_INPUT_INFO, info,
							     sizeof(info)),
			      PSA_SUCCESS);
		zassert_equal(psa_key_derivation_output_bytes(&operation, expected, 32U),
			      PSA_SUCCESS);
		(void)psa_key_derivation_abort(&operation);

		start = k_uptime_get();
		zassert_ok(stsafe_a120_derive_key(stsafe_a120_prototype_symmetric_device,
						  STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT, salt,
						  sizeof(salt), info, sizeof(info), output, 32U));
		TC_PRINT("Derive key HKDF with power-up: %lld ms\n", k_uptime_get() - start);
		zassert_mem_equal(output, expected, 32U);
	}
	stsafe_a120_prototype_erase();
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype_symmetric, test_unlocked_key_overwrite_is_reported)
{
	struct stsafe_a120_symmetric_key key = {
		.slot = STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT,
		.lock = STSAFE_A120_SYMMETRIC_KEY_UNLOCKED,
		.type = STSAFE_A120_SYMMETRIC_KEY_AES_128,
		.mode = STSAFE_A120_SYMMETRIC_KEY_MODE_ECB,
		.usage = STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION,
		.key_length = 16U,
	};
	int result;

	zassert_ok(stsafe_a120_allow_symmetric_key_plaintext(stsafe_a120_prototype_symmetric_device,
							     STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT));
	stsafe_a120_prototype_write(&key);

	/* Not documented: whether an unlocked key is written over, and erased. */
	result = stsafe_a120_write_symmetric_key(stsafe_a120_prototype_symmetric_device, &key,
						 stsafe_a120_prototype_key);
	TC_PRINT("Write over an unlocked key: %d\n", result);
	result = stsafe_a120_erase_symmetric_key(stsafe_a120_prototype_symmetric_device,
						 STSAFE_A120_PROTOTYPE_SYMMETRIC_SLOT);
	TC_PRINT("Erase of an unlocked key: %d\n", result);
	zassert_ok(result, "the slot keeps an unlocked key: erase it by hand");
}

ZTEST_SUITE(stsafe_a120_prototype_symmetric, NULL, NULL, NULL, NULL, NULL);
