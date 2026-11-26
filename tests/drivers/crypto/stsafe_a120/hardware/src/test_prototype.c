/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests of the STSAFE-A120 driver on the prototype: communication, serial number, device
 * certificate, pairing, and the private key slots of the real device, through the public driver
 * API only. The device is powered for each call and off between calls.
 *
 * The key tests generate key pairs in private key slot 4 of the unit, which they replace at each
 * run: run them on a development unit only. They print the timings of the commands (NFR-04).
 *
 * The pairing check expects a development unit, paired with the development host keys by the
 * pairing tool (tests/drivers/crypto/stsafe_a120/pairing). Until the provisioning data have a
 * backend in the UICR, the suite holds these keys in the emulated provisioning data.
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

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/stsafe_a120.h>

#include <stsafe_a120_development_host_keys.h>

/* Bytes of the echo test. */
#define STSAFE_A120_PROTOTYPE_ECHO_LENGTH 32

/* Start of the device certificate read by the certificate test: up to the end of the serial
 * number, at offset 15.
 */
#define STSAFE_A120_PROTOTYPE_CERTIFICATE_START (15 + STSAFE_A120_SERIAL_NUMBER_SIZE)

static const struct device *const stsafe_a120_prototype_device =
	DEVICE_DT_GET(DT_NODELABEL(stsafe));

static const struct device *const stsafe_a120_prototype_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/* Private key slot of the key tests: the last one, replaced at each run. */
#define STSAFE_A120_PROTOTYPE_KEY_SLOT 4U

/* Development host keys: the host MAC key, then the host cipher key. */
static const uint8_t stsafe_a120_prototype_host_keys[] = STSAFE_A120_DEVELOPMENT_HOST_KEYS;

/** @verifies SW-09, COM-06 */
ZTEST(stsafe_a120_prototype, test_device_echoes_a_message)
{
	uint8_t message[STSAFE_A120_PROTOTYPE_ECHO_LENGTH];
	uint8_t echoed_message[STSAFE_A120_PROTOTYPE_ECHO_LENGTH] = {0};
	int64_t start;

	for (size_t index = 0; index < sizeof(message); index++) {
		message[index] = (uint8_t)(0x30U + index);
	}

	zassert_true(device_is_ready(stsafe_a120_prototype_device));

	start = k_uptime_get();
	zassert_ok(stsafe_a120_echo(stsafe_a120_prototype_device, message, echoed_message,
				    sizeof(message)));
	TC_PRINT("Echo with power-up: %lld ms\n", k_uptime_get() - start);

	zassert_mem_equal(echoed_message, message, sizeof(message));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_serial_number_is_read)
{
	uint8_t serial_number[STSAFE_A120_SERIAL_NUMBER_SIZE] = {0};
	bool all_zero = true;
	bool all_one = true;

	zassert_ok(stsafe_a120_read_serial_number(stsafe_a120_prototype_device, serial_number));

	TC_PRINT("Serial number:");
	for (size_t index = 0; index < sizeof(serial_number); index++) {
		TC_PRINT(" %02x", serial_number[index]);
		all_zero = all_zero && (serial_number[index] == 0x00U);
		all_one = all_one && (serial_number[index] == 0xffU);
	}
	TC_PRINT("\n");

	zassert_false(all_zero || all_one, "blank serial number");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_random_bytes_are_generated)
{
	/* The generator answers, and its time for the 32 bytes of the master secret of FIDO. */
	uint8_t first[32] = {0};
	uint8_t second[32] = {0};
	static const uint8_t zeros[32];
	int64_t start;

	start = k_uptime_get();
	zassert_ok(stsafe_a120_generate_random(stsafe_a120_prototype_device, first, sizeof(first)));
	TC_PRINT("Generate Random of 32 bytes: %lld ms\n", k_uptime_get() - start);
	zassert_ok(
		stsafe_a120_generate_random(stsafe_a120_prototype_device, second, sizeof(second)));

	zassert_true(memcmp(first, zeros, sizeof(first)) != 0, "no random bytes");
	zassert_true(memcmp(first, second, sizeof(first)) != 0, "the same bytes twice");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_serial_number_is_that_of_the_device_certificate)
{
	uint8_t start[STSAFE_A120_PROTOTYPE_CERTIFICATE_START] = {0};
	uint8_t serial_number[STSAFE_A120_SERIAL_NUMBER_SIZE] = {0};

	zassert_ok(stsafe_a120_read_zone(stsafe_a120_prototype_device, STSAFE_A120_CERTIFICATE_ZONE,
					 0, start, sizeof(start), STSAFE_A120_PROTECTION_NONE));
	zassert_ok(stsafe_a120_read_serial_number(stsafe_a120_prototype_device, serial_number));

	/* X.509 certificate: SEQUENCE with a two-byte length, then the to-be-signed SEQUENCE. */
	zassert_equal(start[0], 0x30);
	zassert_equal(start[1], 0x82);
	zassert_equal(start[4], 0x30);
	/* Serial number: INTEGER of 11 bytes at offset 13, its value at offset 15. */
	zassert_equal(start[13], 0x02, "no INTEGER before the serial number");
	zassert_equal(start[14], STSAFE_A120_SERIAL_NUMBER_SIZE, "serial number of another size");
	zassert_mem_equal(&start[15], serial_number, sizeof(serial_number));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_device_is_paired_with_the_development_host_keys)
{
	int64_t start;
	int result;

	zassert_ok(provisioning_data_emulated_write(stsafe_a120_prototype_provisioning_data,
						    PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS,
						    stsafe_a120_prototype_host_keys,
						    sizeof(stsafe_a120_prototype_host_keys)));

	/* An Echo with a C-MAC and an R-MAC: the device and the unit share the host keys. */
	start = k_uptime_get();
	result = stsafe_a120_check_pairing(stsafe_a120_prototype_device);
	TC_PRINT("Pairing check: %d in %lld ms\n", result, k_uptime_get() - start);

	if (result == -ENOTCONN) {
		TC_PRINT("Not paired: run the pairing tool first\n");
		ztest_test_skip();
	}
	zassert_ok(result, "the device refuses the development host keys");
}

/**
 * @brief Verify an ECDSA P-256 signature with a public key, on the unit, with PSA.
 *
 * @param public_key Uncompressed point.
 * @param public_key_length Length of the public key.
 * @param digest Signed digest.
 * @param digest_length Length of the digest.
 * @param signature R, then S.
 * @param signature_length Length of the signature.
 *
 * @return Status of psa_verify_hash().
 */
static psa_status_t stsafe_a120_prototype_verify(const uint8_t *public_key,
						 size_t public_key_length, const uint8_t *digest,
						 size_t digest_length, const uint8_t *signature,
						 size_t signature_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	psa_status_t status;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	zassert_equal(psa_import_key(&attributes, public_key, public_key_length, &key),
		      PSA_SUCCESS);
	psa_reset_key_attributes(&attributes);

	status = psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, digest_length,
				 signature, signature_length);
	(void)psa_destroy_key(key);

	return status;
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_private_key_table_is_read)
{
	struct stsafe_a120_private_key_slot slots[STSAFE_A120_PRIVATE_KEY_SLOT_COUNT];
	bool device_key = false;
	size_t count = 0;

	zassert_ok(stsafe_a120_read_private_key_table(stsafe_a120_prototype_device, slots,
						      ARRAY_SIZE(slots), &count));

	for (size_t index = 0; index < count; index++) {
		TC_PRINT("Private key slot %u: %s, curve %d\n", slots[index].slot,
			 slots[index].present ? "key pair" : "empty", (int)slots[index].curve);
		if (slots[index].slot == STSAFE_A120_DEVICE_KEY_SLOT) {
			device_key = slots[index].present &&
				     (slots[index].curve == STSAFE_A120_CURVE_NIST_P256);
		}
	}

	/* SPL05: the device key, P-256, in slot 0 (AN6053 section 2). */
	zassert_true(device_key, "no P-256 device key in slot 0");
}

/** @verifies FR-04, NFR-04, SW-09 */
ZTEST(stsafe_a120_prototype, test_key_pair_generated_in_the_device_signs)
{
	uint8_t public_key[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	uint8_t digest[32];
	size_t public_key_length;
	size_t signature_length;
	int64_t start;

	for (size_t index = 0; index < sizeof(digest); index++) {
		digest[index] = (uint8_t)(0xd0U ^ index);
	}

	start = k_uptime_get();
	zassert_ok(stsafe_a120_generate_key_pair(
		stsafe_a120_prototype_device, STSAFE_A120_PROTOTYPE_KEY_SLOT,
		STSAFE_A120_CURVE_NIST_P256, public_key, sizeof(public_key), &public_key_length));
	TC_PRINT("Generate key P-256 with power-up: %lld ms\n", k_uptime_get() - start);

	start = k_uptime_get();
	zassert_ok(stsafe_a120_sign_digest(stsafe_a120_prototype_device,
					   STSAFE_A120_PROTOTYPE_KEY_SLOT,
					   STSAFE_A120_CURVE_NIST_P256, digest, sizeof(digest),
					   signature, sizeof(signature), &signature_length));
	TC_PRINT("Generate signature P-256 with power-up: %lld ms\n", k_uptime_get() - start);

	zassert_equal(stsafe_a120_prototype_verify(public_key, public_key_length, digest,
						   sizeof(digest), signature, signature_length),
		      PSA_SUCCESS, "the signature does not match the public key");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_key_pair_generation_replaces_the_previous_one)
{
	uint8_t first[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	uint8_t second[STSAFE_A120_PUBLIC_KEY_SIZE_MAX];
	size_t first_length;
	size_t second_length;

	zassert_ok(stsafe_a120_generate_key_pair(
		stsafe_a120_prototype_device, STSAFE_A120_PROTOTYPE_KEY_SLOT,
		STSAFE_A120_CURVE_NIST_P256, first, sizeof(first), &first_length));

	/* An occupied slot: the device must take a new key pair (the crypto service relies on it,
	 * the documentation does not say it).
	 */
	zassert_ok(stsafe_a120_generate_key_pair(
			   stsafe_a120_prototype_device, STSAFE_A120_PROTOTYPE_KEY_SLOT,
			   STSAFE_A120_CURVE_NIST_P256, second, sizeof(second), &second_length),
		   "the device does not replace the key pair of an occupied slot");
	zassert_equal(first_length, second_length);
	zassert_true(memcmp(first, second, first_length) != 0, "same key pair");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_prototype, test_device_key_signs_a_challenge)
{
	uint8_t challenge[32];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	size_t signature_length;

	for (size_t index = 0; index < sizeof(challenge); index++) {
		challenge[index] = (uint8_t)(0x3cU + index);
	}

	/* Checked on the host against the public key of the device certificate. */
	zassert_ok(stsafe_a120_sign_digest(stsafe_a120_prototype_device,
					   STSAFE_A120_DEVICE_KEY_SLOT, STSAFE_A120_CURVE_NIST_P256,
					   challenge, sizeof(challenge), signature,
					   sizeof(signature), &signature_length));

	TC_PRINT("Signature of the challenge by the device key:");
	for (size_t index = 0; index < signature_length; index++) {
		TC_PRINT(" %02x", signature[index]);
	}
	TC_PRINT("\n");
}

ZTEST_SUITE(stsafe_a120_prototype, NULL, NULL, NULL, NULL, NULL);
