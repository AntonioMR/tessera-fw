/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service against the STSAFE-A120 emulator: key derivation from
 * the secret of a symmetric key slot, and a session between the unit and a peer. The session keys
 * come from an ECDH of ephemeral local keys, through HKDF; each side signs the exchange with its
 * long-term key, the unit with a key of the secure element, and checks the signature of the other
 * with the public key it trusts.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120_emulator.h>

#include "crypto_test.h"

/** Symmetric key slot of the secret of the tests. */
#define TEST_SECRET_SLOT 3U

/** Secret of the tests, in its slot. */
#define TEST_SECRET_KEY TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TEST_SECRET_SLOT)

/** Private key slot of the long-term key of the unit. */
#define TEST_UNIT_KEY TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(2U)

/** Entry of the trusted public key of the peer. */
#define TEST_PEER_ENTRY 6U

/** Trusted public key of the peer. */
#define TEST_PEER_KEY TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(TEST_PEER_ENTRY)

/** Derivation algorithm of the secure element. */
#define TEST_HKDF PSA_ALG_HKDF(PSA_ALG_SHA_256)

/** Key agreement of the session: ECDH, then HKDF-SHA-256. */
#define TEST_ECDH_HKDF PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, TEST_HKDF)

/** Signature of the long-term keys. */
#define TEST_SIGNATURE PSA_ALG_ECDSA(PSA_ALG_SHA_256)

/** Nonce of the session encryption: 12 bytes for GCM. */
#define TEST_NONCE_SIZE 12U

/** Input key material of RFC 5869, test case 1. */
static const uint8_t test_secret[22] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
					0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
					0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};

/** Salt of RFC 5869, test case 1. */
static const uint8_t test_salt[13] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
				      0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};

/** Information of RFC 5869, test case 1. */
static const uint8_t test_info[10] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};

/** Output key material of RFC 5869, test case 1. */
static const uint8_t test_okm[42] = {
	0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
	0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
	0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};

/** Information of the session keys. */
static const uint8_t test_session_info[] = {'t', 'e', 's', 's', 'e', 'r', 'a', ' ',
					    's', 'e', 's', 's', 'i', 'o', 'n'};

/** Message of the session. */
static const uint8_t test_message[] = {'h', 'e', 'l', 'l', 'o', ' ', 'p', 'e', 'e', 'r'};

/** Longest output of a derivation of the secure element, and the same bytes from the engine. */
static uint8_t test_derived[TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX];
static uint8_t test_expected[TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX];

/** One side of a session: its long-term key, its ephemeral key and the public keys. */
struct test_side {
	/** Long-term key that signs: of the secure element for the unit, local for the peer. */
	psa_key_id_t long_term_key;
	/** Key that verifies the signatures of the other side. */
	psa_key_id_t other_long_term_key;
	/** Ephemeral X25519 key pair. */
	psa_key_id_t ephemeral_key;
	/** Public key of the ephemeral key pair. */
	uint8_t ephemeral_public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	/** Length of the public key. */
	size_t ephemeral_public_key_length;
	/** Session key: AES-128 for GCM. */
	psa_key_id_t session_key;
};

/**
 * @brief Pair the unit and configure its secure element.
 */
static void test_configure_unit(void)
{
	crypto_test_prepare_paired_unit();
	zassert_equal(tessera_crypto_configure_secure_element(), PSA_SUCCESS);
}

/**
 * @brief Number of command frames sent to the secure element since the reset.
 *
 * @return Command frames.
 */
static unsigned int test_commands(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(crypto_test_emulator, &statistics);

	return statistics.commands;
}

/**
 * @brief Import the secret of RFC 5869 in its slot, or as a local key.
 *
 * @param key Identifier of the key of the slot, or PSA_KEY_ID_NULL for a local key.
 *
 * @return The key.
 */
static psa_key_id_t test_import_secret(psa_key_id_t key)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t imported = PSA_KEY_ID_NULL;

	if (key != PSA_KEY_ID_NULL) {
		psa_set_key_id(&attributes, key);
		psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	}
	psa_set_key_type(&attributes, PSA_KEY_TYPE_DERIVE);
	psa_set_key_algorithm(&attributes, TEST_HKDF);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	zassert_equal(
		tessera_crypto_import_key(&attributes, test_secret, sizeof(test_secret), &imported),
		PSA_SUCCESS);

	return imported;
}

/**
 * @brief Derive with the salt and the information of RFC 5869.
 *
 * @param secret Secret: a key of the slot or a local key.
 * @param[out] output Derived bytes.
 * @param pieces Lengths of the outputs, in order.
 * @param count Number of outputs.
 */
static void test_derive(psa_key_id_t secret, uint8_t *output, const size_t *pieces, size_t count)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	size_t position = 0U;

	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_SALT,
								test_salt, sizeof(test_salt)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_key(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, secret),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(&operation,
								PSA_KEY_DERIVATION_INPUT_INFO,
								test_info, sizeof(test_info)),
		      PSA_SUCCESS);
	for (size_t index = 0U; index < count; index++) {
		zassert_equal(tessera_crypto_key_derivation_output_bytes(
				      &operation, &output[position], pieces[index]),
			      PSA_SUCCESS);
		position += pieces[index];
	}
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
}

/**
 * @brief Generate a key pair: ECDH on X25519 for an ephemeral key, ECDSA on P-256 for a
 * long-term key, local or in a private key slot.
 *
 * @param key Identifier of the private key slot, or PSA_KEY_ID_NULL for a local key.
 * @param ephemeral True for an ephemeral X25519 key.
 *
 * @return The key.
 */
static psa_key_id_t test_generate(psa_key_id_t key, bool ephemeral)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t generated = PSA_KEY_ID_NULL;

	if (key != PSA_KEY_ID_NULL) {
		psa_set_key_id(&attributes, key);
		psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	}
	if (ephemeral) {
		psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
		psa_set_key_bits(&attributes, 255U);
		psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
		psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	} else {
		psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
		psa_set_key_bits(&attributes, 256U);
		psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
		psa_set_key_algorithm(&attributes, TEST_SIGNATURE);
	}
	zassert_equal(tessera_crypto_generate_key(&attributes, &generated), PSA_SUCCESS);

	return generated;
}

/**
 * @brief Import a long-term public key: as a trusted public key of the unit, or as a local key of
 * the peer.
 *
 * @param key Identifier of the trusted public key, or PSA_KEY_ID_NULL for a local key.
 * @param public_key Uncompressed point.
 * @param length Length of the point.
 *
 * @return The key.
 */
static psa_key_id_t test_import_public_key(psa_key_id_t key, const uint8_t *public_key,
					   size_t length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t imported = PSA_KEY_ID_NULL;

	if (key != PSA_KEY_ID_NULL) {
		psa_set_key_id(&attributes, key);
		psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	}
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, TEST_SIGNATURE);
	zassert_equal(tessera_crypto_import_key(&attributes, public_key, length, &imported),
		      PSA_SUCCESS);

	return imported;
}

/**
 * @brief Hash of the exchange: the ephemeral public keys of the unit, then of the peer.
 *
 * @param unit Unit.
 * @param peer Peer.
 * @param[out] hash SHA-256 of the exchange.
 */
static void test_hash_exchange(const struct test_side *unit, const struct test_side *peer,
			       uint8_t *hash)
{
	tessera_crypto_hash_operation_t operation = TESSERA_CRYPTO_HASH_OPERATION_INIT;
	size_t length = 0U;

	zassert_equal(tessera_crypto_hash_setup(&operation, PSA_ALG_SHA_256), PSA_SUCCESS);
	zassert_equal(tessera_crypto_hash_update(&operation, unit->ephemeral_public_key,
						 unit->ephemeral_public_key_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_hash_update(&operation, peer->ephemeral_public_key,
						 peer->ephemeral_public_key_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_hash_finish(&operation, hash, PSA_HASH_LENGTH(PSA_ALG_SHA_256),
						 &length),
		      PSA_SUCCESS);
	zassert_equal(length, PSA_HASH_LENGTH(PSA_ALG_SHA_256));
}

/**
 * @brief Derive the session key of one side: ECDH of its ephemeral key with that of the other
 * side, then HKDF with the hash of the exchange as the salt; the result is an AES-128 key for GCM.
 *
 * @param side Side.
 * @param other Other side.
 * @param exchange_hash Hash of the exchange.
 */
static void test_derive_session_key(struct test_side *side, const struct test_side *other,
				    const uint8_t *exchange_hash)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_ECDH_HKDF), PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(
			      &operation, PSA_KEY_DERIVATION_INPUT_SALT, exchange_hash,
			      PSA_HASH_LENGTH(PSA_ALG_SHA_256)),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_key_agreement(
			      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, side->ephemeral_key,
			      other->ephemeral_public_key, other->ephemeral_public_key_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_input_bytes(
			      &operation, PSA_KEY_DERIVATION_INPUT_INFO, test_session_info,
			      sizeof(test_session_info)),
		      PSA_SUCCESS);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attributes, 128U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	psa_set_key_algorithm(&attributes, PSA_ALG_GCM);
	zassert_equal(tessera_crypto_key_derivation_output_key(&attributes, &operation,
							       &side->session_key),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
}

ZTEST_SUITE(crypto_derivation, NULL, crypto_test_start_module, crypto_test_reset, NULL, NULL);

/** @verifies FR-04, SW-06, SW-09 */
ZTEST(crypto_derivation, test_secret_of_a_slot_derives_as_rfc_5869)
{
	static const size_t rfc_pieces[] = {20U, sizeof(test_okm) - 20U};
	static const size_t longest_pieces[] = {sizeof(test_okm),
						sizeof(test_derived) - sizeof(test_okm)};
	static const size_t local_pieces[] = {sizeof(test_expected)};
	psa_key_id_t local;
	unsigned int commands;

	test_configure_unit();
	zassert_equal(test_import_secret(TEST_SECRET_KEY), TEST_SECRET_KEY);

	/* The output of RFC 5869 in two pieces: two derivations of the secure element. */
	commands = test_commands();
	test_derive(TEST_SECRET_KEY, test_derived, rfc_pieces, ARRAY_SIZE(rfc_pieces));
	zassert_mem_equal(test_derived, test_okm, sizeof(test_okm));
	zassert_equal(test_commands() - commands, ARRAY_SIZE(rfc_pieces));

	/* The longest output, as the local engine derives it from the same secret. */
	local = test_import_secret(PSA_KEY_ID_NULL);
	test_derive(local, test_expected, local_pieces, ARRAY_SIZE(local_pieces));
	(void)tessera_crypto_destroy_key(local);
	test_derive(TEST_SECRET_KEY, test_derived, longest_pieces, ARRAY_SIZE(longest_pieces));
	zassert_mem_equal(test_derived, test_expected, sizeof(test_expected));

	/* Destroyed: no secret to derive from. */
	zassert_equal(tessera_crypto_destroy_key(TEST_SECRET_KEY), PSA_SUCCESS);
	{
		tessera_crypto_key_derivation_operation_t operation =
			TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;

		zassert_equal(tessera_crypto_key_derivation_setup(&operation, TEST_HKDF),
			      PSA_SUCCESS);
		zassert_equal(tessera_crypto_key_derivation_input_key(
				      &operation, PSA_KEY_DERIVATION_INPUT_SECRET, TEST_SECRET_KEY),
			      PSA_ERROR_INVALID_HANDLE);
		zassert_equal(tessera_crypto_key_derivation_abort(&operation), PSA_SUCCESS);
	}
}

/** @verifies FR-04, FR-05, SW-06, SW-09 */
ZTEST(crypto_derivation, test_session_keys_from_ephemeral_ecdh_and_long_term_signatures)
{
	struct test_side unit = {0};
	struct test_side peer = {0};
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	uint8_t exchange_hash[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	uint8_t unit_signature[PSA_SIGNATURE_MAX_SIZE];
	uint8_t peer_signature[PSA_SIGNATURE_MAX_SIZE];
	uint8_t nonce[TEST_NONCE_SIZE] = {0x01};
	uint8_t sealed[sizeof(test_message) + 16U];
	uint8_t opened[sizeof(test_message)];
	size_t unit_signature_length = 0U;
	size_t peer_signature_length = 0U;
	size_t sealed_length = 0U;
	size_t length = 0U;

	/* Enrolment: each side trusts the long-term public key of the other. */
	test_configure_unit();
	unit.long_term_key = test_generate(TEST_UNIT_KEY, false);
	peer.long_term_key = test_generate(PSA_KEY_ID_NULL, false);
	zassert_equal(tessera_crypto_export_public_key(unit.long_term_key, public_key,
						       sizeof(public_key), &length),
		      PSA_SUCCESS);
	peer.other_long_term_key = test_import_public_key(PSA_KEY_ID_NULL, public_key, length);
	zassert_equal(tessera_crypto_export_public_key(peer.long_term_key, public_key,
						       sizeof(public_key), &length),
		      PSA_SUCCESS);
	unit.other_long_term_key = test_import_public_key(TEST_PEER_KEY, public_key, length);
	zassert_equal(unit.other_long_term_key, TEST_PEER_KEY);

	/* Exchange of ephemeral public keys, each side signing the hash of the exchange. */
	unit.ephemeral_key = test_generate(PSA_KEY_ID_NULL, true);
	peer.ephemeral_key = test_generate(PSA_KEY_ID_NULL, true);
	zassert_equal(tessera_crypto_export_public_key(
			      unit.ephemeral_key, unit.ephemeral_public_key,
			      sizeof(unit.ephemeral_public_key), &unit.ephemeral_public_key_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_export_public_key(
			      peer.ephemeral_key, peer.ephemeral_public_key,
			      sizeof(peer.ephemeral_public_key), &peer.ephemeral_public_key_length),
		      PSA_SUCCESS);
	test_hash_exchange(&unit, &peer, exchange_hash);
	zassert_equal(tessera_crypto_sign_hash(unit.long_term_key, TEST_SIGNATURE, exchange_hash,
					       sizeof(exchange_hash), unit_signature,
					       sizeof(unit_signature), &unit_signature_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_sign_hash(peer.long_term_key, TEST_SIGNATURE, exchange_hash,
					       sizeof(exchange_hash), peer_signature,
					       sizeof(peer_signature), &peer_signature_length),
		      PSA_SUCCESS);

	/* Each side checks the other: the unit with the trusted public key of the peer. */
	zassert_equal(tessera_crypto_verify_hash(unit.other_long_term_key, TEST_SIGNATURE,
						 exchange_hash, sizeof(exchange_hash),
						 peer_signature, peer_signature_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_verify_hash(peer.other_long_term_key, TEST_SIGNATURE,
						 exchange_hash, sizeof(exchange_hash),
						 unit_signature, unit_signature_length),
		      PSA_SUCCESS);
	unit_signature[4] ^= 0x01U;
	zassert_equal(tessera_crypto_verify_hash(peer.other_long_term_key, TEST_SIGNATURE,
						 exchange_hash, sizeof(exchange_hash),
						 unit_signature, unit_signature_length),
		      PSA_ERROR_INVALID_SIGNATURE);

	/* The same session key on both sides: what one seals, the other opens. */
	test_derive_session_key(&unit, &peer, exchange_hash);
	test_derive_session_key(&peer, &unit, exchange_hash);
	zassert_equal(tessera_crypto_aead_encrypt(unit.session_key, PSA_ALG_GCM, nonce,
						  sizeof(nonce), NULL, 0U, test_message,
						  sizeof(test_message), sealed, sizeof(sealed),
						  &sealed_length),
		      PSA_SUCCESS);
	zassert_equal(tessera_crypto_aead_decrypt(peer.session_key, PSA_ALG_GCM, nonce,
						  sizeof(nonce), NULL, 0U, sealed, sealed_length,
						  opened, sizeof(opened), &length),
		      PSA_SUCCESS);
	zassert_equal(length, sizeof(test_message));
	zassert_mem_equal(opened, test_message, sizeof(test_message));

	/* The ephemeral keys and the session keys end with the session. */
	zassert_equal(tessera_crypto_destroy_key(unit.ephemeral_key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(peer.ephemeral_key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(unit.session_key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(peer.session_key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(peer.long_term_key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(peer.other_long_term_key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(unit.other_long_term_key), PSA_SUCCESS);
	zassert_equal(tessera_crypto_destroy_key(unit.long_term_key), PSA_SUCCESS);
}
