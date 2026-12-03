/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake of the cryptographic interface of the crypto service, for the unit tests of the token: the
 * data zones in RAM; the keys of the symmetric and private key slots as keys of the local PSA
 * engine; local keys, key derivations and random generators on the PSA engine itself. Each call
 * that touches the secure element can be made to fail, and is logged in order.
 */

#ifndef FAKE_CRYPTO_H_
#define FAKE_CRYPTO_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

/* Calls of the fake that touch the secure element. */
enum fake_crypto_call {
	/* tessera_crypto_read_data_zone(). */
	FAKE_CRYPTO_CALL_READ,
	/* tessera_crypto_update_data_zone(). */
	FAKE_CRYPTO_CALL_UPDATE,
	/* tessera_crypto_mac_compute(). */
	FAKE_CRYPTO_CALL_MAC,
	/* tessera_crypto_get_key_attributes(). */
	FAKE_CRYPTO_CALL_ATTRIBUTES,
	/* tessera_crypto_import_key() of a key of the secure element. */
	FAKE_CRYPTO_CALL_IMPORT,
	/* tessera_crypto_generate_secure_element_random(). */
	FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM,
	/* tessera_crypto_generate_key() of a key of the secure element. */
	FAKE_CRYPTO_CALL_GENERATE,
	/* tessera_crypto_destroy_key() of a key of the secure element. */
	FAKE_CRYPTO_CALL_DESTROY,
	/* tessera_crypto_export_public_key() of a key of the secure element. */
	FAKE_CRYPTO_CALL_EXPORT_PUBLIC,
	/* tessera_crypto_aead_encrypt(). */
	FAKE_CRYPTO_CALL_AEAD_ENCRYPT,
	/* tessera_crypto_aead_decrypt(). */
	FAKE_CRYPTO_CALL_AEAD_DECRYPT,
	/* tessera_crypto_sign_hash() with a key of the secure element. */
	FAKE_CRYPTO_CALL_SIGN,
	/* Number of calls. */
	FAKE_CRYPTO_CALL_COUNT,
};

/* Most calls kept in the log. */
#define FAKE_CRYPTO_LOG_SIZE 32U

/* Symmetric key slots of the fake: 0 to 2. */
#define FAKE_CRYPTO_SYMMETRIC_SLOT_COUNT 3U

/* Private key slots of the fake: 0, the device key, which the fake does not hold, to 2. */
#define FAKE_CRYPTO_PRIVATE_SLOT_COUNT 3U

/* A call of the log. */
struct fake_crypto_log_entry {
	/* Call. */
	enum fake_crypto_call call;
	/* Offset in the zone of a read or an update, identifier of the key of the other calls. */
	size_t offset;
	/* Length of a read or an update. */
	size_t length;
	/* First byte written by an update. */
	uint8_t first_byte;
};

/* A key slot of the secure element. */
struct fake_crypto_slot {
	/* The slot holds a key. */
	bool present;
	/* A symmetric key of another kind than those of the token: an HKDF key. */
	bool foreign;
	/* Type of the key. */
	psa_key_type_t type;
	/* Bits of the key. */
	size_t bits;
	/* Algorithm of the key. */
	psa_algorithm_t algorithm;
	/* Local PSA key with the material of the key. */
	psa_key_id_t key;
};

/* State of the fake. */
struct fake_crypto {
	/* Data zones of the secure element. */
	uint8_t zone_0[TESSERA_CRYPTO_DATA_ZONE_0_SIZE];
	uint8_t zone_1[TESSERA_CRYPTO_DATA_ZONE_1_SIZE];
	/* The unit is paired: the data zones and the private key slots can be used. */
	bool paired;
	/* The secure element is configured: its symmetric key slots take keys. */
	bool configured;
	/* Symmetric key slots. */
	struct fake_crypto_slot symmetric[FAKE_CRYPTO_SYMMETRIC_SLOT_COUNT];
	/* Private key slots. */
	struct fake_crypto_slot private_key[FAKE_CRYPTO_PRIVATE_SLOT_COUNT];
	/* Status of the next calls of each kind, PSA_SUCCESS to work. */
	psa_status_t failure[FAKE_CRYPTO_CALL_COUNT];
	/* Calls of each kind that work before failure applies. */
	unsigned int failure_skip[FAKE_CRYPTO_CALL_COUNT];
	/* Number of calls of each kind. */
	unsigned int calls[FAKE_CRYPTO_CALL_COUNT];
	/* Log of the calls, in order. */
	struct fake_crypto_log_entry log[FAKE_CRYPTO_LOG_SIZE];
	/* Number of calls in the log. */
	size_t log_count;
	/* Local keys imported and not destroyed yet: a volatile key left behind shows here. */
	int local_keys;
};

/* The fake. */
extern struct fake_crypto fake_crypto;

/**
 * @brief Reset the fake: zones of zeros, a paired and configured unit with empty key slots, no
 * failure, empty log.
 */
void fake_crypto_reset(void);

/**
 * @brief Make calls of a kind fail.
 *
 * @param call Kind of call.
 * @param status Status of the failing calls, PSA_SUCCESS to stop failing.
 * @param skip Calls that still work first.
 */
void fake_crypto_fail(enum fake_crypto_call call, psa_status_t status, unsigned int skip);

/**
 * @brief Forget the log of the calls.
 */
void fake_crypto_clear_log(void);

#endif /* FAKE_CRYPTO_H_ */
