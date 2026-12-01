/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake of the cryptographic interface of the crypto service, for the unit tests of the token: the
 * data zones in RAM, the PIN key as an HMAC key of the local PSA engine, the random generators of
 * the PSA engine. Each call can be made to fail, and the calls that touch the secure element are
 * logged in order.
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
	/* tessera_crypto_import_key(). */
	FAKE_CRYPTO_CALL_IMPORT,
	/* tessera_crypto_generate_secure_element_random(). */
	FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM,
	/* Number of calls. */
	FAKE_CRYPTO_CALL_COUNT,
};

/* Most calls kept in the log. */
#define FAKE_CRYPTO_LOG_SIZE 32U

/* A call of the log. */
struct fake_crypto_log_entry {
	/* Call. */
	enum fake_crypto_call call;
	/* Offset in the zone of a read or an update. */
	size_t offset;
	/* Length of a read or an update. */
	size_t length;
	/* First byte written by an update. */
	uint8_t first_byte;
};

/* State of the fake. */
struct fake_crypto {
	/* Data zones of the secure element. */
	uint8_t zone_0[TESSERA_CRYPTO_DATA_ZONE_0_SIZE];
	uint8_t zone_1[TESSERA_CRYPTO_DATA_ZONE_1_SIZE];
	/* The unit is paired: the data zones can be read and written. */
	bool paired;
	/* The secure element is configured: its symmetric key slots take keys. */
	bool configured;
	/* Symmetric key slot 2 holds a key. */
	bool pin_key_present;
	/* That key is of another kind than the PIN key. */
	bool pin_key_foreign;
	/* Local PSA key with the material of the PIN key. */
	psa_key_id_t pin_key;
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
};

/* The fake. */
extern struct fake_crypto fake_crypto;

/**
 * @brief Reset the fake: zones of zeros, a paired and configured unit without a PIN key, no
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
