/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the FIDO area of the secure element.
 *
 * The FIDO area holds what the security key keeps: its settings and its PIN, and later its
 * discoverable credentials. It is the start of data zone SECURITY_KEY_STORE_DATA_ZONE of the crypto
 * service, written with the host session. The state below is its first
 * SECURITY_KEY_STORE_STATE_SIZE bytes, read and written whole, in one atomic update.
 *
 * | Offset | Size | Content                                                                    |
 * |--------|------|----------------------------------------------------------------------------|
 * | 0      | 1    | Format version: SECURITY_KEY_STORE_VERSION, or ..._VERSION_NONE when blank |
 * | 1      | 1    | Flags: SECURITY_KEY_STORE_FLAG_ALWAYS_UV                                    |
 * | 2      | 6    | Reserved, 0                                                                |
 * | 8      | 1    | PIN state: SECURITY_KEY_STORE_PIN_UNSET or SECURITY_KEY_STORE_PIN_SET       |
 * | 9      | 1    | Wrong PINs since the last right one, at most SECURITY_KEY_STORE_PIN_ATTEMPTS |
 * | 10     | 16   | PIN hash: the first 16 bytes of SHA-256 of the PIN                         |
 * | 26     | 6    | Reserved, 0                                                                |
 *
 * An area of zeros, as the secure element comes from the factory, is a valid area: no PIN, no
 * flag. The count of wrong PINs, rather than the retries left, keeps zero as the right default.
 *
 * After the state come SECURITY_KEY_STORE_RECORD_COUNT records of SECURITY_KEY_STORE_RECORD_SIZE
 * bytes, one per discoverable credential (security_key_resident.h), each read and written whole,
 * in one atomic update. A record of zeros is free.
 *
 * Errors: -EPERM when the unit is not paired, -ESHUTDOWN when the crypto service is stopped, -EIO
 * when the secure element fails, -EBADMSG when the area holds another format or a damaged state.
 */

#ifndef TESSERA_SECURITY_KEY_STORE_H_
#define TESSERA_SECURITY_KEY_STORE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Data zone of the crypto service that holds the FIDO area. */
#define SECURITY_KEY_STORE_DATA_ZONE 0U

/** Offset of the FIDO area in its data zone. */
#define SECURITY_KEY_STORE_AREA_OFFSET 0U

/** Size of the FIDO area: the state, then room for the discoverable credentials. */
#define SECURITY_KEY_STORE_AREA_SIZE 3072U

/** Size of the state at the start of the area. */
#define SECURITY_KEY_STORE_STATE_SIZE 32U

/** Format version of an area never written: zeros, as the secure element comes from the factory. */
#define SECURITY_KEY_STORE_VERSION_NONE 0U

/** Format version of the area. */
#define SECURITY_KEY_STORE_VERSION 1U

/** Flag: every registration and authentication needs the user verification (alwaysUv). */
#define SECURITY_KEY_STORE_FLAG_ALWAYS_UV 0x01U

/** PIN state: no PIN is set. */
#define SECURITY_KEY_STORE_PIN_UNSET 0U

/** PIN state: a PIN is set. */
#define SECURITY_KEY_STORE_PIN_SET 1U

/** Size of the PIN hash. */
#define SECURITY_KEY_STORE_PIN_HASH_SIZE 16U

/** Size of the record of a discoverable credential. */
#define SECURITY_KEY_STORE_RECORD_SIZE 300U

/** Records of discoverable credentials in the FIDO area. */
#define SECURITY_KEY_STORE_RECORD_COUNT 10U

/** Offset of the first record in the data zone: after the state. */
#define SECURITY_KEY_STORE_RECORDS_OFFSET                                                          \
	(SECURITY_KEY_STORE_AREA_OFFSET + SECURITY_KEY_STORE_STATE_SIZE)

/** Wrong PINs that block the PIN: retries of a PIN just set. */
#define SECURITY_KEY_STORE_PIN_ATTEMPTS 8U

/** The state of the FIDO area. */
struct security_key_store_state {
	/** Every registration and authentication needs the user verification. */
	bool always_uv;
	/** A PIN is set. */
	bool pin_set;
	/** Wrong PINs since the last right one, 0 to SECURITY_KEY_STORE_PIN_ATTEMPTS. */
	uint8_t pin_failures;
	/** PIN hash, meaningful when a PIN is set. */
	uint8_t pin_hash[SECURITY_KEY_STORE_PIN_HASH_SIZE];
};

/**
 * @brief Write the bytes of a state.
 *
 * @param state State.
 * @param[out] bytes Bytes, SECURITY_KEY_STORE_STATE_SIZE.
 */
void security_key_store_encode(const struct security_key_store_state *state, uint8_t *bytes);

/**
 * @brief Read a state from its bytes.
 *
 * @param bytes Bytes, SECURITY_KEY_STORE_STATE_SIZE.
 * @param[out] state State.
 *
 * @retval 0        Read, the defaults for an area never written.
 * @retval -EBADMSG Another format version, unknown flags, an unknown PIN state, more wrong PINs
 *                  than SECURITY_KEY_STORE_PIN_ATTEMPTS, or reserved bytes that are not 0.
 */
int security_key_store_decode(const uint8_t *bytes, struct security_key_store_state *state);

/**
 * @brief Read the state from the secure element.
 *
 * @param[out] state State.
 *
 * @return 0, or an error of the top of this file.
 */
int security_key_store_read(struct security_key_store_state *state);

/**
 * @brief Write the state to the secure element, in one atomic update.
 *
 * @param state State.
 *
 * @return 0, or an error of the top of this file other than -EBADMSG.
 */
int security_key_store_write(const struct security_key_store_state *state);

/**
 * @brief Read a record from the secure element.
 *
 * @param index Index of the record, below SECURITY_KEY_STORE_RECORD_COUNT.
 * @param[out] bytes Bytes, SECURITY_KEY_STORE_RECORD_SIZE.
 *
 * @return 0, or an error of the top of this file other than -EBADMSG.
 */
int security_key_store_read_record(size_t index, uint8_t *bytes);

/**
 * @brief Write a record to the secure element, in one atomic update.
 *
 * @param index Index of the record, below SECURITY_KEY_STORE_RECORD_COUNT.
 * @param bytes Bytes, SECURITY_KEY_STORE_RECORD_SIZE.
 *
 * @return 0, or an error of the top of this file other than -EBADMSG.
 */
int security_key_store_write_record(size_t index, const uint8_t *bytes);

/**
 * @brief Erase the FIDO area: zeros, the records first and the state last.
 *
 * A failure may leave the records erased and the state kept: no credential, the same PIN.
 *
 * @return 0, or an error of the top of this file other than -EBADMSG.
 */
int security_key_store_erase(void);

/**
 * @brief Retries left before the PIN is blocked.
 *
 * @param state State.
 *
 * @return SECURITY_KEY_STORE_PIN_ATTEMPTS minus the wrong PINs.
 */
uint8_t security_key_store_pin_retries(const struct security_key_store_state *state);

#endif /* TESSERA_SECURITY_KEY_STORE_H_ */
