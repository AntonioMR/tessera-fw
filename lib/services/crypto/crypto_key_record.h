/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: record of a NIST key kept in a data zone of the secure element.
 *
 * Internal to the service.
 *
 * - Key of a private key slot, at the start of the data zone of the slot: the secure element
 *   answers the public key of a key pair once, when it generates it, so the service keeps it in
 *   the zone of the slot, where it reads it to export it. The record is also what makes the key
 *   exist for the service: a slot without a record has no key, whatever the secure element holds.
 * - Trusted public key, in its entry of the zone of the trusted keys: the key itself.
 *
 * Layout, values most significant byte first:
 *
 * | Offset | Size | Content                                                  |
 * |--------|------|----------------------------------------------------------|
 * | 0      | 1    | Format version, CRYPTO_KEY_RECORD_VERSION: anything else |
 * |        |      | is no record                                             |
 * | 1      | 1    | Slot number, or number of the trusted key entry          |
 * | 2      | 2    | PSA key type                                             |
 * | 4      | 2    | Size of the key in bits                                  |
 * | 6      | 2    | Length of the public key                                 |
 * | 8      | n    | Public key: uncompressed point, 0x04 then X and Y        |
 *
 * A certificate of the key, when one is imported, starts at CRYPTO_KEY_RECORD_CERTIFICATE_OFFSET.
 */

#ifndef TESSERA_CRYPTO_KEY_RECORD_H_
#define TESSERA_CRYPTO_KEY_RECORD_H_

#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

/** Format version of a record. */
#define CRYPTO_KEY_RECORD_VERSION 0x01U

/** Size of the record before the public key. */
#define CRYPTO_KEY_RECORD_HEADER_SIZE 8U

/** Largest public key: an uncompressed NIST P-521 point. */
#define CRYPTO_KEY_RECORD_PUBLIC_KEY_SIZE_MAX 133U

/** Largest record. */
#define CRYPTO_KEY_RECORD_SIZE_MAX                                                                 \
	(CRYPTO_KEY_RECORD_HEADER_SIZE + CRYPTO_KEY_RECORD_PUBLIC_KEY_SIZE_MAX)

/** Offset of the certificate of the key in the zone of the slot. */
#define CRYPTO_KEY_RECORD_CERTIFICATE_OFFSET 256U

/** Key of a record. */
struct crypto_key_record {
	/** Slot number, or number of the trusted key entry. */
	uint8_t slot;
	/** PSA key type: a NIST key pair, or a NIST public key. */
	psa_key_type_t type;
	/** Size of the key in bits. */
	size_t bits;
	/** Public key: uncompressed point. */
	uint8_t public_key[CRYPTO_KEY_RECORD_PUBLIC_KEY_SIZE_MAX];
	/** Length of the public key. */
	size_t public_key_length;
};

/**
 * @brief Length of the public key of a NIST key pair: an uncompressed point.
 *
 * @param bits Size of the key in bits: 256, 384 or 521.
 *
 * @return Length of the public key, or 0 for another size.
 */
size_t crypto_key_record_public_key_length(size_t bits);

/**
 * @brief Encode a record.
 *
 * @param record Key of the record, consistent (see crypto_key_record_parse()).
 * @param[out] buffer Record, at least CRYPTO_KEY_RECORD_SIZE_MAX bytes.
 *
 * @return Length of the record.
 */
size_t crypto_key_record_encode(const struct crypto_key_record *record, uint8_t *buffer);

/**
 * @brief Parse a record.
 *
 * @param buffer Start of the record.
 * @param length Number of bytes of the buffer, at least CRYPTO_KEY_RECORD_HEADER_SIZE.
 * @param slot Slot or entry of the record.
 * @param type PSA key type that the record must hold: a NIST key pair or public key.
 * @param[out] record Key of the record.
 *
 * @retval 0       A consistent record: a key of this type, of 256, 384 or 521 bits, uncompressed
 *                 public key of the matching length, for this slot or entry.
 * @retval -ENOENT No record: the version byte is not CRYPTO_KEY_RECORD_VERSION.
 * @retval -EILSEQ A record that is not consistent.
 */
int crypto_key_record_parse(const uint8_t *buffer, size_t length, uint8_t slot, psa_key_type_t type,
			    struct crypto_key_record *record);

#endif /* TESSERA_CRYPTO_KEY_RECORD_H_ */
