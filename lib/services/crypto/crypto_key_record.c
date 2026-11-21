/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: record of a NIST key in a data zone.
 *
 * See crypto_key_record.h.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>

#include <psa/crypto.h>

#include "crypto_key_record.h"

/** First byte of an uncompressed point. */
#define CRYPTO_KEY_RECORD_UNCOMPRESSED_POINT 0x04U

/**
 * @brief Length of the public key of a NIST key pair: an uncompressed point.
 *
 * @param bits Size of the key in bits: 256, 384 or 521.
 *
 * @return Length of the public key, or 0 for another size.
 */
size_t crypto_key_record_public_key_length(size_t bits)
{
	switch (bits) {
	case 256U:
	case 384U:
	case 521U:
		return 1U + (2U * PSA_BITS_TO_BYTES(bits));
	default:
		return 0;
	}
}

/**
 * @brief Encode a record.
 *
 * @param record Key of the record, consistent (see crypto_key_record_parse()).
 * @param[out] buffer Record, at least CRYPTO_KEY_RECORD_SIZE_MAX bytes.
 *
 * @return Length of the record.
 */
size_t crypto_key_record_encode(const struct crypto_key_record *record, uint8_t *buffer)
{
	buffer[0] = CRYPTO_KEY_RECORD_VERSION;
	buffer[1] = record->slot;
	sys_put_be16(record->type, &buffer[2]);
	sys_put_be16((uint16_t)record->bits, &buffer[4]);
	sys_put_be16((uint16_t)record->public_key_length, &buffer[6]);
	memcpy(&buffer[CRYPTO_KEY_RECORD_HEADER_SIZE], record->public_key,
	       record->public_key_length);

	return CRYPTO_KEY_RECORD_HEADER_SIZE + record->public_key_length;
}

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
			    struct crypto_key_record *record)
{
	size_t public_key_length;

	if ((length < CRYPTO_KEY_RECORD_HEADER_SIZE) || (buffer[0] != CRYPTO_KEY_RECORD_VERSION)) {
		return -ENOENT;
	}

	record->slot = buffer[1];
	record->type = sys_get_be16(&buffer[2]);
	record->bits = sys_get_be16(&buffer[4]);
	record->public_key_length = sys_get_be16(&buffer[6]);
	public_key_length = crypto_key_record_public_key_length(record->bits);

	if ((record->slot != slot) || (record->type != type) || (public_key_length == 0U) ||
	    (record->public_key_length != public_key_length) ||
	    (length < (CRYPTO_KEY_RECORD_HEADER_SIZE + public_key_length)) ||
	    (buffer[CRYPTO_KEY_RECORD_HEADER_SIZE] != CRYPTO_KEY_RECORD_UNCOMPRESSED_POINT)) {
		return -EILSEQ;
	}

	memcpy(record->public_key, &buffer[CRYPTO_KEY_RECORD_HEADER_SIZE], public_key_length);

	return 0;
}
