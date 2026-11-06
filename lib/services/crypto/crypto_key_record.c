/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Crypto service: record of the key of a private key slot. See crypto_key_record.h.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>

#include <psa/crypto.h>

#include "crypto_key_record.h"

/* First byte of an uncompressed point. */
#define CRYPTO_KEY_RECORD_UNCOMPRESSED_POINT 0x04U

/* Key type of every record: a NIST key pair. */
#define CRYPTO_KEY_RECORD_TYPE PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)

/**
 * @brief Length of the public key of a NIST key pair: an uncompressed point.
 *
 * @param bits Size of the key in bits.
 *
 * @return Length of the public key, or 0 for a size other than 256, 384 or 521 bits.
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
 * @param record Key of the record.
 * @param[out] buffer Record.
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
 * @brief Parse the record of a slot.
 *
 * @param buffer Start of the zone of the slot.
 * @param length Number of bytes of the buffer.
 * @param slot Slot of the zone.
 * @param[out] record Key of the record.
 *
 * @retval 0       A consistent record.
 * @retval -ENOENT No record.
 * @retval -EILSEQ A record that is not consistent.
 */
int crypto_key_record_parse(const uint8_t *buffer, size_t length, uint8_t slot,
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

	if ((record->slot != slot) || (record->type != CRYPTO_KEY_RECORD_TYPE) ||
	    (public_key_length == 0U) || (record->public_key_length != public_key_length) ||
	    (length < (CRYPTO_KEY_RECORD_HEADER_SIZE + public_key_length)) ||
	    (buffer[CRYPTO_KEY_RECORD_HEADER_SIZE] != CRYPTO_KEY_RECORD_UNCOMPRESSED_POINT)) {
		return -EILSEQ;
	}

	memcpy(record->public_key, &buffer[CRYPTO_KEY_RECORD_HEADER_SIZE], public_key_length);

	return 0;
}
