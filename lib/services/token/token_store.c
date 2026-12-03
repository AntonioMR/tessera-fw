/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the OpenPGP area in the secure element and its copy in RAM.
 *
 * See token_store.h. Runs on the queue of the token only.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <tessera/crypto_interface.h>

#include "token_area.h"
#include "token_crypto_error.h"
#include "token_store.h"

/** Longest atomic update of a data zone: one frame of the secure element with the host session. */
#define TOKEN_STORE_ATOMIC_UPDATE_SIZE_MAX 743U

BUILD_ASSERT(TOKEN_AREA_SETUP_SIZE <= TOKEN_STORE_ATOMIC_UPDATE_SIZE_MAX,
	     "The setup writes the header and the PIN records in one atomic update");
BUILD_ASSERT(TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_ZONE_SIZE <= TESSERA_CRYPTO_DATA_ZONE_0_SIZE,
	     "The OpenPGP area fits in its data zone");
BUILD_ASSERT(TOKEN_STORE_CERTIFICATES_OFFSET +
			     (TOKEN_STORE_CERTIFICATE_COUNT * TOKEN_STORE_CERTIFICATE_PLACE_SIZE) <=
		     TESSERA_CRYPTO_DATA_ZONE_1_SIZE,
	     "The certificate places fit in their data zone");
BUILD_ASSERT(TOKEN_STORE_CERTIFICATE_SIZE_MAX <= TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX,
	     "A certificate is read and written in one call");

BUILD_ASSERT(TOKEN_STORE_ATOMIC_UPDATE_SIZE_MAX <= TOKEN_STORE_CERTIFICATE_SIZE_MAX,
	     "The zeros of an erase cover an atomic update of the area");

/** Zeros written by an erase: a certificate, or an atomic update of the area. */
static const uint8_t token_store_zeros[TOKEN_STORE_CERTIFICATE_SIZE_MAX];

/** Copy of the area. */
static uint8_t token_store_copy[TOKEN_AREA_SIZE];

/** The copy holds the area. */
static bool token_store_valid;

/**
 * @brief Read the area from the secure element if the copy in RAM is not valid.
 *
 * @return 0, or an error of the top of this file other than -ENOSPC.
 */
int token_store_load(void)
{
	size_t offset = 0U;
	int result = 0;

	if (token_store_valid) {
		return 0;
	}

	while ((result == 0) && (offset < sizeof(token_store_copy))) {
		const size_t length = MIN(sizeof(token_store_copy) - offset,
					  (size_t)TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX);

		result = token_crypto_error(tessera_crypto_read_data_zone(
			TOKEN_AREA_DATA_ZONE, TOKEN_AREA_ZONE_OFFSET + offset,
			&token_store_copy[offset], length));
		offset += length;
	}

	if (result == 0) {
		result = token_area_check(token_store_copy);
	}

	token_store_valid = (result == 0);

	return result;
}

/**
 * @brief The copy of the area in RAM.
 *
 * @return TOKEN_AREA_SIZE bytes, valid after token_store_load() returned 0.
 */
const uint8_t *token_store_area(void)
{
	return token_store_copy;
}

/**
 * @brief Write bytes of the area, in one atomic update of the secure element, then in the copy.
 *
 * @param offset Offset of the first byte in the area.
 * @param data Bytes.
 * @param length Number of bytes, inside the area, at most one atomic update.
 *
 * @return 0, -EINVAL for bytes outside the area or longer than one atomic update, or an error of
 *         the top of this file other than -EIO and -EBADMSG.
 */
int token_store_update(size_t offset, const uint8_t *data, size_t length)
{
	int result;

	if ((length == 0U) || (length > TOKEN_STORE_ATOMIC_UPDATE_SIZE_MAX) ||
	    (offset > sizeof(token_store_copy)) || (length > (sizeof(token_store_copy) - offset))) {
		return -EINVAL;
	}

	result = token_crypto_error(tessera_crypto_update_data_zone(
		TOKEN_AREA_DATA_ZONE, TOKEN_AREA_ZONE_OFFSET + offset, data, length));
	if (result != 0) {
		/* The secure element may hold the new bytes or the old ones: read them again. */
		token_store_valid = false;
		return (result == -EIO) ? -ENOSPC : result;
	}

	(void)memcpy(&token_store_copy[offset], data, length);

	return 0;
}

/**
 * @brief Write zeros over bytes of the area, in atomic updates, then in the copy.
 *
 * @param offset Offset of the first byte in the area.
 * @param length Number of bytes, inside the area.
 *
 * @return 0, -EINVAL for bytes outside the area, or an error of the top of this file other than
 *         -EIO and -EBADMSG. After an error, the bytes may be partly erased.
 */
int token_store_erase(size_t offset, size_t length)
{
	size_t done = 0U;
	int result = 0;

	if ((offset > sizeof(token_store_copy)) || (length > (sizeof(token_store_copy) - offset))) {
		return -EINVAL;
	}

	while ((result == 0) && (done < length)) {
		const size_t part = MIN(length - done, TOKEN_STORE_ATOMIC_UPDATE_SIZE_MAX);

		result = token_store_update(offset + done, token_store_zeros, part);
		done += part;
	}

	return result;
}

/**
 * @brief Drop the copy of the area: the next need reads it again.
 */
void token_store_forget(void)
{
	token_store_valid = false;
}

/**
 * @brief Offset of a certificate place in its data zone.
 *
 * @param occurrence Occurrence.
 *
 * @return Offset of the length of the certificate.
 */
static size_t token_store_certificate_offset(size_t occurrence)
{
	return TOKEN_STORE_CERTIFICATES_OFFSET + (occurrence * TOKEN_STORE_CERTIFICATE_PLACE_SIZE);
}

/**
 * @brief Write the length of a certificate.
 *
 * @param occurrence Occurrence.
 * @param length Length.
 *
 * @return 0, or an error of the top of token_store.h other than -EIO and -EBADMSG.
 */
static int token_store_write_certificate_length(size_t occurrence, size_t length)
{
	uint8_t bytes[TOKEN_STORE_CERTIFICATE_LENGTH_SIZE];
	int result;

	sys_put_be16((uint16_t)length, bytes);
	result = token_crypto_error(tessera_crypto_update_data_zone(
		TOKEN_STORE_CERTIFICATE_ZONE, token_store_certificate_offset(occurrence), bytes,
		sizeof(bytes)));

	return (result == -EIO) ? -ENOSPC : result;
}

/**
 * @brief Read a cardholder certificate from the secure element.
 *
 * @param occurrence Occurrence: 0 AUT, 1 DEC, 2 SIG.
 * @param[out] certificate Certificate.
 * @param size Size of the buffer: TOKEN_STORE_CERTIFICATE_SIZE_MAX holds every certificate.
 * @param[out] length Length of the certificate, 0 for none.
 *
 * @return 0, -EINVAL for another occurrence, -ENOBUFS for a buffer too small, or an error of the
 *         top of this file other than -ENOSPC: -EBADMSG for a length above
 *         TOKEN_STORE_CERTIFICATE_SIZE_MAX.
 */
int token_store_read_certificate(size_t occurrence, uint8_t *certificate, size_t size,
				 size_t *length)
{
	const size_t offset = token_store_certificate_offset(occurrence);
	uint8_t bytes[TOKEN_STORE_CERTIFICATE_LENGTH_SIZE];
	size_t stored_length;
	int result;

	*length = 0U;

	if (occurrence >= TOKEN_STORE_CERTIFICATE_COUNT) {
		return -EINVAL;
	}

	result = token_crypto_error(tessera_crypto_read_data_zone(TOKEN_STORE_CERTIFICATE_ZONE,
								  offset, bytes, sizeof(bytes)));
	if (result != 0) {
		return result;
	}

	stored_length = sys_get_be16(bytes);
	if (stored_length > TOKEN_STORE_CERTIFICATE_SIZE_MAX) {
		return -EBADMSG;
	}
	if (stored_length > size) {
		return -ENOBUFS;
	}
	if (stored_length == 0U) {
		return 0;
	}

	result = token_crypto_error(tessera_crypto_read_data_zone(
		TOKEN_STORE_CERTIFICATE_ZONE, offset + TOKEN_STORE_CERTIFICATE_LENGTH_SIZE,
		certificate, stored_length));
	if (result == 0) {
		*length = stored_length;
	}

	return result;
}

/**
 * @brief Write a cardholder certificate to the secure element.
 *
 * The length is set to 0 first, then the certificate is written, then its length: after a power
 * loss in between, the place holds no certificate, never a part of one. An empty certificate
 * only sets the length to 0.
 *
 * @param occurrence Occurrence: 0 AUT, 1 DEC, 2 SIG.
 * @param certificate Certificate. May be NULL if length is 0.
 * @param length Length of the certificate, at most TOKEN_STORE_CERTIFICATE_SIZE_MAX.
 *
 * @return 0, -EINVAL for another occurrence or a longer certificate, or an error of the top of
 *         this file other than -EIO and -EBADMSG.
 */
int token_store_write_certificate(size_t occurrence, const uint8_t *certificate, size_t length)
{
	int result;

	if ((occurrence >= TOKEN_STORE_CERTIFICATE_COUNT) ||
	    (length > TOKEN_STORE_CERTIFICATE_SIZE_MAX) ||
	    ((certificate == NULL) && (length != 0U))) {
		return -EINVAL;
	}

	result = token_store_write_certificate_length(occurrence, 0U);
	if ((result != 0) || (length == 0U)) {
		return result;
	}

	result = token_crypto_error(tessera_crypto_update_data_zone(
		TOKEN_STORE_CERTIFICATE_ZONE,
		token_store_certificate_offset(occurrence) + TOKEN_STORE_CERTIFICATE_LENGTH_SIZE,
		certificate, length));
	if (result != 0) {
		return (result == -EIO) ? -ENOSPC : result;
	}

	return token_store_write_certificate_length(occurrence, length);
}

/**
 * @brief Erase a cardholder certificate: its length set to 0 first, then zeros over its place.
 *
 * @param occurrence Occurrence: 0 AUT, 1 DEC, 2 SIG.
 *
 * @return 0, -EINVAL for another occurrence, or an error of the top of this file other than -EIO
 *         and -EBADMSG.
 */
int token_store_erase_certificate(size_t occurrence)
{
	int result;

	if (occurrence >= TOKEN_STORE_CERTIFICATE_COUNT) {
		return -EINVAL;
	}

	result = token_store_write_certificate_length(occurrence, 0U);
	if (result != 0) {
		return result;
	}

	result = token_crypto_error(tessera_crypto_update_data_zone(
		TOKEN_STORE_CERTIFICATE_ZONE,
		token_store_certificate_offset(occurrence) + TOKEN_STORE_CERTIFICATE_LENGTH_SIZE,
		token_store_zeros, sizeof(token_store_zeros)));

	return (result == -EIO) ? -ENOSPC : result;
}
