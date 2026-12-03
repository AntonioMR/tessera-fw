/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service, internal: the OpenPGP area in the secure element and its copy in RAM.
 *
 * The token reads the OpenPGP area (token_area.h) once, at the first need, and keeps a copy in
 * RAM: its PIN records hold salts and HMACs, not PINs. Each update writes the secure element
 * first, then the copy; a failed update drops the copy, which the next need reads again.
 *
 * The cardholder certificates are kept in data zone TOKEN_STORE_CERTIFICATE_ZONE, after the
 * password area: three places of TOKEN_STORE_CERTIFICATE_PLACE_SIZE bytes (AUT, DEC, SIG), each a
 * length, big-endian, then the certificate. They are read from the secure element at each need,
 * not kept in RAM.
 *
 * Errors: -EPERM when the unit is not paired, -ESHUTDOWN when the crypto service is stopped, -EIO
 * when the secure element fails a read, -ENOSPC when it does not store an update, -EBADMSG when
 * the area is not valid.
 */

#ifndef TESSERA_TOKEN_STORE_H_
#define TESSERA_TOKEN_STORE_H_

#include <stddef.h>
#include <stdint.h>

/** Data zone of the crypto service that holds the cardholder certificates. */
#define TOKEN_STORE_CERTIFICATE_ZONE 1U

/** Offset of the first certificate place in its data zone: after the password area. */
#define TOKEN_STORE_CERTIFICATES_OFFSET 576U

/** Longest cardholder certificate. */
#define TOKEN_STORE_CERTIFICATE_SIZE_MAX 768U

/** Number of certificate places: AUT, DEC and SIG, in the order of their occurrences. */
#define TOKEN_STORE_CERTIFICATE_COUNT 3U

/** Size of the length before a certificate. */
#define TOKEN_STORE_CERTIFICATE_LENGTH_SIZE 2U

/** Size of a certificate place: the length, then the certificate. */
#define TOKEN_STORE_CERTIFICATE_PLACE_SIZE                                                         \
	(TOKEN_STORE_CERTIFICATE_LENGTH_SIZE + TOKEN_STORE_CERTIFICATE_SIZE_MAX)

/**
 * @brief Read the area from the secure element if the copy in RAM is not valid.
 *
 * @return 0, or an error of the top of this file other than -ENOSPC.
 */
int token_store_load(void);

/**
 * @brief The copy of the area in RAM.
 *
 * @return TOKEN_AREA_SIZE bytes, valid after token_store_load() returned 0.
 */
const uint8_t *token_store_area(void);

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
int token_store_update(size_t offset, const uint8_t *data, size_t length);

/**
 * @brief Write zeros over bytes of the area, in atomic updates, then in the copy.
 *
 * @param offset Offset of the first byte in the area.
 * @param length Number of bytes, inside the area.
 *
 * @return 0, -EINVAL for bytes outside the area, or an error of the top of this file other than
 *         -EIO and -EBADMSG. After an error, the bytes may be partly erased.
 */
int token_store_erase(size_t offset, size_t length);

/**
 * @brief Drop the copy of the area: the next need reads it again.
 */
void token_store_forget(void);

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
				 size_t *length);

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
int token_store_write_certificate(size_t occurrence, const uint8_t *certificate, size_t length);

/**
 * @brief Erase a cardholder certificate: its length set to 0 first, then zeros over its place.
 *
 * @param occurrence Occurrence: 0 AUT, 1 DEC, 2 SIG.
 *
 * @return 0, -EINVAL for another occurrence, or an error of the top of this file other than -EIO
 *         and -EBADMSG.
 */
int token_store_erase_certificate(size_t occurrence);

#endif /* TESSERA_TOKEN_STORE_H_ */
