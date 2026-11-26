/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the CBOR writer of the CTAP responses.
 *
 * CTAP 2.1 (section 8, message encoding) asks for the CTAP2 canonical CBOR encoding: every length
 * definite, every integer and length in its shortest form, and the keys of a map in order, shorter
 * keys first, then by their bytes. zcbor writes maps and arrays of indefinite length unless
 * CONFIG_ZCBOR_CANONICAL is set, which changes every user of zcbor, MCUmgr among them: the
 * responses are written with this writer instead. The caller writes the keys of each map in the
 * canonical order and gives the number of entries of each map and array beforehand.
 *
 * A write that does not fit marks the writer as overflowed and writes nothing more:
 * security_key_cbor_finish() then fails, so the caller checks once at the end.
 */

#ifndef TESSERA_SECURITY_KEY_CBOR_H_
#define TESSERA_SECURITY_KEY_CBOR_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Writer of a CBOR item into a buffer. */
struct security_key_cbor_writer {
	/** Buffer. */
	uint8_t *buffer;
	/** Size of the buffer. */
	size_t size;
	/** Bytes written. */
	size_t length;
	/** A write did not fit. */
	bool overflowed;
};

/**
 * @brief Start writing into a buffer.
 *
 * @param[out] writer Writer.
 * @param buffer Buffer.
 * @param size Size of the buffer.
 */
void security_key_cbor_writer_init(struct security_key_cbor_writer *writer, uint8_t *buffer,
				   size_t size);

/**
 * @brief Write an unsigned integer.
 *
 * @param writer Writer.
 * @param value Value.
 */
void security_key_cbor_put_unsigned(struct security_key_cbor_writer *writer, uint64_t value);

/**
 * @brief Write an integer, unsigned or negative.
 *
 * A negative integer n is written as major type 1 with the argument -1 - n.
 *
 * @param writer Writer.
 * @param value Value.
 */
void security_key_cbor_put_integer(struct security_key_cbor_writer *writer, int64_t value);

/**
 * @brief Write a byte string.
 *
 * @param writer Writer.
 * @param data Bytes. May be NULL if size is 0.
 * @param size Number of bytes.
 */
void security_key_cbor_put_bytes(struct security_key_cbor_writer *writer, const uint8_t *data,
				 size_t size);

/**
 * @brief Write a text string.
 *
 * @param writer Writer.
 * @param text UTF-8 text, not terminated. May be NULL if size is 0.
 * @param size Number of bytes.
 */
void security_key_cbor_put_text(struct security_key_cbor_writer *writer, const char *text,
				size_t size);

/**
 * @brief Write a text string literal.
 *
 * @param writer Writer.
 * @param literal String literal.
 */
#define SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, literal)                                        \
	security_key_cbor_put_text((writer), (literal), sizeof(literal) - 1U)

/**
 * @brief Write a boolean.
 *
 * @param writer Writer.
 * @param value Value.
 */
void security_key_cbor_put_bool(struct security_key_cbor_writer *writer, bool value);

/**
 * @brief Start an array: its items follow.
 *
 * @param writer Writer.
 * @param count Number of items.
 */
void security_key_cbor_start_array(struct security_key_cbor_writer *writer, size_t count);

/**
 * @brief Start a map: its keys and values follow, each key before its value.
 *
 * @param writer Writer.
 * @param count Number of entries: pairs of a key and a value.
 */
void security_key_cbor_start_map(struct security_key_cbor_writer *writer, size_t count);

/**
 * @brief End the writing.
 *
 * @param writer Writer.
 * @param[out] length Bytes written.
 *
 * @retval 0        Success.
 * @retval -ENOMEM  A write did not fit in the buffer.
 */
int security_key_cbor_finish(const struct security_key_cbor_writer *writer, size_t *length);

#endif /* TESSERA_SECURITY_KEY_CBOR_H_ */
