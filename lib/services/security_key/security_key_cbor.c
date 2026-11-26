/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the CBOR writer of the CTAP responses.
 *
 * See security_key_cbor.h.
 *
 * Reference: RFC 8949 (CBOR), section 3 (encoding of the major types) and section 4.2.1 (core
 * deterministic encoding, which the canonical encoding of CTAP 2.1 follows for the lengths).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>

#include "security_key_cbor.h"

/** Major type of an unsigned integer. */
#define SECURITY_KEY_CBOR_MAJOR_UNSIGNED 0U

/** Major type of a negative integer. */
#define SECURITY_KEY_CBOR_MAJOR_NEGATIVE 1U

/** Major type of a byte string. */
#define SECURITY_KEY_CBOR_MAJOR_BYTES 2U

/** Major type of a text string. */
#define SECURITY_KEY_CBOR_MAJOR_TEXT 3U

/** Major type of an array. */
#define SECURITY_KEY_CBOR_MAJOR_ARRAY 4U

/** Major type of a map. */
#define SECURITY_KEY_CBOR_MAJOR_MAP 5U

/** Initial byte of false (major type 7, simple value 20). */
#define SECURITY_KEY_CBOR_FALSE 0xF4U

/** Initial byte of true (major type 7, simple value 21). */
#define SECURITY_KEY_CBOR_TRUE 0xF5U

/** Largest argument held in the initial byte itself. */
#define SECURITY_KEY_CBOR_DIRECT_MAX 23U

/** Additional information of a 1-byte argument. */
#define SECURITY_KEY_CBOR_ARGUMENT_1 24U

/** Additional information of a 2-byte argument. */
#define SECURITY_KEY_CBOR_ARGUMENT_2 25U

/** Additional information of a 4-byte argument. */
#define SECURITY_KEY_CBOR_ARGUMENT_4 26U

/** Additional information of an 8-byte argument. */
#define SECURITY_KEY_CBOR_ARGUMENT_8 27U

/** Longest head: the initial byte and an 8-byte argument. */
#define SECURITY_KEY_CBOR_HEAD_SIZE_MAX 9U

/**
 * @brief Write bytes if they fit, otherwise mark the writer as overflowed.
 *
 * @param writer Writer.
 * @param data Bytes. May be NULL if size is 0.
 * @param size Number of bytes.
 */
static void security_key_cbor_put_raw(struct security_key_cbor_writer *writer, const uint8_t *data,
				      size_t size)
{
	if (writer->overflowed || (size > (writer->size - writer->length))) {
		writer->overflowed = true;
		return;
	}

	if (size != 0U) {
		(void)memcpy(&writer->buffer[writer->length], data, size);
		writer->length += size;
	}
}

/**
 * @brief Write the head of an item: its major type and its argument, in the shortest form.
 *
 * @param writer Writer.
 * @param major Major type.
 * @param argument Argument: the value, or a length or a count.
 */
static void security_key_cbor_put_head(struct security_key_cbor_writer *writer, uint8_t major,
				       uint64_t argument)
{
	uint8_t head[SECURITY_KEY_CBOR_HEAD_SIZE_MAX];
	const uint8_t type = (uint8_t)(major << 5);
	size_t size;

	if (argument <= SECURITY_KEY_CBOR_DIRECT_MAX) {
		head[0] = type | (uint8_t)argument;
		size = 1U;
	} else if (argument <= UINT8_MAX) {
		head[0] = type | SECURITY_KEY_CBOR_ARGUMENT_1;
		head[1] = (uint8_t)argument;
		size = 2U;
	} else if (argument <= UINT16_MAX) {
		head[0] = type | SECURITY_KEY_CBOR_ARGUMENT_2;
		sys_put_be16((uint16_t)argument, &head[1]);
		size = 3U;
	} else if (argument <= UINT32_MAX) {
		head[0] = type | SECURITY_KEY_CBOR_ARGUMENT_4;
		sys_put_be32((uint32_t)argument, &head[1]);
		size = 5U;
	} else {
		head[0] = type | SECURITY_KEY_CBOR_ARGUMENT_8;
		sys_put_be64(argument, &head[1]);
		size = SECURITY_KEY_CBOR_HEAD_SIZE_MAX;
	}

	security_key_cbor_put_raw(writer, head, size);
}

/**
 * @brief Start writing into a buffer.
 *
 * @param[out] writer Writer.
 * @param buffer Buffer.
 * @param size Size of the buffer.
 */
void security_key_cbor_writer_init(struct security_key_cbor_writer *writer, uint8_t *buffer,
				   size_t size)
{
	writer->buffer = buffer;
	writer->size = size;
	writer->length = 0U;
	writer->overflowed = false;
}

/**
 * @brief Write an unsigned integer.
 *
 * @param writer Writer.
 * @param value Value.
 */
void security_key_cbor_put_unsigned(struct security_key_cbor_writer *writer, uint64_t value)
{
	security_key_cbor_put_head(writer, SECURITY_KEY_CBOR_MAJOR_UNSIGNED, value);
}

/**
 * @brief Write an integer, unsigned or negative.
 *
 * A negative integer n is written as major type 1 with the argument -1 - n.
 *
 * @param writer Writer.
 * @param value Value.
 */
void security_key_cbor_put_integer(struct security_key_cbor_writer *writer, int64_t value)
{
	if (value >= 0) {
		security_key_cbor_put_head(writer, SECURITY_KEY_CBOR_MAJOR_UNSIGNED,
					   (uint64_t)value);
	} else {
		security_key_cbor_put_head(writer, SECURITY_KEY_CBOR_MAJOR_NEGATIVE,
					   (uint64_t)(-1 - value));
	}
}

/**
 * @brief Write a byte string.
 *
 * @param writer Writer.
 * @param data Bytes. May be NULL if size is 0.
 * @param size Number of bytes.
 */
void security_key_cbor_put_bytes(struct security_key_cbor_writer *writer, const uint8_t *data,
				 size_t size)
{
	security_key_cbor_put_head(writer, SECURITY_KEY_CBOR_MAJOR_BYTES, size);
	security_key_cbor_put_raw(writer, data, size);
}

/**
 * @brief Write a text string.
 *
 * @param writer Writer.
 * @param text UTF-8 text, not terminated. May be NULL if size is 0.
 * @param size Number of bytes.
 */
void security_key_cbor_put_text(struct security_key_cbor_writer *writer, const char *text,
				size_t size)
{
	security_key_cbor_put_head(writer, SECURITY_KEY_CBOR_MAJOR_TEXT, size);
	security_key_cbor_put_raw(writer, (const uint8_t *)text, size);
}

/**
 * @brief Write a boolean.
 *
 * @param writer Writer.
 * @param value Value.
 */
void security_key_cbor_put_bool(struct security_key_cbor_writer *writer, bool value)
{
	const uint8_t item = value ? SECURITY_KEY_CBOR_TRUE : SECURITY_KEY_CBOR_FALSE;

	security_key_cbor_put_raw(writer, &item, 1U);
}

/**
 * @brief Start an array: its items follow.
 *
 * @param writer Writer.
 * @param count Number of items.
 */
void security_key_cbor_start_array(struct security_key_cbor_writer *writer, size_t count)
{
	security_key_cbor_put_head(writer, SECURITY_KEY_CBOR_MAJOR_ARRAY, count);
}

/**
 * @brief Start a map: its keys and values follow, each key before its value.
 *
 * @param writer Writer.
 * @param count Number of entries: pairs of a key and a value.
 */
void security_key_cbor_start_map(struct security_key_cbor_writer *writer, size_t count)
{
	security_key_cbor_put_head(writer, SECURITY_KEY_CBOR_MAJOR_MAP, count);
}

/**
 * @brief End the writing.
 *
 * @param writer Writer.
 * @param[out] length Bytes written.
 *
 * @retval 0        Success.
 * @retval -ENOMEM  A write did not fit in the buffer.
 */
int security_key_cbor_finish(const struct security_key_cbor_writer *writer, size_t *length)
{
	if (writer->overflowed) {
		return -ENOMEM;
	}

	*length = writer->length;

	return 0;
}
