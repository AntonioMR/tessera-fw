/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: format of the OpenPGP area.
 *
 * See token_area.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <tessera/token.h>

#include "token_area.h"

BUILD_ASSERT(TOKEN_AREA_HEADER_RESERVED_OFFSET ==
		     TOKEN_AREA_KEY_INFORMATION_OFFSET + TOKEN_AREA_KEY_COUNT,
	     "The reserved bytes follow the key information");
BUILD_ASSERT(TOKEN_AREA_PIN_RESERVED_OFFSET <= TOKEN_AREA_PIN_RECORD_SIZE,
	     "A PIN record holds its salt and its HMAC");
BUILD_ASSERT(TOKEN_PIN_SIZE_MAX <= UINT8_MAX, "The length of a PIN fits in its byte");
BUILD_ASSERT(TOKEN_AREA_SIZE <= TOKEN_AREA_ZONE_SIZE, "The area fits in its room");
BUILD_ASSERT(TOKEN_AREA_ATTRIBUTES_RESERVED_OFFSET <= TOKEN_AREA_DECRYPTION_KEY_OFFSET,
	     "The algorithm attributes end before the decryption key");
BUILD_ASSERT(TOKEN_AREA_CARDHOLDER_RESERVED_OFFSET < TOKEN_AREA_LOGIN_DATA_OFFSET,
	     "The cardholder related data end before the login data");
BUILD_ASSERT(TOKEN_AREA_DECRYPTION_RESERVED_OFFSET <= TOKEN_AREA_DECRYPTION_KEY_SIZE,
	     "The record of the decryption key holds its keys");
BUILD_ASSERT(TOKEN_AREA_SPECIAL_SIZE_MAX < UINT8_MAX,
	     "The length of a special DO fits in its byte");

/** A variable field of the area, after the header and the PIN records. */
struct token_area_variable_field {
	/** Offset of the field. */
	uint16_t offset;
	/** Largest value. */
	uint8_t size_max;
};

/** The variable fields of the area. */
static const struct token_area_variable_field token_area_variable_fields[] = {
	{TOKEN_AREA_ATTRIBUTES_OFFSET, TOKEN_AREA_ATTRIBUTES_SIZE_MAX},
	{TOKEN_AREA_ATTRIBUTES_OFFSET + TOKEN_AREA_ATTRIBUTES_FIELD_SIZE,
	 TOKEN_AREA_ATTRIBUTES_SIZE_MAX},
	{TOKEN_AREA_ATTRIBUTES_OFFSET + (2U * TOKEN_AREA_ATTRIBUTES_FIELD_SIZE),
	 TOKEN_AREA_ATTRIBUTES_SIZE_MAX},
	{TOKEN_AREA_NAME_OFFSET, TOKEN_AREA_NAME_SIZE_MAX},
	{TOKEN_AREA_LANGUAGE_OFFSET, TOKEN_AREA_LANGUAGE_SIZE_MAX},
	{TOKEN_AREA_SEX_OFFSET, TOKEN_AREA_SEX_SIZE_MAX},
	{TOKEN_AREA_LOGIN_DATA_OFFSET, TOKEN_AREA_SPECIAL_SIZE_MAX},
	{TOKEN_AREA_URL_OFFSET, TOKEN_AREA_SPECIAL_SIZE_MAX},
	{TOKEN_AREA_PRIVATE_USE_OFFSET, TOKEN_AREA_SPECIAL_SIZE_MAX},
	{TOKEN_AREA_PRIVATE_USE_OFFSET + TOKEN_AREA_SPECIAL_FIELD_SIZE,
	 TOKEN_AREA_SPECIAL_SIZE_MAX},
	{TOKEN_AREA_PRIVATE_USE_OFFSET + (2U * TOKEN_AREA_SPECIAL_FIELD_SIZE),
	 TOKEN_AREA_SPECIAL_SIZE_MAX},
	{TOKEN_AREA_PRIVATE_USE_OFFSET + (3U * TOKEN_AREA_SPECIAL_FIELD_SIZE),
	 TOKEN_AREA_SPECIAL_SIZE_MAX},
};

/**
 * @brief Check that bytes are zeros.
 *
 * @param bytes Bytes.
 * @param size Number of bytes.
 *
 * @return true if every byte is 0.
 */
static bool token_area_is_zero(const uint8_t *bytes, size_t size)
{
	uint8_t accumulated = 0U;

	for (size_t index = 0U; index < size; index++) {
		accumulated |= bytes[index];
	}

	return accumulated == 0U;
}

/**
 * @brief Check that each byte of a field is at most a value.
 *
 * @param bytes Field.
 * @param size Size of the field.
 * @param max Largest value of a byte.
 *
 * @return true if no byte is above max.
 */
static bool token_area_bytes_at_most(const uint8_t *bytes, size_t size, uint8_t max)
{
	for (size_t index = 0U; index < size; index++) {
		if (bytes[index] > max) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Check a variable field: a length up to its largest value, then zeros.
 *
 * @param field Field: the length byte, then size_max bytes.
 * @param size_max Largest value.
 *
 * @return true if the field is valid.
 */
bool token_area_variable_field_is_valid(const uint8_t *field, size_t size_max)
{
	const size_t length = field[0];

	return (length <= size_max) && token_area_is_zero(&field[1U + length], size_max - length);
}

/**
 * @brief Check the record of the decryption key.
 *
 * Without a key the record is not read: a key is written before its key information, and
 * withdrawn before it is erased, so that a power loss in between leaves bytes there.
 *
 * @param area Area of an operational card.
 *
 * @return true if the record is valid: any record without a key; with a key, lengths of a curve
 *         of the card and zeros after each value.
 */
static bool token_area_decryption_key_is_valid(const uint8_t *area)
{
	static const uint8_t private_lengths[] = {32U, 48U, TOKEN_AREA_PRIVATE_KEY_SIZE_MAX};
	static const uint8_t public_lengths[] = {32U, 65U, 97U, TOKEN_AREA_PUBLIC_KEY_SIZE_MAX};
	const uint8_t *record = &area[TOKEN_AREA_DECRYPTION_KEY_OFFSET];
	const size_t private_length = record[TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET];
	const size_t public_length = record[TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET];
	bool private_known = false;
	bool public_known = false;

	if (area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET + 1U] ==
	    TOKEN_AREA_KEY_ABSENT) {
		return true;
	}

	for (size_t index = 0U; index < ARRAY_SIZE(private_lengths); index++) {
		private_known = private_known || (private_lengths[index] == private_length);
	}
	for (size_t index = 0U; index < ARRAY_SIZE(public_lengths); index++) {
		public_known = public_known || (public_lengths[index] == public_length);
	}

	return private_known && public_known &&
	       token_area_is_zero(&record[TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET + private_length],
				  TOKEN_AREA_PRIVATE_KEY_SIZE_MAX - private_length) &&
	       token_area_is_zero(&record[TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET + public_length],
				  TOKEN_AREA_PUBLIC_KEY_SIZE_MAX - public_length) &&
	       token_area_is_zero(&record[TOKEN_AREA_DECRYPTION_RESERVED_OFFSET],
				  TOKEN_AREA_DECRYPTION_KEY_SIZE -
					  TOKEN_AREA_DECRYPTION_RESERVED_OFFSET);
}

/**
 * @brief Check the length of a new PIN against its limits.
 *
 * @param pin PIN.
 * @param length Length of the PIN.
 *
 * @return true if the PIN may have this length. 0 is valid for the resetting code only: no
 *         resetting code.
 */
bool token_area_pin_length_is_valid(enum token_pin pin, size_t length)
{
	switch (pin) {
	case TOKEN_PIN_USER:
		return (length >= TOKEN_USER_PIN_SIZE_MIN) && (length <= TOKEN_PIN_SIZE_MAX);
	case TOKEN_PIN_RESETTING_CODE:
		return (length == 0U) || ((length >= TOKEN_RESETTING_CODE_SIZE_MIN) &&
					  (length <= TOKEN_PIN_SIZE_MAX));
	case TOKEN_PIN_ADMIN:
		return (length >= TOKEN_ADMIN_PIN_SIZE_MIN) && (length <= TOKEN_PIN_SIZE_MAX);
	default:
		return false;
	}
}

/**
 * @brief Check a PIN record of an operational card.
 *
 * @param record Record.
 * @param pin PIN of the record.
 *
 * @return true if the record is valid: its length within the limits of the PIN, at most
 *         TOKEN_AREA_PIN_RETRIES wrong presentations, zeros for a PIN that is not set.
 */
static bool token_area_pin_record_is_valid(const uint8_t *record, enum token_pin pin)
{
	const size_t length = record[TOKEN_AREA_PIN_LENGTH_OFFSET];

	if (!token_area_pin_length_is_valid(pin, length) ||
	    !token_area_is_zero(&record[TOKEN_AREA_PIN_RESERVED_OFFSET],
				TOKEN_AREA_PIN_RECORD_SIZE - TOKEN_AREA_PIN_RESERVED_OFFSET)) {
		return false;
	}

	if (length == 0U) {
		return token_area_is_zero(record, TOKEN_AREA_PIN_RECORD_SIZE);
	}

	return record[TOKEN_AREA_PIN_FAILURES_OFFSET] <= TOKEN_AREA_PIN_RETRIES;
}

/**
 * @brief Check the area read from the secure element.
 *
 * @param area Area, TOKEN_AREA_SIZE bytes.
 *
 * @retval 0        A valid area: the factory state, an operational card, or a terminated card.
 * @retval -EBADMSG Another format version or state, a value out of its range, reserved bytes that
 *                  are not 0, an operational card without its user and admin PINs, or a
 *                  terminated card whose erase left bytes that are not 0.
 */
int token_area_check(const uint8_t *area)
{
	const uint8_t *header = &area[TOKEN_AREA_HEADER_OFFSET];

	uint8_t terminated[TOKEN_AREA_HEADER_SIZE];

	if (header[TOKEN_AREA_VERSION_OFFSET] == TOKEN_AREA_VERSION_NONE) {
		return 0;
	}

	/* A terminated card: its header, then zeros. */
	if (header[TOKEN_AREA_LIFE_CYCLE_OFFSET] == TOKEN_AREA_LIFE_CYCLE_TERMINATED) {
		token_area_write_terminated_header(terminated);
		return ((memcmp(header, terminated, sizeof(terminated)) == 0) &&
			token_area_is_zero(&area[TOKEN_AREA_HEADER_SIZE],
					   TOKEN_AREA_SIZE - TOKEN_AREA_HEADER_SIZE))
			       ? 0
			       : -EBADMSG;
	}

	if ((header[TOKEN_AREA_VERSION_OFFSET] != TOKEN_AREA_VERSION) ||
	    ((header[TOKEN_AREA_LIFE_CYCLE_OFFSET] != TOKEN_AREA_LIFE_CYCLE_OPERATIONAL) &&
	     (header[TOKEN_AREA_LIFE_CYCLE_OFFSET] != TOKEN_AREA_LIFE_CYCLE_TERMINATING)) ||
	    (header[TOKEN_AREA_PW_STATUS_OFFSET] > TOKEN_AREA_PW_STATUS_MAX) ||
	    !token_area_bytes_at_most(&header[TOKEN_AREA_USER_INTERACTION_OFFSET],
				      TOKEN_AREA_KEY_COUNT, TOKEN_AREA_USER_INTERACTION_MAX) ||
	    !token_area_bytes_at_most(&header[TOKEN_AREA_KEY_INFORMATION_OFFSET],
				      TOKEN_AREA_KEY_COUNT, TOKEN_AREA_KEY_INFORMATION_MAX) ||
	    !token_area_is_zero(&header[TOKEN_AREA_HEADER_RESERVED_OFFSET],
				TOKEN_AREA_HEADER_SIZE - TOKEN_AREA_HEADER_RESERVED_OFFSET)) {
		return -EBADMSG;
	}

	/* The rest of a terminating card may be partly erased: its erase finishes it. */
	if (header[TOKEN_AREA_LIFE_CYCLE_OFFSET] == TOKEN_AREA_LIFE_CYCLE_TERMINATING) {
		return 0;
	}

	for (size_t pin = 0U; pin < (size_t)TOKEN_PIN_COUNT; pin++) {
		if (!token_area_pin_record_is_valid(&area[TOKEN_AREA_PIN_RECORD_OFFSET(pin)],
						    (enum token_pin)pin)) {
			return -EBADMSG;
		}
	}

	for (size_t index = 0U; index < ARRAY_SIZE(token_area_variable_fields); index++) {
		if (!token_area_variable_field_is_valid(
			    &area[token_area_variable_fields[index].offset],
			    token_area_variable_fields[index].size_max)) {
			return -EBADMSG;
		}
	}

	if (!token_area_decryption_key_is_valid(area)) {
		return -EBADMSG;
	}

	if (!token_area_is_zero(&area[TOKEN_AREA_ATTRIBUTES_RESERVED_OFFSET],
				TOKEN_AREA_DECRYPTION_KEY_OFFSET -
					TOKEN_AREA_ATTRIBUTES_RESERVED_OFFSET) ||
	    !token_area_is_zero(&area[TOKEN_AREA_CARDHOLDER_RESERVED_OFFSET],
				TOKEN_AREA_LOGIN_DATA_OFFSET -
					TOKEN_AREA_CARDHOLDER_RESERVED_OFFSET)) {
		return -EBADMSG;
	}

	return 0;
}

/**
 * @brief Whether the card is in its factory state.
 *
 * @param area Valid area.
 *
 * @return true if the area was never written.
 */
bool token_area_is_factory(const uint8_t *area)
{
	return area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_VERSION_OFFSET] ==
	       TOKEN_AREA_VERSION_NONE;
}

/**
 * @brief Whether the card is terminated: by TERMINATE DF, its erase finished or not.
 *
 * @param area Valid area.
 *
 * @return true for a terminating or terminated card.
 */
bool token_area_is_terminated(const uint8_t *area)
{
	const uint8_t state = area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_LIFE_CYCLE_OFFSET];

	return (state == TOKEN_AREA_LIFE_CYCLE_TERMINATING) ||
	       (state == TOKEN_AREA_LIFE_CYCLE_TERMINATED);
}

/**
 * @brief Whether the erase of a terminated card is not finished: a power loss cut it.
 *
 * @param area Valid area.
 *
 * @return true for a terminating card.
 */
bool token_area_is_terminating(const uint8_t *area)
{
	return area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_LIFE_CYCLE_OFFSET] ==
	       TOKEN_AREA_LIFE_CYCLE_TERMINATING;
}

/**
 * @brief Length of a PIN.
 *
 * @param area Valid area.
 * @param pin PIN.
 *
 * @return Length, 0 when the PIN is not set.
 */
size_t token_area_pin_length(const uint8_t *area, enum token_pin pin)
{
	if (token_area_is_factory(area)) {
		return 0U;
	}

	return area[TOKEN_AREA_PIN_RECORD_OFFSET(pin) + TOKEN_AREA_PIN_LENGTH_OFFSET];
}

/**
 * @brief Retries left of a PIN, as the PW status bytes give them.
 *
 * @param area Valid area.
 * @param pin PIN.
 *
 * @return TOKEN_AREA_PIN_RETRIES minus the wrong presentations; 0 for a PIN that is not set,
 *         which cannot be used.
 */
uint8_t token_area_pin_retries(const uint8_t *area, enum token_pin pin)
{
	if (token_area_pin_length(area, pin) == 0U) {
		return 0U;
	}

	return (uint8_t)(TOKEN_AREA_PIN_RETRIES -
			 area[TOKEN_AREA_PIN_RECORD_OFFSET(pin) + TOKEN_AREA_PIN_FAILURES_OFFSET]);
}

/**
 * @brief Write a PIN record: no wrong presentation.
 *
 * @param[out] record Record, TOKEN_AREA_PIN_RECORD_SIZE bytes.
 * @param length Length of the PIN, 0 for a PIN that is not set: the record is then zeros.
 * @param salt Salt, TOKEN_AREA_PIN_SALT_SIZE bytes. Ignored when length is 0.
 * @param mac HMAC, TOKEN_AREA_PIN_MAC_SIZE bytes. Ignored when length is 0.
 */
void token_area_write_pin_record(uint8_t *record, size_t length, const uint8_t *salt,
				 const uint8_t *mac)
{
	(void)memset(record, 0, TOKEN_AREA_PIN_RECORD_SIZE);

	if (length == 0U) {
		return;
	}

	record[TOKEN_AREA_PIN_LENGTH_OFFSET] = (uint8_t)length;
	(void)memcpy(&record[TOKEN_AREA_PIN_SALT_OFFSET], salt, TOKEN_AREA_PIN_SALT_SIZE);
	(void)memcpy(&record[TOKEN_AREA_PIN_MAC_OFFSET], mac, TOKEN_AREA_PIN_MAC_SIZE);
}

/**
 * @brief Write the header of a card that leaves its factory state: operational, PW1 valid for
 * one signature, no user interaction flag, no key.
 *
 * @param[out] header Header, TOKEN_AREA_HEADER_SIZE bytes.
 */
void token_area_write_operational_header(uint8_t *header)
{
	(void)memset(header, 0, TOKEN_AREA_HEADER_SIZE);
	header[TOKEN_AREA_VERSION_OFFSET] = TOKEN_AREA_VERSION;
	header[TOKEN_AREA_LIFE_CYCLE_OFFSET] = TOKEN_AREA_LIFE_CYCLE_OPERATIONAL;
}

/**
 * @brief Write the header of a terminated card, whose erase is finished: the format version, the
 * terminated state, zeros.
 *
 * @param[out] header Header, TOKEN_AREA_HEADER_SIZE bytes.
 */
void token_area_write_terminated_header(uint8_t *header)
{
	(void)memset(header, 0, TOKEN_AREA_HEADER_SIZE);
	header[TOKEN_AREA_VERSION_OFFSET] = TOKEN_AREA_VERSION;
	header[TOKEN_AREA_LIFE_CYCLE_OFFSET] = TOKEN_AREA_LIFE_CYCLE_TERMINATED;
}
