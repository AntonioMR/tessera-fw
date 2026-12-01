/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: format of the OpenPGP area. Internal header.
 *
 * The OpenPGP area holds what the card keeps: its life cycle state, its PINs and, later, its data
 * objects. It is part of data zone TOKEN_AREA_DATA_ZONE of the crypto service, after the FIDO
 * area of the security key, written with the host session. Its first bytes:
 *
 * | Offset | Size | Content                                                                    |
 * |--------|------|----------------------------------------------------------------------------|
 * | 0      | 16   | Header                                                                     |
 * | 16     | 64   | PIN record of the user PIN (PW1)                                           |
 * | 80     | 64   | PIN record of the resetting code                                           |
 * | 144    | 64   | PIN record of the admin PIN (PW3)                                          |
 *
 * Header:
 *
 * | Offset | Size | Content                                                                    |
 * |--------|------|----------------------------------------------------------------------------|
 * | 0      | 1    | Format version: TOKEN_AREA_VERSION, or ..._VERSION_NONE in the factory state |
 * | 1      | 1    | Life cycle state: TOKEN_AREA_LIFE_CYCLE_OPERATIONAL                          |
 * | 2      | 1    | First byte of the PW status bytes: 00 PW1 for one signature, 01 for several |
 * | 3      | 3    | User interaction flags of the signature, decryption and authentication keys |
 * | 6      | 3    | Signature counter, big-endian                                              |
 * | 9      | 3    | Key information of the signature, decryption and authentication keys       |
 * | 12     | 4    | Reserved, 0                                                                |
 *
 * PIN record:
 *
 * | Offset | Size | Content                                                                    |
 * |--------|------|----------------------------------------------------------------------------|
 * | 0      | 1    | Length of the PIN, 0 when it is not set                                    |
 * | 1      | 1    | Wrong presentations since the last right one, at most TOKEN_AREA_PIN_RETRIES |
 * | 2      | 16   | Random salt                                                                |
 * | 18     | 32   | HMAC-SHA-256 of the salt and the PIN, by the PIN key of the secure element |
 * | 50     | 14   | Reserved, 0                                                                |
 *
 * An area of zeros, as the secure element comes from the factory, is the card in its factory
 * state: no PIN, no key, empty data objects. The setup writes the header and the three PIN
 * records together, in one atomic update. The count of wrong presentations, rather than the
 * retries left, keeps zero as the right default.
 *
 * Pure functions on the bytes of the area.
 */

#ifndef TESSERA_TOKEN_AREA_H_
#define TESSERA_TOKEN_AREA_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/token.h>

/** Data zone of the crypto service that holds the OpenPGP area. */
#define TOKEN_AREA_DATA_ZONE 0U

/** Offset of the OpenPGP area in its data zone: after the FIDO area. */
#define TOKEN_AREA_ZONE_OFFSET 3072U

/** Room of the OpenPGP area in its data zone. */
#define TOKEN_AREA_ZONE_SIZE 2048U

/** Offset of the header in the area. */
#define TOKEN_AREA_HEADER_OFFSET 0U

/** Size of the header. */
#define TOKEN_AREA_HEADER_SIZE 16U

/** Offset of the format version in the header. */
#define TOKEN_AREA_VERSION_OFFSET 0U

/** Offset of the life cycle state in the header. */
#define TOKEN_AREA_LIFE_CYCLE_OFFSET 1U

/** Offset of the first byte of the PW status bytes in the header. */
#define TOKEN_AREA_PW_STATUS_OFFSET 2U

/** Offset of the three user interaction flags in the header. */
#define TOKEN_AREA_USER_INTERACTION_OFFSET 3U

/** Offset of the signature counter in the header. */
#define TOKEN_AREA_SIGNATURE_COUNTER_OFFSET 6U

/** Size of the signature counter. */
#define TOKEN_AREA_SIGNATURE_COUNTER_SIZE 3U

/** Offset of the three key information bytes in the header. */
#define TOKEN_AREA_KEY_INFORMATION_OFFSET 9U

/** Keys of the card: signature, decryption, authentication. */
#define TOKEN_AREA_KEY_COUNT 3U

/** Offset of the reserved bytes of the header. */
#define TOKEN_AREA_HEADER_RESERVED_OFFSET 12U

/** Format version of an area never written: the factory state. */
#define TOKEN_AREA_VERSION_NONE 0U

/** Format version of the area. */
#define TOKEN_AREA_VERSION 1U

/** Life cycle state: operational, with its PINs. */
#define TOKEN_AREA_LIFE_CYCLE_OPERATIONAL 1U

/** Largest first byte of the PW status bytes: PW1 valid for several signatures. */
#define TOKEN_AREA_PW_STATUS_MAX 1U

/** Largest user interaction flag: on until a factory reset. */
#define TOKEN_AREA_USER_INTERACTION_MAX 2U

/** Largest key information: a key imported. */
#define TOKEN_AREA_KEY_INFORMATION_MAX 2U

/** Offset of the first PIN record in the area. */
#define TOKEN_AREA_PIN_RECORDS_OFFSET (TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_HEADER_SIZE)

/** Size of a PIN record. */
#define TOKEN_AREA_PIN_RECORD_SIZE 64U

/**
 * @brief Offset of the record of a PIN in the area.
 *
 * @param pin PIN, enum token_pin.
 */
#define TOKEN_AREA_PIN_RECORD_OFFSET(pin)                                                          \
	(TOKEN_AREA_PIN_RECORDS_OFFSET + ((size_t)(pin) * TOKEN_AREA_PIN_RECORD_SIZE))

/** Offset of the length of the PIN in its record. */
#define TOKEN_AREA_PIN_LENGTH_OFFSET 0U

/** Offset of the count of wrong presentations in a PIN record. */
#define TOKEN_AREA_PIN_FAILURES_OFFSET 1U

/** Offset of the salt in a PIN record. */
#define TOKEN_AREA_PIN_SALT_OFFSET 2U

/** Size of the salt of a PIN. */
#define TOKEN_AREA_PIN_SALT_SIZE 16U

/** Offset of the HMAC in a PIN record. */
#define TOKEN_AREA_PIN_MAC_OFFSET (TOKEN_AREA_PIN_SALT_OFFSET + TOKEN_AREA_PIN_SALT_SIZE)

/** Size of the HMAC of a PIN: HMAC-SHA-256. */
#define TOKEN_AREA_PIN_MAC_SIZE 32U

/** Offset of the reserved bytes of a PIN record. */
#define TOKEN_AREA_PIN_RESERVED_OFFSET (TOKEN_AREA_PIN_MAC_OFFSET + TOKEN_AREA_PIN_MAC_SIZE)

/** Wrong presentations that block a PIN: the retries of a PIN just set. */
#define TOKEN_AREA_PIN_RETRIES 3U

/** Size of the part of the area that the setup writes: the header and the PIN records. */
#define TOKEN_AREA_SETUP_SIZE (TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_COUNT))

/** Size of the part of the area that the token reads and keeps in RAM. */
#define TOKEN_AREA_SIZE TOKEN_AREA_SETUP_SIZE

/**
 * @brief Check the area read from the secure element.
 *
 * @param area Area, TOKEN_AREA_SIZE bytes.
 *
 * @retval 0        A valid area: the factory state, or an operational card.
 * @retval -EBADMSG Another format version, a value out of its range, reserved bytes that are not
 *                  0, or an operational card without its user and admin PINs.
 */
int token_area_check(const uint8_t *area);

/**
 * @brief Whether the card is in its factory state.
 *
 * @param area Valid area.
 *
 * @return true if the area was never written.
 */
bool token_area_is_factory(const uint8_t *area);

/**
 * @brief Length of a PIN.
 *
 * @param area Valid area.
 * @param pin PIN.
 *
 * @return Length, 0 when the PIN is not set.
 */
size_t token_area_pin_length(const uint8_t *area, enum token_pin pin);

/**
 * @brief Retries left of a PIN, as the PW status bytes give them.
 *
 * @param area Valid area.
 * @param pin PIN.
 *
 * @return TOKEN_AREA_PIN_RETRIES minus the wrong presentations; 0 for a PIN that is not set,
 *         which cannot be used.
 */
uint8_t token_area_pin_retries(const uint8_t *area, enum token_pin pin);

/**
 * @brief Check the length of a new PIN against its limits.
 *
 * @param pin PIN.
 * @param length Length of the PIN.
 *
 * @return true if the PIN may have this length. 0 is valid for the resetting code only: no
 *         resetting code.
 */
bool token_area_pin_length_is_valid(enum token_pin pin, size_t length);

/**
 * @brief Write a PIN record: no wrong presentation.
 *
 * @param[out] record Record, TOKEN_AREA_PIN_RECORD_SIZE bytes.
 * @param length Length of the PIN, 0 for a PIN that is not set: the record is then zeros.
 * @param salt Salt, TOKEN_AREA_PIN_SALT_SIZE bytes. Ignored when length is 0.
 * @param mac HMAC, TOKEN_AREA_PIN_MAC_SIZE bytes. Ignored when length is 0.
 */
void token_area_write_pin_record(uint8_t *record, size_t length, const uint8_t *salt,
				 const uint8_t *mac);

/**
 * @brief Write the header of a card that leaves its factory state: operational, PW1 valid for
 * one signature, no user interaction flag, no key.
 *
 * @param[out] header Header, TOKEN_AREA_HEADER_SIZE bytes.
 */
void token_area_write_operational_header(uint8_t *header);

#endif /* TESSERA_TOKEN_AREA_H_ */
