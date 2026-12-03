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
 * | 208    | 36   | Algorithm attributes of the signature, decryption and authentication keys  |
 * | 244    | 12   | Reserved, 0                                                                |
 * | 256    | 232  | Record of the decryption key: its wrapped private key and its public key   |
 * | 488    | 60   | Fingerprints of the signature, decryption and authentication keys (C7–C9)  |
 * | 548    | 60   | Fingerprints of the CA keys (CA–CC)                                        |
 * | 608    | 12   | Generation times of the keys (CE–D0)                                       |
 * | 620    | 40   | Variable field of the name (5B)                                            |
 * | 660    | 9    | Variable field of the language preferences (5F2D)                          |
 * | 669    | 2    | Variable field of the sex (5F35)                                           |
 * | 671    | 1    | Reserved, 0                                                                |
 * | 672    | 128  | Variable field of the login data (5E)                                      |
 * | 800    | 128  | Variable field of the URL of the public keys (5F50)                        |
 * | 928    | 512  | Variable fields of the private use DOs 0101 to 0104                        |
 *
 * Header:
 *
 * | Offset | Size | Content                                                                    |
 * |--------|------|----------------------------------------------------------------------------|
 * | 0      | 1    | Format version: TOKEN_AREA_VERSION, or ..._VERSION_NONE in the factory state |
 * | 1      | 1    | Life cycle state: operational, terminating or terminated                   |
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
 * Record of the decryption key, meaningful when its key information is not 0, and not read
 * otherwise:
 *
 * | Offset | Size | Content                                                                    |
 * |--------|------|----------------------------------------------------------------------------|
 * | 0      | 1    | Length of the private key: 32, 48 or 66                                    |
 * | 1      | 1    | Length of the public key: 32, 65, 97 or 133                                |
 * | 2      | 12   | Nonce of AES-256-GCM                                                       |
 * | 14     | 66   | Private key encrypted by the wrapping key of the secure element, then zeros |
 * | 80     | 16   | Tag of AES-256-GCM                                                         |
 * | 96     | 133  | Public key, then zeros                                                     |
 * | 229    | 3    | Reserved, 0                                                                |
 *
 * The algorithm attributes of a key are a variable field of TOKEN_AREA_ATTRIBUTES_SIZE_MAX bytes:
 * a length of 0 is the factory attributes. A variable field is a length byte, then the value,
 * then zeros up to the end of the field. Fixed fields (fingerprints, times) are zeros when the
 * DO is empty.
 *
 * An area of zeros, as the secure element comes from the factory, is the card in its factory
 * state: no PIN, no key, empty data objects. The setup writes the header and the three PIN
 * records together, in one atomic update. The count of wrong presentations, rather than the
 * retries left, keeps zero as the right default.
 *
 * The factory reset first sets the life cycle state to terminating, in a header that is otherwise
 * the operational one, and the rest of the area may then be partly erased. Once everything is
 * erased, the header becomes that of a terminated card: the format version and the state, then
 * zeros, with an area of zeros after it. ACTIVATE FILE then erases the header: the factory state.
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

/** Life cycle state: terminated, its erase not finished yet. */
#define TOKEN_AREA_LIFE_CYCLE_TERMINATING 2U

/** Life cycle state: terminated and erased, until ACTIVATE FILE. */
#define TOKEN_AREA_LIFE_CYCLE_TERMINATED 3U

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

/** Offset of the algorithm attributes of the three keys, one variable field each. */
#define TOKEN_AREA_ATTRIBUTES_OFFSET TOKEN_AREA_SETUP_SIZE

/** Longest algorithm attributes: the algorithm and the longest OID, of Curve25519. */
#define TOKEN_AREA_ATTRIBUTES_SIZE_MAX 11U

/** Size of the variable field of the algorithm attributes of a key. */
#define TOKEN_AREA_ATTRIBUTES_FIELD_SIZE (1U + TOKEN_AREA_ATTRIBUTES_SIZE_MAX)

/** Offset of the reserved bytes after the algorithm attributes. */
#define TOKEN_AREA_ATTRIBUTES_RESERVED_OFFSET                                                      \
	(TOKEN_AREA_ATTRIBUTES_OFFSET + (TOKEN_AREA_KEY_COUNT * TOKEN_AREA_ATTRIBUTES_FIELD_SIZE))

/** Offset of the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_KEY_OFFSET 256U

/** Size of the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_KEY_SIZE 232U

/** Offset of the length of the private key in the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_PRIVATE_LENGTH_OFFSET 0U

/** Offset of the length of the public key in the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_PUBLIC_LENGTH_OFFSET 1U

/** Offset of the nonce in the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_NONCE_OFFSET 2U

/** Size of the nonce of AES-256-GCM. */
#define TOKEN_AREA_DECRYPTION_NONCE_SIZE 12U

/** Offset of the encrypted private key in the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET                                                    \
	(TOKEN_AREA_DECRYPTION_NONCE_OFFSET + TOKEN_AREA_DECRYPTION_NONCE_SIZE)

/** Longest private key: NIST P-521. */
#define TOKEN_AREA_PRIVATE_KEY_SIZE_MAX 66U

/** Offset of the tag in the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_TAG_OFFSET                                                           \
	(TOKEN_AREA_DECRYPTION_CIPHERTEXT_OFFSET + TOKEN_AREA_PRIVATE_KEY_SIZE_MAX)

/** Size of the tag of AES-256-GCM. */
#define TOKEN_AREA_DECRYPTION_TAG_SIZE 16U

/** Offset of the public key in the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET                                                        \
	(TOKEN_AREA_DECRYPTION_TAG_OFFSET + TOKEN_AREA_DECRYPTION_TAG_SIZE)

/** Longest public key: 04, X and Y on NIST P-521. */
#define TOKEN_AREA_PUBLIC_KEY_SIZE_MAX 133U

/** Offset of the reserved bytes in the record of the decryption key. */
#define TOKEN_AREA_DECRYPTION_RESERVED_OFFSET                                                      \
	(TOKEN_AREA_DECRYPTION_PUBLIC_OFFSET + TOKEN_AREA_PUBLIC_KEY_SIZE_MAX)

/** Key information: no key. */
#define TOKEN_AREA_KEY_ABSENT 0U

/** Key information: a key generated by the card. */
#define TOKEN_AREA_KEY_GENERATED 1U

/** Key information: a key imported. */
#define TOKEN_AREA_KEY_IMPORTED 2U

/** Offset of the fingerprints of the three keys, 20 bytes each (C7, C8, C9). */
#define TOKEN_AREA_FINGERPRINTS_OFFSET                                                             \
	(TOKEN_AREA_DECRYPTION_KEY_OFFSET + TOKEN_AREA_DECRYPTION_KEY_SIZE)

/** Size of a fingerprint. */
#define TOKEN_AREA_FINGERPRINT_SIZE 20U

/** Offset of the fingerprints of the three CA keys (CA, CB, CC). */
#define TOKEN_AREA_CA_FINGERPRINTS_OFFSET                                                          \
	(TOKEN_AREA_FINGERPRINTS_OFFSET + (TOKEN_AREA_KEY_COUNT * TOKEN_AREA_FINGERPRINT_SIZE))

/** Offset of the generation times of the three keys, 4 bytes each (CE, CF, D0). */
#define TOKEN_AREA_GENERATION_TIMES_OFFSET                                                         \
	(TOKEN_AREA_CA_FINGERPRINTS_OFFSET + (TOKEN_AREA_KEY_COUNT * TOKEN_AREA_FINGERPRINT_SIZE))

/** Size of a generation time. */
#define TOKEN_AREA_GENERATION_TIME_SIZE 4U

/** Offset of the variable field of the name (5B). */
#define TOKEN_AREA_NAME_OFFSET                                                                     \
	(TOKEN_AREA_GENERATION_TIMES_OFFSET +                                                      \
	 (TOKEN_AREA_KEY_COUNT * TOKEN_AREA_GENERATION_TIME_SIZE))

/** Longest name. */
#define TOKEN_AREA_NAME_SIZE_MAX 39U

/** Offset of the variable field of the language preferences (5F2D). */
#define TOKEN_AREA_LANGUAGE_OFFSET (TOKEN_AREA_NAME_OFFSET + 1U + TOKEN_AREA_NAME_SIZE_MAX)

/** Longest language preferences: four languages of two letters. */
#define TOKEN_AREA_LANGUAGE_SIZE_MAX 8U

/** Offset of the variable field of the sex (5F35). */
#define TOKEN_AREA_SEX_OFFSET (TOKEN_AREA_LANGUAGE_OFFSET + 1U + TOKEN_AREA_LANGUAGE_SIZE_MAX)

/** Size of the sex. */
#define TOKEN_AREA_SEX_SIZE_MAX 1U

/** Offset of the reserved byte after the cardholder related data. */
#define TOKEN_AREA_CARDHOLDER_RESERVED_OFFSET (TOKEN_AREA_SEX_OFFSET + 1U + TOKEN_AREA_SEX_SIZE_MAX)

/** Offset of the variable field of the login data (5E). */
#define TOKEN_AREA_LOGIN_DATA_OFFSET 672U

/** Longest login data, URL and private use DO: the special DOs of the extended capabilities. */
#define TOKEN_AREA_SPECIAL_SIZE_MAX 127U

/** Size of the variable field of a special DO. */
#define TOKEN_AREA_SPECIAL_FIELD_SIZE (1U + TOKEN_AREA_SPECIAL_SIZE_MAX)

/** Offset of the variable field of the URL of the public keys (5F50). */
#define TOKEN_AREA_URL_OFFSET (TOKEN_AREA_LOGIN_DATA_OFFSET + TOKEN_AREA_SPECIAL_FIELD_SIZE)

/** Offset of the variable fields of the private use DOs 0101 to 0104. */
#define TOKEN_AREA_PRIVATE_USE_OFFSET (TOKEN_AREA_URL_OFFSET + TOKEN_AREA_SPECIAL_FIELD_SIZE)

/** Number of private use DOs. */
#define TOKEN_AREA_PRIVATE_USE_COUNT 4U

/** Size of the part of the area that the token reads and keeps in RAM. */
#define TOKEN_AREA_SIZE                                                                            \
	(TOKEN_AREA_PRIVATE_USE_OFFSET +                                                           \
	 (TOKEN_AREA_PRIVATE_USE_COUNT * TOKEN_AREA_SPECIAL_FIELD_SIZE))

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
int token_area_check(const uint8_t *area);

/**
 * @brief Check a variable field: a length up to its largest value, then zeros.
 *
 * @param field Field: the length byte, then size_max bytes.
 * @param size_max Largest value.
 *
 * @return true if the field is valid.
 */
bool token_area_variable_field_is_valid(const uint8_t *field, size_t size_max);

/**
 * @brief Whether the card is in its factory state.
 *
 * @param area Valid area.
 *
 * @return true if the area was never written.
 */
bool token_area_is_factory(const uint8_t *area);

/**
 * @brief Whether the card is terminated: by TERMINATE DF, its erase finished or not.
 *
 * @param area Valid area.
 *
 * @return true for a terminating or terminated card.
 */
bool token_area_is_terminated(const uint8_t *area);

/**
 * @brief Whether the erase of a terminated card is not finished: a power loss cut it.
 *
 * @param area Valid area.
 *
 * @return true for a terminating card.
 */
bool token_area_is_terminating(const uint8_t *area);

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

/**
 * @brief Write the header of a terminated card, whose erase is finished: the format version, the
 * terminated state, zeros.
 *
 * @param[out] header Header, TOKEN_AREA_HEADER_SIZE bytes.
 */
void token_area_write_terminated_header(uint8_t *header);

#endif /* TESSERA_TOKEN_AREA_H_ */
