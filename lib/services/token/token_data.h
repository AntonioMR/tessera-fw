/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the data objects (DOs) of the OpenPGP card. Internal header.
 *
 * Reads the DOs of the card from the OpenPGP area (token_area.h) and checks the DOs written to
 * it. GET DATA gives the value of a simple DO, and a constructed DO with its own tag and length
 * (65, 6E, 7A, 7F74, FA). The cardholder certificates (7F21) and the resetting code (D3) are kept
 * elsewhere, and handled by the application.
 *
 * Pure functions on the bytes of the area.
 */

#ifndef TESSERA_TOKEN_DATA_H_
#define TESSERA_TOKEN_DATA_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "token_area.h"

/** Tag of the first private use DO; the others follow, up to 0104. */
#define TOKEN_DATA_TAG_PRIVATE_USE_1 0x0101U

/** Tag of the last private use DO. */
#define TOKEN_DATA_TAG_PRIVATE_USE_4 0x0104U

/** Tag of the AID. */
#define TOKEN_DATA_TAG_AID 0x004FU

/** Tag of the name. */
#define TOKEN_DATA_TAG_NAME 0x005BU

/** Tag of the login data. */
#define TOKEN_DATA_TAG_LOGIN_DATA 0x005EU

/** Tag of the language preferences. */
#define TOKEN_DATA_TAG_LANGUAGE 0x5F2DU

/** Tag of the sex. */
#define TOKEN_DATA_TAG_SEX 0x5F35U

/** Tag of the URL of the public keys. */
#define TOKEN_DATA_TAG_URL 0x5F50U

/** Tag of the historical bytes. */
#define TOKEN_DATA_TAG_HISTORICAL_BYTES 0x5F52U

/** Tag of the cardholder related data. */
#define TOKEN_DATA_TAG_CARDHOLDER 0x0065U

/** Tag of the application related data. */
#define TOKEN_DATA_TAG_APPLICATION 0x006EU

/** Tag of the discretionary data objects, in the application related data. */
#define TOKEN_DATA_TAG_DISCRETIONARY 0x0073U

/** Tag of the security support template. */
#define TOKEN_DATA_TAG_SECURITY_SUPPORT 0x007AU

/** Tag of the signature counter, in the security support template. */
#define TOKEN_DATA_TAG_SIGNATURE_COUNTER 0x0093U

/** Tag of the cardholder certificates. */
#define TOKEN_DATA_TAG_CERTIFICATE 0x7F21U

/** Tag of the general feature management. */
#define TOKEN_DATA_TAG_GENERAL_FEATURES 0x7F74U

/** Tag of the extended capabilities. */
#define TOKEN_DATA_TAG_EXTENDED_CAPABILITIES 0x00C0U

/** Tag of the algorithm attributes of the signature key; C2 and C3 follow. */
#define TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE 0x00C1U

/** Tag of the algorithm attributes of the authentication key. */
#define TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION 0x00C3U

/** Tag of the PW status bytes. */
#define TOKEN_DATA_TAG_PW_STATUS 0x00C4U

/** Tag of the fingerprints of the three keys. */
#define TOKEN_DATA_TAG_FINGERPRINTS 0x00C5U

/** Tag of the fingerprints of the three CA keys. */
#define TOKEN_DATA_TAG_CA_FINGERPRINTS 0x00C6U

/** Tag of the fingerprint of the signature key; C8, C9 and the CA fingerprints CA to CC follow. */
#define TOKEN_DATA_TAG_FINGERPRINT_SIGNATURE 0x00C7U

/** Tag of the fingerprint of the third CA key. */
#define TOKEN_DATA_TAG_CA_FINGERPRINT_3 0x00CCU

/** Tag of the generation times of the three keys. */
#define TOKEN_DATA_TAG_GENERATION_TIMES 0x00CDU

/** Tag of the generation time of the signature key; CF and D0 follow. */
#define TOKEN_DATA_TAG_GENERATION_TIME_SIGNATURE 0x00CEU

/** Tag of the generation time of the authentication key. */
#define TOKEN_DATA_TAG_GENERATION_TIME_AUTHENTICATION 0x00D0U

/** Tag of the user interaction flag of the signature key; D7 and D8 follow. */
#define TOKEN_DATA_TAG_USER_INTERACTION_SIGNATURE 0x00D6U

/** Tag of the user interaction flag of the authentication key. */
#define TOKEN_DATA_TAG_USER_INTERACTION_AUTHENTICATION 0x00D8U

/** Tag of the key information. */
#define TOKEN_DATA_TAG_KEY_INFORMATION 0x00DEU

/** Tag of the algorithm information. */
#define TOKEN_DATA_TAG_ALGORITHM_INFORMATION 0x00FAU

/** Size of the extended capabilities. */
#define TOKEN_DATA_EXTENDED_CAPABILITIES_SIZE 10U

/** Size of the PW status bytes. */
#define TOKEN_DATA_PW_STATUS_SIZE 7U

/** Size of a user interaction flag: the flag and the feature of the button. */
#define TOKEN_DATA_USER_INTERACTION_SIZE 2U

/** Feature of a user interaction flag and of the general feature management: a button. */
#define TOKEN_DATA_FEATURE_BUTTON 0x20U

/** Algorithm ID of ECDH (RFC 6637). */
#define TOKEN_DATA_ALGORITHM_ECDH 0x12U

/** Algorithm ID of ECDSA (RFC 6637). */
#define TOKEN_DATA_ALGORITHM_ECDSA 0x13U

/** Curve of the algorithm attributes of a key. */
enum token_data_curve {
	/** NIST P-256. */
	TOKEN_DATA_CURVE_P256,
	/** NIST P-384. */
	TOKEN_DATA_CURVE_P384,
	/** NIST P-521. */
	TOKEN_DATA_CURVE_P521,
	/** Curve25519, for ECDH only. */
	TOKEN_DATA_CURVE_CURVE25519,
};

/** Who may read or write a DO. */
enum token_data_access {
	/** Anyone. */
	TOKEN_DATA_ACCESS_ALWAYS,
	/** After PW1 for the other commands (82). */
	TOKEN_DATA_ACCESS_USER_PIN,
	/** After PW3. */
	TOKEN_DATA_ACCESS_ADMIN_PIN,
	/** Nobody: a DO of the card, or one that the application writes. */
	TOKEN_DATA_ACCESS_NEVER,
};

/** Bytes that a PUT DATA writes in the area: one atomic update. */
struct token_data_update {
	/** Offset of the bytes in the area. */
	size_t offset;
	/** Number of bytes. */
	size_t length;
	/** The bytes: a whole field. */
	uint8_t bytes[TOKEN_AREA_SPECIAL_FIELD_SIZE];
};

/**
 * @brief Who may read a DO with GET DATA.
 *
 * @param tag Tag of the DO.
 *
 * @return Access, TOKEN_DATA_ACCESS_NEVER for a tag that GET DATA does not read.
 */
enum token_data_access token_data_read_access(uint16_t tag);

/**
 * @brief Who may write a DO with PUT DATA, in the area.
 *
 * @param tag Tag of the DO.
 *
 * @return Access, TOKEN_DATA_ACCESS_NEVER for a DO that PUT DATA does not write in the area:
 *         read only, unknown, or kept elsewhere (7F21, D3, C1 to C3).
 */
enum token_data_access token_data_write_access(uint16_t tag);

/**
 * @brief Read a DO of the area, as GET DATA gives it.
 *
 * @param tag Tag of the DO, readable in the area (token_data_read_access()), not 7F21.
 * @param area Valid area: in the factory state, it holds no data and the factory PIN status.
 * @param aid AID of the card, TOKEN_OPENPGP_AID_SIZE bytes.
 * @param[out] value Value of the DO.
 * @param size Size of the buffer: TOKEN_APDU_DATA_SIZE_MAX holds every DO.
 * @param[out] length Length of the value.
 *
 * @retval 0        Read.
 * @retval -ENOENT  No such DO in the area.
 * @retval -ENOBUFS The buffer is too small.
 */
int token_data_read(uint16_t tag, const uint8_t *area, const uint8_t *aid, uint8_t *value,
		    size_t size, size_t *length);

/**
 * @brief Check a DO written with PUT DATA, and prepare the update of its field in the area.
 *
 * Empty data erase a DO of variable length, and set a fingerprint or a generation time to zeros.
 *
 * @param tag Tag of the DO, writable in the area (token_data_write_access()).
 * @param area Valid area of an operational card.
 * @param data Value. May be NULL if length is 0.
 * @param length Length of the value.
 * @param[out] update The bytes to write, on success.
 *
 * @return TOKEN_APDU_STATUS_SUCCESS; wrong length for a value outside the limits of the DO;
 *         wrong data for a value that the DO does not take; conditions of use not satisfied for
 *         a user interaction flag set permanently; data not found for a tag that PUT DATA does
 *         not write in the area.
 */
uint16_t token_data_prepare_update(uint16_t tag, const uint8_t *area, const uint8_t *data,
				   size_t length, struct token_data_update *update);

/**
 * @brief Check algorithm attributes written with PUT DATA C1, C2 or C3: an entry of the algorithm
 * information for the key, without the import format byte.
 *
 * @param key Index of the key: signature, decryption, authentication.
 * @param attributes Attributes. May be NULL if length is 0.
 * @param length Length of the attributes.
 *
 * @return true if the key takes these attributes.
 */
bool token_data_attributes_are_supported(uint8_t key, const uint8_t *attributes, size_t length);

/**
 * @brief The algorithm attributes of a key: those of the area, or the factory ones.
 *
 * @param area Valid area.
 * @param key Index of the key: signature, decryption, authentication.
 * @param[out] attributes Attributes, TOKEN_AREA_ATTRIBUTES_SIZE_MAX bytes.
 *
 * @return Length of the attributes.
 */
size_t token_data_key_attributes(const uint8_t *area, uint8_t key, uint8_t *attributes);

/**
 * @brief The curve of a key, from its algorithm attributes.
 *
 * @param area Valid area.
 * @param key Index of the key: signature, decryption, authentication.
 *
 * @return Curve. Attributes that no key takes, which a valid area never holds, give P-256.
 */
enum token_data_curve token_data_key_curve(const uint8_t *area, uint8_t key);

#endif /* TESSERA_TOKEN_DATA_H_ */
