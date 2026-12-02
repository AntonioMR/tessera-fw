/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the data objects (DOs) of the OpenPGP card.
 *
 * See token_data.h. The DOs are written as BER-TLV: a tag of one or two bytes, then a length of
 * one byte up to 127, or 81 and one byte up to 255. No DO of the card is longer: the application
 * related data (6E), the longest, hold at most 254 bytes.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <tessera/token.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_data.h"
#include "token_openpgp.h"

/** Largest one-byte tag. */
#define TOKEN_DATA_ONE_BYTE_TAG_MAX 0xFFU

/** Largest length written in one byte. */
#define TOKEN_DATA_SHORT_LENGTH_MAX 0x7FU

/** Largest length written after TOKEN_DATA_LENGTH_ONE_BYTE. */
#define TOKEN_DATA_ONE_BYTE_LENGTH_MAX 0xFFU

/** First byte of a length written in the next byte. */
#define TOKEN_DATA_LENGTH_ONE_BYTE 0x81U

/** Tag of the general feature management entry of the user interface. */
#define TOKEN_DATA_TAG_FEATURE_USER_INTERFACE 0x0081U

/** First byte of the PW status bytes: PW1 valid for one signature only. */
#define TOKEN_DATA_PW_STATUS_ONE_SIGNATURE 0x00U

/** Longest PIN in the PW status bytes: bits 1 to 7 the length, bit 8 0 for UTF-8. */
#define TOKEN_DATA_PW_STATUS_SIZE_MAX ((uint8_t)TOKEN_PIN_SIZE_MAX)

/** Size of the PW status bytes that PUT DATA may write with the first one: the lengths too. */
#define TOKEN_DATA_PW_STATUS_WRITE_SIZE_MAX 4U

/** User interaction flag on until a factory reset: PUT DATA does not change it. */
#define TOKEN_DATA_USER_INTERACTION_PERMANENT 0x02U

/** How a DO of the area is kept. */
enum token_data_kind {
	/** A variable field: a length, then the value. */
	TOKEN_DATA_KIND_VARIABLE,
	/** A fixed field: the value, zeros when empty. */
	TOKEN_DATA_KIND_FIXED,
	/** The first byte of the PW status bytes, in the header. */
	TOKEN_DATA_KIND_PW_STATUS,
	/** A user interaction flag, in the header. */
	TOKEN_DATA_KIND_USER_INTERACTION,
};

/** A DO that PUT DATA writes in the area. */
struct token_data_object {
	/** Tag. */
	uint16_t tag;
	/** How it is kept. */
	uint8_t kind;
	/** Offset of its field in the area. */
	uint16_t offset;
	/** Shortest value that is not empty: the size of a fixed field. */
	uint8_t size_min;
	/** Longest value. */
	uint8_t size_max;
	/** Who may read it, enum token_data_access. */
	uint8_t read;
	/** Who may write it, enum token_data_access. */
	uint8_t write;
};

/** The DOs that PUT DATA writes in the area. Not formatted by clang-format: one DO per line. */
/* clang-format off */
static const struct token_data_object token_data_objects[] = {
	{0x0101U, TOKEN_DATA_KIND_VARIABLE, TOKEN_AREA_PRIVATE_USE_OFFSET, 1U,
	 TOKEN_AREA_SPECIAL_SIZE_MAX, TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_USER_PIN},
	{0x0102U, TOKEN_DATA_KIND_VARIABLE,
	 TOKEN_AREA_PRIVATE_USE_OFFSET + TOKEN_AREA_SPECIAL_FIELD_SIZE, 1U,
	 TOKEN_AREA_SPECIAL_SIZE_MAX, TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x0103U, TOKEN_DATA_KIND_VARIABLE,
	 TOKEN_AREA_PRIVATE_USE_OFFSET + (2U * TOKEN_AREA_SPECIAL_FIELD_SIZE), 1U,
	 TOKEN_AREA_SPECIAL_SIZE_MAX, TOKEN_DATA_ACCESS_USER_PIN, TOKEN_DATA_ACCESS_USER_PIN},
	{0x0104U, TOKEN_DATA_KIND_VARIABLE,
	 TOKEN_AREA_PRIVATE_USE_OFFSET + (3U * TOKEN_AREA_SPECIAL_FIELD_SIZE), 1U,
	 TOKEN_AREA_SPECIAL_SIZE_MAX, TOKEN_DATA_ACCESS_ADMIN_PIN, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{TOKEN_DATA_TAG_NAME, TOKEN_DATA_KIND_VARIABLE, TOKEN_AREA_NAME_OFFSET, 1U,
	 TOKEN_AREA_NAME_SIZE_MAX, TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{TOKEN_DATA_TAG_LANGUAGE, TOKEN_DATA_KIND_VARIABLE, TOKEN_AREA_LANGUAGE_OFFSET, 2U,
	 TOKEN_AREA_LANGUAGE_SIZE_MAX, TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{TOKEN_DATA_TAG_SEX, TOKEN_DATA_KIND_VARIABLE, TOKEN_AREA_SEX_OFFSET, 1U,
	 TOKEN_AREA_SEX_SIZE_MAX, TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{TOKEN_DATA_TAG_LOGIN_DATA, TOKEN_DATA_KIND_VARIABLE, TOKEN_AREA_LOGIN_DATA_OFFSET, 1U,
	 TOKEN_AREA_SPECIAL_SIZE_MAX, TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{TOKEN_DATA_TAG_URL, TOKEN_DATA_KIND_VARIABLE, TOKEN_AREA_URL_OFFSET, 1U,
	 TOKEN_AREA_SPECIAL_SIZE_MAX, TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00C7U, TOKEN_DATA_KIND_FIXED, TOKEN_AREA_FINGERPRINTS_OFFSET,
	 TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_DATA_ACCESS_ALWAYS,
	 TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00C8U, TOKEN_DATA_KIND_FIXED,
	 TOKEN_AREA_FINGERPRINTS_OFFSET + TOKEN_AREA_FINGERPRINT_SIZE,
	 TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_DATA_ACCESS_ALWAYS,
	 TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00C9U, TOKEN_DATA_KIND_FIXED,
	 TOKEN_AREA_FINGERPRINTS_OFFSET + (2U * TOKEN_AREA_FINGERPRINT_SIZE),
	 TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_DATA_ACCESS_ALWAYS,
	 TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00CAU, TOKEN_DATA_KIND_FIXED, TOKEN_AREA_CA_FINGERPRINTS_OFFSET,
	 TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_DATA_ACCESS_ALWAYS,
	 TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00CBU, TOKEN_DATA_KIND_FIXED,
	 TOKEN_AREA_CA_FINGERPRINTS_OFFSET + TOKEN_AREA_FINGERPRINT_SIZE,
	 TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_DATA_ACCESS_ALWAYS,
	 TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00CCU, TOKEN_DATA_KIND_FIXED,
	 TOKEN_AREA_CA_FINGERPRINTS_OFFSET + (2U * TOKEN_AREA_FINGERPRINT_SIZE),
	 TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_AREA_FINGERPRINT_SIZE, TOKEN_DATA_ACCESS_ALWAYS,
	 TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00CEU, TOKEN_DATA_KIND_FIXED, TOKEN_AREA_GENERATION_TIMES_OFFSET,
	 TOKEN_AREA_GENERATION_TIME_SIZE, TOKEN_AREA_GENERATION_TIME_SIZE,
	 TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00CFU, TOKEN_DATA_KIND_FIXED,
	 TOKEN_AREA_GENERATION_TIMES_OFFSET + TOKEN_AREA_GENERATION_TIME_SIZE,
	 TOKEN_AREA_GENERATION_TIME_SIZE, TOKEN_AREA_GENERATION_TIME_SIZE,
	 TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00D0U, TOKEN_DATA_KIND_FIXED,
	 TOKEN_AREA_GENERATION_TIMES_OFFSET + (2U * TOKEN_AREA_GENERATION_TIME_SIZE),
	 TOKEN_AREA_GENERATION_TIME_SIZE, TOKEN_AREA_GENERATION_TIME_SIZE,
	 TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{TOKEN_DATA_TAG_PW_STATUS, TOKEN_DATA_KIND_PW_STATUS,
	 TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_PW_STATUS_OFFSET, 1U,
	 TOKEN_DATA_PW_STATUS_WRITE_SIZE_MAX, TOKEN_DATA_ACCESS_ALWAYS,
	 TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00D6U, TOKEN_DATA_KIND_USER_INTERACTION,
	 TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_USER_INTERACTION_OFFSET,
	 TOKEN_DATA_USER_INTERACTION_SIZE, TOKEN_DATA_USER_INTERACTION_SIZE,
	 TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00D7U, TOKEN_DATA_KIND_USER_INTERACTION,
	 TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_USER_INTERACTION_OFFSET + 1U,
	 TOKEN_DATA_USER_INTERACTION_SIZE, TOKEN_DATA_USER_INTERACTION_SIZE,
	 TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
	{0x00D8U, TOKEN_DATA_KIND_USER_INTERACTION,
	 TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_USER_INTERACTION_OFFSET + 2U,
	 TOKEN_DATA_USER_INTERACTION_SIZE, TOKEN_DATA_USER_INTERACTION_SIZE,
	 TOKEN_DATA_ACCESS_ALWAYS, TOKEN_DATA_ACCESS_ADMIN_PIN},
};
/* clang-format on */

/** The DOs that the application builds from the area and the card, read by anyone. */
static const uint16_t token_data_built_tags[] = {
	TOKEN_DATA_TAG_AID,
	TOKEN_DATA_TAG_HISTORICAL_BYTES,
	TOKEN_DATA_TAG_CARDHOLDER,
	TOKEN_DATA_TAG_APPLICATION,
	TOKEN_DATA_TAG_SECURITY_SUPPORT,
	TOKEN_DATA_TAG_CERTIFICATE,
	TOKEN_DATA_TAG_GENERAL_FEATURES,
	TOKEN_DATA_TAG_EXTENDED_CAPABILITIES,
	TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE,
	TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U,
	TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION,
	TOKEN_DATA_TAG_FINGERPRINTS,
	TOKEN_DATA_TAG_CA_FINGERPRINTS,
	TOKEN_DATA_TAG_GENERATION_TIMES,
	TOKEN_DATA_TAG_KEY_INFORMATION,
	TOKEN_DATA_TAG_ALGORITHM_INFORMATION,
};

/**
 * Extended capabilities: GET CHALLENGE of up to 255 bytes, key import, PW status changeable,
 * private use DOs, algorithm attributes changeable; no secure messaging, AES or KDF-DO.
 * Cardholder certificates of up to 768 bytes, special DOs of up to 127 bytes. No PIN block
 * format 2, no MANAGE SECURITY ENVIRONMENT.
 */
static const uint8_t token_data_extended_capabilities[TOKEN_DATA_EXTENDED_CAPABILITIES_SIZE] = {
	0x7C, 0x00, 0x00, 0xFF, 0x03, 0x00, 0x00, 0x7F, 0x00, 0x00};

/** Algorithm attributes: ECDSA on NIST P-256. */
static const uint8_t token_data_ecdsa_p256[] = {
	TOKEN_DATA_ALGORITHM_ECDSA, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};

/** Algorithm attributes: ECDSA on NIST P-384. */
static const uint8_t token_data_ecdsa_p384[] = {
	TOKEN_DATA_ALGORITHM_ECDSA, 0x2B, 0x81, 0x04, 0x00, 0x22};

/** Algorithm attributes: ECDSA on NIST P-521. */
static const uint8_t token_data_ecdsa_p521[] = {
	TOKEN_DATA_ALGORITHM_ECDSA, 0x2B, 0x81, 0x04, 0x00, 0x23};

/** Algorithm attributes: ECDH on NIST P-256. */
static const uint8_t token_data_ecdh_p256[] = {
	TOKEN_DATA_ALGORITHM_ECDH, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};

/** Algorithm attributes: ECDH on NIST P-384. */
static const uint8_t token_data_ecdh_p384[] = {
	TOKEN_DATA_ALGORITHM_ECDH, 0x2B, 0x81, 0x04, 0x00, 0x22};

/** Algorithm attributes: ECDH on NIST P-521. */
static const uint8_t token_data_ecdh_p521[] = {
	TOKEN_DATA_ALGORITHM_ECDH, 0x2B, 0x81, 0x04, 0x00, 0x23};

/** Algorithm attributes: ECDH on Curve25519. */
static const uint8_t token_data_ecdh_curve25519[] = {
	TOKEN_DATA_ALGORITHM_ECDH, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01};

BUILD_ASSERT(sizeof(token_data_ecdh_curve25519) == TOKEN_AREA_ATTRIBUTES_SIZE_MAX,
	     "The longest algorithm attributes fit in their field");

/** Algorithm attributes that a key takes. */
struct token_data_attributes {
	/** Index of the key: signature, decryption, authentication. */
	uint8_t key;
	/** Curve, enum token_data_curve. */
	uint8_t curve;
	/** The attributes. */
	const uint8_t *bytes;
	/** Length of the attributes. */
	uint8_t length;
};

/**
 * The attributes of the algorithm information, in its order. The first of each key is its factory
 * attributes.
 */
static const struct token_data_attributes token_data_supported_attributes[] = {
	{0U, TOKEN_DATA_CURVE_P256, token_data_ecdsa_p256, sizeof(token_data_ecdsa_p256)},
	{0U, TOKEN_DATA_CURVE_P384, token_data_ecdsa_p384, sizeof(token_data_ecdsa_p384)},
	{0U, TOKEN_DATA_CURVE_P521, token_data_ecdsa_p521, sizeof(token_data_ecdsa_p521)},
	{1U, TOKEN_DATA_CURVE_P256, token_data_ecdh_p256, sizeof(token_data_ecdh_p256)},
	{1U, TOKEN_DATA_CURVE_P384, token_data_ecdh_p384, sizeof(token_data_ecdh_p384)},
	{1U, TOKEN_DATA_CURVE_P521, token_data_ecdh_p521, sizeof(token_data_ecdh_p521)},
	{1U, TOKEN_DATA_CURVE_CURVE25519, token_data_ecdh_curve25519,
	 sizeof(token_data_ecdh_curve25519)},
	{2U, TOKEN_DATA_CURVE_P256, token_data_ecdsa_p256, sizeof(token_data_ecdsa_p256)},
	{2U, TOKEN_DATA_CURVE_P384, token_data_ecdsa_p384, sizeof(token_data_ecdsa_p384)},
	{2U, TOKEN_DATA_CURVE_P521, token_data_ecdsa_p521, sizeof(token_data_ecdsa_p521)},
};

/** Output of the DOs: counts the bytes, and writes them when it has a buffer. */
struct token_data_writer {
	/** Buffer, NULL to count only. */
	uint8_t *out;
	/** Size of the buffer. */
	size_t size;
	/** Bytes counted. */
	size_t length;
	/** A byte did not fit in the buffer. */
	bool overflow;
};

/** What the DOs are read from. */
struct token_data_source {
	/** Valid area. */
	const uint8_t *area;
	/** AID of the card. */
	const uint8_t *aid;
};

/** Writer of the value of a constructed DO: its child DOs. */
typedef void (*token_data_content_t)(struct token_data_writer *writer,
				     const struct token_data_source *source);

/**
 * @brief Find a DO that PUT DATA writes in the area.
 *
 * @param tag Tag.
 *
 * @return The DO, NULL for another tag.
 */
static const struct token_data_object *token_data_find(uint16_t tag)
{
	for (size_t index = 0U; index < ARRAY_SIZE(token_data_objects); index++) {
		if (token_data_objects[index].tag == tag) {
			return &token_data_objects[index];
		}
	}

	return NULL;
}

/**
 * @brief Write bytes.
 *
 * @param writer Output.
 * @param bytes Bytes. May be NULL if count is 0.
 * @param count Number of bytes.
 */
static void token_data_put(struct token_data_writer *writer, const uint8_t *bytes, size_t count)
{
	if ((writer->out != NULL) && (count != 0U)) {
		if (count > (writer->size - MIN(writer->length, writer->size))) {
			writer->overflow = true;
		} else {
			(void)memcpy(&writer->out[writer->length], bytes, count);
		}
	}

	writer->length += count;
}

/**
 * @brief Write one byte.
 *
 * @param writer Output.
 * @param byte Byte.
 */
static void token_data_put_byte(struct token_data_writer *writer, uint8_t byte)
{
	token_data_put(writer, &byte, 1U);
}

/**
 * @brief Write the tag and the length of a DO.
 *
 * @param writer Output.
 * @param tag Tag, one or two bytes.
 * @param length Length of the value.
 */
static void token_data_put_header(struct token_data_writer *writer, uint16_t tag, size_t length)
{
	if (tag > TOKEN_DATA_ONE_BYTE_TAG_MAX) {
		token_data_put_byte(writer, (uint8_t)(tag >> 8));
	}
	token_data_put_byte(writer, (uint8_t)tag);

	__ASSERT_NO_MSG(length <= TOKEN_DATA_ONE_BYTE_LENGTH_MAX);

	if (length > TOKEN_DATA_SHORT_LENGTH_MAX) {
		token_data_put_byte(writer, TOKEN_DATA_LENGTH_ONE_BYTE);
	}
	token_data_put_byte(writer, (uint8_t)length);
}

/**
 * @brief Write a constructed DO: its tag, its length, then its child DOs.
 *
 * @param writer Output.
 * @param tag Tag.
 * @param content Writer of the child DOs.
 * @param source What the DOs are read from.
 */
static void token_data_put_constructed(struct token_data_writer *writer, uint16_t tag,
				       token_data_content_t content,
				       const struct token_data_source *source)
{
	struct token_data_writer counter = {0};

	content(&counter, source);
	token_data_put_header(writer, tag, counter.length);
	content(writer, source);
}

/**
 * @brief Find the supported attributes of a key that match some attributes.
 *
 * @param key Index of the key.
 * @param attributes Attributes. May be NULL if length is 0.
 * @param length Length of the attributes.
 *
 * @return The entry of the algorithm information, NULL for attributes that the key does not take.
 */
static const struct token_data_attributes *
token_data_find_attributes(uint8_t key, const uint8_t *attributes, size_t length)
{
	for (size_t index = 0U; index < ARRAY_SIZE(token_data_supported_attributes); index++) {
		const struct token_data_attributes *entry = &token_data_supported_attributes[index];

		if ((entry->key == key) && (entry->length == length) &&
		    (memcmp(entry->bytes, attributes, length) == 0)) {
			return entry;
		}
	}

	return NULL;
}

/**
 * @brief The factory attributes of a key: its first entry of the algorithm information.
 *
 * @param key Index of the key.
 *
 * @return The entry.
 */
static const struct token_data_attributes *token_data_factory_attributes(uint8_t key)
{
	size_t index = 0U;

	while (token_data_supported_attributes[index].key != key) {
		index++;
	}

	return &token_data_supported_attributes[index];
}

/**
 * @brief Write the algorithm attributes of a key: those of the area, or the factory ones.
 *
 * @param writer Output.
 * @param area Valid area.
 * @param key Index of the key: signature, decryption, authentication.
 */
static void token_data_put_attributes(struct token_data_writer *writer, const uint8_t *area,
				      uint8_t key)
{
	uint8_t attributes[TOKEN_AREA_ATTRIBUTES_SIZE_MAX];
	const size_t length = token_data_key_attributes(area, key, attributes);

	token_data_put(writer, attributes, length);
}

/**
 * @brief Write the PW status bytes.
 *
 * The card in its factory state shows 3 retries for PW1 and PW3, and none for the resetting code,
 * which is not set.
 *
 * @param writer Output.
 * @param area Valid area.
 */
static void token_data_put_pw_status(struct token_data_writer *writer, const uint8_t *area)
{
	const bool factory = token_area_is_factory(area);

	token_data_put_byte(writer,
			    factory ? TOKEN_DATA_PW_STATUS_ONE_SIGNATURE
				    : area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_PW_STATUS_OFFSET]);
	for (size_t pin = 0U; pin < (size_t)TOKEN_PIN_COUNT; pin++) {
		token_data_put_byte(writer, TOKEN_DATA_PW_STATUS_SIZE_MAX);
	}
	token_data_put_byte(writer, factory ? (uint8_t)TOKEN_AREA_PIN_RETRIES
					    : token_area_pin_retries(area, TOKEN_PIN_USER));
	token_data_put_byte(writer,
			    factory ? 0U : token_area_pin_retries(area, TOKEN_PIN_RESETTING_CODE));
	token_data_put_byte(writer, factory ? (uint8_t)TOKEN_AREA_PIN_RETRIES
					    : token_area_pin_retries(area, TOKEN_PIN_ADMIN));
}

/**
 * @brief Write the key information: each key reference, then its status.
 *
 * @param writer Output.
 * @param area Valid area.
 */
static void token_data_put_key_information(struct token_data_writer *writer, const uint8_t *area)
{
	for (uint8_t key = 0U; key < TOKEN_AREA_KEY_COUNT; key++) {
		token_data_put_byte(writer, (uint8_t)(key + 1U));
		token_data_put_byte(
			writer,
			area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET + key]);
	}
}

/**
 * @brief Write the value of a DO of the table.
 *
 * @param writer Output.
 * @param object The DO.
 * @param area Valid area.
 */
static void token_data_put_stored(struct token_data_writer *writer,
				  const struct token_data_object *object, const uint8_t *area)
{
	const uint8_t *field = &area[object->offset];

	switch (object->kind) {
	case TOKEN_DATA_KIND_VARIABLE:
		token_data_put(writer, &field[1], field[0]);
		break;
	case TOKEN_DATA_KIND_FIXED:
		token_data_put(writer, field, object->size_max);
		break;
	case TOKEN_DATA_KIND_PW_STATUS:
		token_data_put_pw_status(writer, area);
		break;
	default:
		token_data_put_byte(writer, field[0]);
		token_data_put_byte(writer, TOKEN_DATA_FEATURE_BUTTON);
		break;
	}
}

/**
 * @brief Write the value of a simple DO: without its tag and length.
 *
 * @param writer Output.
 * @param tag Tag.
 * @param source What the DOs are read from.
 *
 * @return true if the tag is a simple DO that the area or the card gives.
 */
static bool token_data_put_simple_value(struct token_data_writer *writer, uint16_t tag,
					const struct token_data_source *source)
{
	const struct token_data_object *object = token_data_find(tag);

	if (object != NULL) {
		token_data_put_stored(writer, object, source->area);
		return true;
	}

	switch (tag) {
	case TOKEN_DATA_TAG_AID:
		token_data_put(writer, source->aid, TOKEN_OPENPGP_AID_SIZE);
		break;
	case TOKEN_DATA_TAG_HISTORICAL_BYTES:
		token_data_put(writer, token_apdu_historical_bytes(),
			       TOKEN_APDU_HISTORICAL_BYTES_SIZE);
		break;
	case TOKEN_DATA_TAG_EXTENDED_CAPABILITIES:
		token_data_put(writer, token_data_extended_capabilities,
			       sizeof(token_data_extended_capabilities));
		break;
	case TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE:
	case TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U:
	case TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION:
		token_data_put_attributes(writer, source->area,
					  (uint8_t)(tag - TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE));
		break;
	case TOKEN_DATA_TAG_FINGERPRINTS:
		token_data_put(writer, &source->area[TOKEN_AREA_FINGERPRINTS_OFFSET],
			       TOKEN_AREA_KEY_COUNT * TOKEN_AREA_FINGERPRINT_SIZE);
		break;
	case TOKEN_DATA_TAG_CA_FINGERPRINTS:
		token_data_put(writer, &source->area[TOKEN_AREA_CA_FINGERPRINTS_OFFSET],
			       TOKEN_AREA_KEY_COUNT * TOKEN_AREA_FINGERPRINT_SIZE);
		break;
	case TOKEN_DATA_TAG_GENERATION_TIMES:
		token_data_put(writer, &source->area[TOKEN_AREA_GENERATION_TIMES_OFFSET],
			       TOKEN_AREA_KEY_COUNT * TOKEN_AREA_GENERATION_TIME_SIZE);
		break;
	case TOKEN_DATA_TAG_KEY_INFORMATION:
		token_data_put_key_information(writer, source->area);
		break;
	default:
		return false;
	}

	return true;
}

/**
 * @brief Write a simple DO with its tag and length.
 *
 * @param writer Output.
 * @param tag Tag of a simple DO.
 * @param source What the DOs are read from.
 */
static void token_data_put_simple(struct token_data_writer *writer, uint16_t tag,
				  const struct token_data_source *source)
{
	struct token_data_writer counter = {0};

	(void)token_data_put_simple_value(&counter, tag, source);
	token_data_put_header(writer, tag, counter.length);
	(void)token_data_put_simple_value(writer, tag, source);
}

/**
 * @brief Child DOs of the cardholder related data (65): name, language preferences, sex.
 *
 * @param writer Output.
 * @param source What the DOs are read from.
 */
static void token_data_put_cardholder(struct token_data_writer *writer,
				      const struct token_data_source *source)
{
	token_data_put_simple(writer, TOKEN_DATA_TAG_NAME, source);
	token_data_put_simple(writer, TOKEN_DATA_TAG_LANGUAGE, source);
	token_data_put_simple(writer, TOKEN_DATA_TAG_SEX, source);
}

/**
 * @brief Child DO of the general feature management (7F74): the user interface, a button.
 *
 * @param writer Output.
 * @param source Unused.
 */
static void token_data_put_general_features(struct token_data_writer *writer,
					    const struct token_data_source *source)
{
	ARG_UNUSED(source);

	token_data_put_header(writer, TOKEN_DATA_TAG_FEATURE_USER_INTERFACE, 1U);
	token_data_put_byte(writer, TOKEN_DATA_FEATURE_BUTTON);
}

/**
 * @brief Child DO of the security support template (7A): the signature counter.
 *
 * @param writer Output.
 * @param source What the DOs are read from.
 */
static void token_data_put_security_support(struct token_data_writer *writer,
					    const struct token_data_source *source)
{
	token_data_put_header(writer, TOKEN_DATA_TAG_SIGNATURE_COUNTER,
			      TOKEN_AREA_SIGNATURE_COUNTER_SIZE);
	token_data_put(
		writer,
		&source->area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_SIGNATURE_COUNTER_OFFSET],
		TOKEN_AREA_SIGNATURE_COUNTER_SIZE);
}

/**
 * @brief Child DOs of the discretionary data objects (73), in the application related data.
 *
 * @param writer Output.
 * @param source What the DOs are read from.
 */
static void token_data_put_discretionary(struct token_data_writer *writer,
					 const struct token_data_source *source)
{
	static const uint16_t tags[] = {
		TOKEN_DATA_TAG_EXTENDED_CAPABILITIES,
		TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE,
		TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + 1U,
		TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION,
		TOKEN_DATA_TAG_PW_STATUS,
		TOKEN_DATA_TAG_FINGERPRINTS,
		TOKEN_DATA_TAG_CA_FINGERPRINTS,
		TOKEN_DATA_TAG_GENERATION_TIMES,
		TOKEN_DATA_TAG_KEY_INFORMATION,
		TOKEN_DATA_TAG_USER_INTERACTION_SIGNATURE,
		TOKEN_DATA_TAG_USER_INTERACTION_SIGNATURE + 1U,
		TOKEN_DATA_TAG_USER_INTERACTION_AUTHENTICATION,
	};

	for (size_t index = 0U; index < ARRAY_SIZE(tags); index++) {
		token_data_put_simple(writer, tags[index], source);
	}
}

/**
 * @brief Child DOs of the application related data (6E).
 *
 * @param writer Output.
 * @param source What the DOs are read from.
 */
static void token_data_put_application(struct token_data_writer *writer,
				       const struct token_data_source *source)
{
	token_data_put_simple(writer, TOKEN_DATA_TAG_AID, source);
	token_data_put_simple(writer, TOKEN_DATA_TAG_HISTORICAL_BYTES, source);
	token_data_put_constructed(writer, TOKEN_DATA_TAG_GENERAL_FEATURES,
				   token_data_put_general_features, source);
	token_data_put_constructed(writer, TOKEN_DATA_TAG_DISCRETIONARY,
				   token_data_put_discretionary, source);
}

/**
 * @brief Child DOs of the algorithm information (FA): the attributes that each key takes.
 *
 * @param writer Output.
 * @param source Unused.
 */
static void token_data_put_algorithm_information(struct token_data_writer *writer,
						 const struct token_data_source *source)
{
	ARG_UNUSED(source);

	for (size_t index = 0U; index < ARRAY_SIZE(token_data_supported_attributes); index++) {
		const struct token_data_attributes *attributes =
			&token_data_supported_attributes[index];

		token_data_put_header(
			writer, (uint16_t)(TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE + attributes->key),
			attributes->length);
		token_data_put(writer, attributes->bytes, attributes->length);
	}
}

/**
 * @brief Who may read a DO with GET DATA.
 *
 * @param tag Tag of the DO.
 *
 * @return Access, TOKEN_DATA_ACCESS_NEVER for a tag that GET DATA does not read.
 */
enum token_data_access token_data_read_access(uint16_t tag)
{
	const struct token_data_object *object = token_data_find(tag);

	if (object != NULL) {
		return (enum token_data_access)object->read;
	}

	for (size_t index = 0U; index < ARRAY_SIZE(token_data_built_tags); index++) {
		if (token_data_built_tags[index] == tag) {
			return TOKEN_DATA_ACCESS_ALWAYS;
		}
	}

	return TOKEN_DATA_ACCESS_NEVER;
}

/**
 * @brief Who may write a DO with PUT DATA, in the area.
 *
 * @param tag Tag of the DO.
 *
 * @return Access, TOKEN_DATA_ACCESS_NEVER for a DO that PUT DATA does not write in the area:
 *         read only, unknown, or kept elsewhere (7F21, D3, C1 to C3).
 */
enum token_data_access token_data_write_access(uint16_t tag)
{
	const struct token_data_object *object = token_data_find(tag);

	return (object != NULL) ? (enum token_data_access)object->write : TOKEN_DATA_ACCESS_NEVER;
}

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
		    size_t size, size_t *length)
{
	const struct token_data_source source = {.area = area, .aid = aid};
	struct token_data_writer writer = {.out = value, .size = size};

	*length = 0U;

	switch (tag) {
	case TOKEN_DATA_TAG_CARDHOLDER:
		token_data_put_constructed(&writer, tag, token_data_put_cardholder, &source);
		break;
	case TOKEN_DATA_TAG_APPLICATION:
		token_data_put_constructed(&writer, tag, token_data_put_application, &source);
		break;
	case TOKEN_DATA_TAG_SECURITY_SUPPORT:
		token_data_put_constructed(&writer, tag, token_data_put_security_support, &source);
		break;
	case TOKEN_DATA_TAG_GENERAL_FEATURES:
		token_data_put_constructed(&writer, tag, token_data_put_general_features, &source);
		break;
	case TOKEN_DATA_TAG_ALGORITHM_INFORMATION:
		token_data_put_constructed(&writer, tag, token_data_put_algorithm_information,
					   &source);
		break;
	default:
		if (!token_data_put_simple_value(&writer, tag, &source)) {
			return -ENOENT;
		}
		break;
	}

	if (writer.overflow) {
		return -ENOBUFS;
	}

	*length = writer.length;

	return 0;
}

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
				   size_t length, struct token_data_update *update)
{
	const struct token_data_object *object = token_data_find(tag);
	static const uint8_t pin_lengths[TOKEN_DATA_PW_STATUS_WRITE_SIZE_MAX - 1U] = {
		TOKEN_DATA_PW_STATUS_SIZE_MAX, TOKEN_DATA_PW_STATUS_SIZE_MAX,
		TOKEN_DATA_PW_STATUS_SIZE_MAX};

	if (object == NULL) {
		return TOKEN_APDU_STATUS_DATA_NOT_FOUND;
	}

	(void)memset(update, 0, sizeof(*update));
	update->offset = object->offset;

	switch (object->kind) {
	case TOKEN_DATA_KIND_VARIABLE:
		if ((length != 0U) &&
		    ((length < object->size_min) || (length > object->size_max))) {
			return TOKEN_APDU_STATUS_WRONG_LENGTH;
		}
		update->length = 1U + object->size_max;
		update->bytes[0] = (uint8_t)length;
		if (length != 0U) {
			(void)memcpy(&update->bytes[1], data, length);
		}
		break;
	case TOKEN_DATA_KIND_FIXED:
		if ((length != 0U) && (length != object->size_max)) {
			return TOKEN_APDU_STATUS_WRONG_LENGTH;
		}
		update->length = object->size_max;
		if (length != 0U) {
			(void)memcpy(update->bytes, data, length);
		}
		break;
	case TOKEN_DATA_KIND_PW_STATUS:
		/* The first byte, alone or with the lengths, which do not change. */
		if ((length != 1U) && (length != TOKEN_DATA_PW_STATUS_WRITE_SIZE_MAX)) {
			return TOKEN_APDU_STATUS_WRONG_LENGTH;
		}
		if ((data[0] > TOKEN_AREA_PW_STATUS_MAX) ||
		    ((length == TOKEN_DATA_PW_STATUS_WRITE_SIZE_MAX) &&
		     (memcmp(&data[1], pin_lengths, sizeof(pin_lengths)) != 0))) {
			return TOKEN_APDU_STATUS_WRONG_DATA;
		}
		update->length = 1U;
		update->bytes[0] = data[0];
		break;
	default:
		if (length != TOKEN_DATA_USER_INTERACTION_SIZE) {
			return TOKEN_APDU_STATUS_WRONG_LENGTH;
		}
		if ((data[0] > TOKEN_AREA_USER_INTERACTION_MAX) ||
		    (data[1] != TOKEN_DATA_FEATURE_BUTTON)) {
			return TOKEN_APDU_STATUS_WRONG_DATA;
		}
		if (area[object->offset] == TOKEN_DATA_USER_INTERACTION_PERMANENT) {
			return TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED;
		}
		update->length = 1U;
		update->bytes[0] = data[0];
		break;
	}

	return TOKEN_APDU_STATUS_SUCCESS;
}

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
bool token_data_attributes_are_supported(uint8_t key, const uint8_t *attributes, size_t length)
{
	return (length != 0U) && (token_data_find_attributes(key, attributes, length) != NULL);
}

/**
 * @brief The algorithm attributes of a key: those of the area, or the factory ones.
 *
 * @param area Valid area.
 * @param key Index of the key: signature, decryption, authentication.
 * @param[out] attributes Attributes, TOKEN_AREA_ATTRIBUTES_SIZE_MAX bytes.
 *
 * @return Length of the attributes.
 */
size_t token_data_key_attributes(const uint8_t *area, uint8_t key, uint8_t *attributes)
{
	const uint8_t *field =
		&area[TOKEN_AREA_ATTRIBUTES_OFFSET + (key * TOKEN_AREA_ATTRIBUTES_FIELD_SIZE)];
	const struct token_data_attributes *factory;

	if (field[0] != 0U) {
		(void)memcpy(attributes, &field[1], field[0]);
		return field[0];
	}

	factory = token_data_factory_attributes(key);
	(void)memcpy(attributes, factory->bytes, factory->length);

	return factory->length;
}

/**
 * @brief The curve of a key, from its algorithm attributes.
 *
 * @param area Valid area.
 * @param key Index of the key: signature, decryption, authentication.
 *
 * @return Curve. Attributes that no key takes, which a valid area never holds, give P-256.
 */
enum token_data_curve token_data_key_curve(const uint8_t *area, uint8_t key)
{
	uint8_t attributes[TOKEN_AREA_ATTRIBUTES_SIZE_MAX];
	const size_t length = token_data_key_attributes(area, key, attributes);
	const struct token_data_attributes *entry =
		token_data_find_attributes(key, attributes, length);

	return (entry != NULL) ? (enum token_data_curve)entry->curve : TOKEN_DATA_CURVE_P256;
}
