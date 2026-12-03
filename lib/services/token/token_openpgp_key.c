/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the commands of the keys of the OpenPGP application.
 *
 * GENERATE ASYMMETRIC KEY PAIR, the key import, PUT DATA of the algorithm attributes, GET
 * CHALLENGE, and the commands that use the keys: PSO:COMPUTE DIGITAL SIGNATURE, PSO:DECIPHER and
 * INTERNAL AUTHENTICATE. See token_openpgp_internal.h. Runs on the queue of the token only.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_data.h"
#include "token_key.h"
#include "token_openpgp.h"
#include "token_openpgp_internal.h"
#include "token_store.h"

/** Tag of the control reference template of the signature key. */
#define TOKEN_OPENPGP_KEY_TAG_SIGNATURE 0xB6U

/** Tag of the control reference template of the decryption key. */
#define TOKEN_OPENPGP_KEY_TAG_DECRYPTION 0xB8U

/** Tag of the control reference template of the authentication key. */
#define TOKEN_OPENPGP_KEY_TAG_AUTHENTICATION 0xA4U

/** Tag of the key reference in a control reference template. */
#define TOKEN_OPENPGP_KEY_TAG_KEY_REFERENCE 0x84U

/** Length of a control reference template with its key reference: 84 01 and the reference. */
#define TOKEN_OPENPGP_KEY_CONTROL_REFERENCE_SIZE 3U

/** Tag of the extended header list of the key import. */
#define TOKEN_OPENPGP_KEY_TAG_EXTENDED_HEADER_LIST 0x004DU

/** Tag of the cardholder private key template: the tags and lengths of the key data. */
#define TOKEN_OPENPGP_KEY_TAG_PRIVATE_KEY_TEMPLATE 0x7F48U

/** Tag of the private key of an elliptic curve in the private key template. */
#define TOKEN_OPENPGP_KEY_TAG_PRIVATE_KEY 0x0092U

/** Tag of the public key of an elliptic curve in the private key template. */
#define TOKEN_OPENPGP_KEY_TAG_PUBLIC_KEY 0x0099U

/** Tag of the concatenated key data of the key import. */
#define TOKEN_OPENPGP_KEY_TAG_KEY_DATA 0x5F48U

/** Tag of the public key template of GENERATE ASYMMETRIC KEY PAIR. */
#define TOKEN_OPENPGP_KEY_TAG_PUBLIC_KEY_TEMPLATE 0x7F49U

/** Tag of the public key of an elliptic curve in the public key template. */
#define TOKEN_OPENPGP_KEY_TAG_POINT 0x86U

/** Bits of the tag number in the first byte of a tag: all set for a tag of two bytes. */
#define TOKEN_OPENPGP_KEY_TAG_NUMBER_MASK 0x1FU

/** Largest length written in one byte. */
#define TOKEN_OPENPGP_KEY_SHORT_LENGTH_MAX 0x7FU

/** First byte of a length written in the next byte. */
#define TOKEN_OPENPGP_KEY_LENGTH_ONE_BYTE 0x81U

/** First byte of a length written in the next two bytes. */
#define TOKEN_OPENPGP_KEY_LENGTH_TWO_BYTES 0x82U

/** Bits of a byte. */
#define TOKEN_OPENPGP_KEY_BITS_PER_BYTE 8U

/** Size of a two-byte tag, and of a length written after TOKEN_OPENPGP_KEY_LENGTH_ONE_BYTE. */
#define TOKEN_OPENPGP_KEY_TWO_BYTES 2U

/** Longest public key template: 7F49 81 L, then 86 81 L and the longest public key. */
#define TOKEN_OPENPGP_KEY_PUBLIC_KEY_TEMPLATE_SIZE_MAX                                             \
	(TOKEN_OPENPGP_KEY_TWO_BYTES + TOKEN_OPENPGP_KEY_TWO_BYTES + 1U +                          \
	 TOKEN_OPENPGP_KEY_TWO_BYTES + TOKEN_AREA_PUBLIC_KEY_SIZE_MAX)

/** Longest GET CHALLENGE: the largest Ne of a short APDU but 256. */
#define TOKEN_OPENPGP_KEY_CHALLENGE_SIZE_MAX 255U

/** Tag of the cipher DO of PSO:DECIPHER. */
#define TOKEN_OPENPGP_KEY_TAG_CIPHER 0xA6U

/** First byte of the PW status bytes: PW1 (81) stays verified for several signatures. */
#define TOKEN_OPENPGP_KEY_SEVERAL_SIGNATURES 0x01U

/** User interaction flag of a key: off, the factory value. */
#define TOKEN_OPENPGP_KEY_USER_INTERACTION_OFF 0x00U

BUILD_ASSERT((TOKEN_OPENPGP_KEY_TWO_BYTES + 1U + TOKEN_AREA_PUBLIC_KEY_SIZE_MAX) <= UINT8_MAX,
	     "The length of the public key template fits in one byte after 81");

/** A reader of BER-TLV data objects. */
struct token_openpgp_key_reader {
	/** The data. */
	const uint8_t *data;
	/** Length of the data. */
	size_t length;
	/** Offset of the next byte to read. */
	size_t offset;
};

/** Tags of the control reference templates of the keys, indexed by enum token_key. */
static const uint8_t token_openpgp_key_control_reference_tags[TOKEN_KEY_COUNT] = {
	[TOKEN_KEY_SIGNATURE] = TOKEN_OPENPGP_KEY_TAG_SIGNATURE,
	[TOKEN_KEY_DECRYPTION] = TOKEN_OPENPGP_KEY_TAG_DECRYPTION,
	[TOKEN_KEY_AUTHENTICATION] = TOKEN_OPENPGP_KEY_TAG_AUTHENTICATION,
};

/**
 * @brief Read the tag of a data object: one byte, or two when its tag number bits are all set.
 *
 * @param reader Reader.
 * @param[out] tag Tag.
 *
 * @return true if the data hold the tag.
 */
static bool token_openpgp_key_read_tag(struct token_openpgp_key_reader *reader, uint16_t *tag)
{
	uint8_t first;

	if (reader->offset >= reader->length) {
		return false;
	}

	first = reader->data[reader->offset];
	reader->offset++;
	*tag = first;

	if ((first & TOKEN_OPENPGP_KEY_TAG_NUMBER_MASK) == TOKEN_OPENPGP_KEY_TAG_NUMBER_MASK) {
		if (reader->offset >= reader->length) {
			return false;
		}
		*tag = (uint16_t)(((uint16_t)first << TOKEN_OPENPGP_KEY_BITS_PER_BYTE) |
				  reader->data[reader->offset]);
		reader->offset++;
	}

	return true;
}

/**
 * @brief Read the length of a data object: one byte up to 7F, or 81 or 82 and one or two bytes.
 *
 * @param reader Reader.
 * @param[out] length Length.
 *
 * @return true if the data hold the length.
 */
static bool token_openpgp_key_read_length(struct token_openpgp_key_reader *reader, size_t *length)
{
	size_t count;
	uint8_t first;

	if (reader->offset >= reader->length) {
		return false;
	}

	first = reader->data[reader->offset];
	reader->offset++;

	if (first <= TOKEN_OPENPGP_KEY_SHORT_LENGTH_MAX) {
		*length = first;
		return true;
	}

	if (first == TOKEN_OPENPGP_KEY_LENGTH_ONE_BYTE) {
		count = 1U;
	} else if (first == TOKEN_OPENPGP_KEY_LENGTH_TWO_BYTES) {
		count = TOKEN_OPENPGP_KEY_TWO_BYTES;
	} else {
		return false;
	}

	if ((reader->length - reader->offset) < count) {
		return false;
	}

	*length = 0U;
	for (size_t index = 0U; index < count; index++) {
		*length =
			(*length << TOKEN_OPENPGP_KEY_BITS_PER_BYTE) | reader->data[reader->offset];
		reader->offset++;
	}

	return true;
}

/**
 * @brief Read the tag and the length of a data object, without its value: an entry of a template
 * of tags and lengths.
 *
 * @param reader Reader.
 * @param expected_tag Tag that the data object must have.
 * @param[out] length Length.
 *
 * @return true if the data hold the header, with this tag.
 */
static bool token_openpgp_key_read_header(struct token_openpgp_key_reader *reader,
					  uint16_t expected_tag, size_t *length)
{
	uint16_t tag = 0U;

	return token_openpgp_key_read_tag(reader, &tag) && (tag == expected_tag) &&
	       token_openpgp_key_read_length(reader, length);
}

/**
 * @brief Take the value of a data object whose header was read.
 *
 * @param reader Reader.
 * @param length Length of the value.
 * @param[out] value Value, in the data of the reader.
 *
 * @return true if the data hold the whole value.
 */
static bool token_openpgp_key_take_value(struct token_openpgp_key_reader *reader, size_t length,
					 const uint8_t **value)
{
	if (length > (reader->length - reader->offset)) {
		return false;
	}

	*value = &reader->data[reader->offset];
	reader->offset += length;

	return true;
}

/**
 * @brief Read a whole data object.
 *
 * @param reader Reader.
 * @param expected_tag Tag that the data object must have.
 * @param[out] value Value, in the data of the reader.
 * @param[out] length Length of the value.
 *
 * @return true if the data hold the data object, with this tag, and its whole value.
 */
static bool token_openpgp_key_read_value(struct token_openpgp_key_reader *reader,
					 uint16_t expected_tag, const uint8_t **value,
					 size_t *length)
{
	return token_openpgp_key_read_header(reader, expected_tag, length) &&
	       token_openpgp_key_take_value(reader, *length, value);
}

/**
 * @brief Read a control reference template: B6, B8 or A4, empty or with the key reference
 * 84 01 1, 2 or 3 of the same key.
 *
 * @param reader Reader.
 * @param[out] key Key.
 *
 * @return true if the data hold a control reference template of a key.
 */
static bool token_openpgp_key_read_control_reference(struct token_openpgp_key_reader *reader,
						     enum token_key *key)
{
	const uint8_t *value = NULL;
	uint16_t tag = 0U;
	size_t length = 0U;
	size_t index = 0U;

	if (!token_openpgp_key_read_tag(reader, &tag)) {
		return false;
	}

	while ((index < (size_t)TOKEN_KEY_COUNT) &&
	       (token_openpgp_key_control_reference_tags[index] != tag)) {
		index++;
	}

	if ((index == (size_t)TOKEN_KEY_COUNT) || !token_openpgp_key_read_length(reader, &length) ||
	    !token_openpgp_key_take_value(reader, length, &value)) {
		return false;
	}

	*key = (enum token_key)index;

	return (length == 0U) || ((length == TOKEN_OPENPGP_KEY_CONTROL_REFERENCE_SIZE) &&
				  (value[0] == TOKEN_OPENPGP_KEY_TAG_KEY_REFERENCE) &&
				  (value[1] == 1U) && (value[2] == (uint8_t)(index + 1U)));
}

/**
 * @brief Write a length: one byte up to 7F, else 81 and one byte.
 *
 * @param[out] buffer Buffer.
 * @param length Length, at most 255.
 *
 * @return Bytes written.
 */
static size_t token_openpgp_key_put_length(uint8_t *buffer, size_t length)
{
	if (length <= TOKEN_OPENPGP_KEY_SHORT_LENGTH_MAX) {
		buffer[0] = (uint8_t)length;
		return 1U;
	}

	buffer[0] = TOKEN_OPENPGP_KEY_LENGTH_ONE_BYTE;
	buffer[1] = (uint8_t)length;

	return TOKEN_OPENPGP_KEY_TWO_BYTES;
}

/**
 * @brief Write the public key template into the response: 7F49 L 86 L and the public key.
 *
 * @param response Response of the command.
 * @param public_key Public key.
 * @param length Length of the public key, at most TOKEN_AREA_PUBLIC_KEY_SIZE_MAX.
 *
 * @return TOKEN_APDU_STATUS_SUCCESS, or no precise diagnosis for a response buffer too small.
 */
static uint16_t token_openpgp_key_write_public(struct token_openpgp_response *response,
					       const uint8_t *public_key, size_t length)
{
	uint8_t point_header[TOKEN_OPENPGP_KEY_TWO_BYTES + 1U];
	uint8_t *output = response->data;
	size_t point_header_length;
	size_t offset = 0U;

	point_header[0] = TOKEN_OPENPGP_KEY_TAG_POINT;
	point_header_length = 1U + token_openpgp_key_put_length(&point_header[1], length);

	if (response->size < TOKEN_OPENPGP_KEY_PUBLIC_KEY_TEMPLATE_SIZE_MAX) {
		return TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS;
	}

	output[offset++] = (uint8_t)(TOKEN_OPENPGP_KEY_TAG_PUBLIC_KEY_TEMPLATE >>
				     TOKEN_OPENPGP_KEY_BITS_PER_BYTE);
	output[offset++] = (uint8_t)TOKEN_OPENPGP_KEY_TAG_PUBLIC_KEY_TEMPLATE;
	offset += token_openpgp_key_put_length(&output[offset], point_header_length + length);
	(void)memcpy(&output[offset], point_header, point_header_length);
	offset += point_header_length;
	(void)memcpy(&output[offset], public_key, length);
	response->length = offset + length;

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief GENERATE ASYMMETRIC KEY PAIR: generate a key (P1 80, after PW3), or read its public key
 * (P1 81).
 *
 * The data are the control reference template of the key. The response is the public key
 * template: 7F49, with the public key in 86.
 *
 * @param session Application of the session.
 * @param command GENERATE ASYMMETRIC KEY PAIR.
 * @param response Response of the command.
 *
 * @return Status word.
 */
uint16_t token_openpgp_generate(const struct token_openpgp_session *session,
				const struct token_apdu_command *command,
				struct token_openpgp_response *response)
{
	struct token_openpgp_key_reader reader = {command->data, command->data_length, 0U};
	uint8_t public_key[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	enum token_key key = TOKEN_KEY_SIGNATURE;
	size_t length = 0U;
	int result;

	if ((command->parameter_2 != 0U) ||
	    ((command->parameter_1 != TOKEN_OPENPGP_GENERATE_NEW) &&
	     (command->parameter_1 != TOKEN_OPENPGP_GENERATE_READ))) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	if (token_openpgp_operational_area(response, &status_word) == NULL) {
		return status_word;
	}

	if ((command->parameter_1 == TOKEN_OPENPGP_GENERATE_NEW) && !session->admin_pin_verified) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	if (!token_openpgp_key_read_control_reference(&reader, &key) ||
	    (reader.offset != reader.length)) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	if (command->parameter_1 == TOKEN_OPENPGP_GENERATE_NEW) {
		result = token_key_generate(key, public_key, sizeof(public_key), &length);
	} else {
		result = token_key_read_public(key, public_key, sizeof(public_key), &length);
	}
	if (token_openpgp_track(response, result) != 0) {
		return token_openpgp_error_status_word(result);
	}

	return token_openpgp_key_write_public(response, public_key, length);
}

/**
 * @brief The key import: PUT DATA with an odd instruction byte, P1 P2 3FFF, after PW3.
 *
 * The data are the extended header list 4D: the control reference template of the key, the
 * private key template 7F48 with the length of the private key in 92 and, optionally, of the
 * public key in 99, then the key data 5F48. Only the decryption key is imported.
 *
 * @param session Application of the session.
 * @param command The key import.
 * @param response Response of the command.
 *
 * @return Status word.
 */
uint16_t token_openpgp_import_key(const struct token_openpgp_session *session,
				  const struct token_apdu_command *command,
				  struct token_openpgp_response *response)
{
	struct token_openpgp_key_reader reader = {command->data, command->data_length, 0U};
	struct token_openpgp_key_reader template_reader;
	struct token_openpgp_key_reader list_reader;
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	enum token_key key = TOKEN_KEY_SIGNATURE;
	const uint8_t *template_value = NULL;
	const uint8_t *list_value = NULL;
	const uint8_t *key_data = NULL;
	size_t template_length = 0U;
	size_t key_data_length = 0U;
	size_t private_length = 0U;
	size_t public_length = 0U;
	size_t list_length = 0U;
	int result;

	if ((uint16_t)(((uint16_t)command->parameter_1 << TOKEN_OPENPGP_KEY_BITS_PER_BYTE) |
		       command->parameter_2) != TOKEN_OPENPGP_TAG_EXTENDED_HEADER_LIST) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	if (token_openpgp_operational_area(response, &status_word) == NULL) {
		return status_word;
	}

	if (!session->admin_pin_verified) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	if (!token_openpgp_key_read_value(&reader, TOKEN_OPENPGP_KEY_TAG_EXTENDED_HEADER_LIST,
					  &list_value, &list_length) ||
	    (reader.offset != reader.length)) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	list_reader = (struct token_openpgp_key_reader){list_value, list_length, 0U};
	if (!token_openpgp_key_read_control_reference(&list_reader, &key) ||
	    !token_openpgp_key_read_value(&list_reader, TOKEN_OPENPGP_KEY_TAG_PRIVATE_KEY_TEMPLATE,
					  &template_value, &template_length) ||
	    !token_openpgp_key_read_value(&list_reader, TOKEN_OPENPGP_KEY_TAG_KEY_DATA, &key_data,
					  &key_data_length) ||
	    (list_reader.offset != list_reader.length)) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	template_reader = (struct token_openpgp_key_reader){template_value, template_length, 0U};
	if (!token_openpgp_key_read_header(&template_reader, TOKEN_OPENPGP_KEY_TAG_PRIVATE_KEY,
					   &private_length) ||
	    ((template_reader.offset != template_reader.length) &&
	     !token_openpgp_key_read_header(&template_reader, TOKEN_OPENPGP_KEY_TAG_PUBLIC_KEY,
					    &public_length)) ||
	    (template_reader.offset != template_reader.length) ||
	    (key_data_length != (private_length + public_length))) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	/* The keys of the secure element are generated there: it imports no private key. */
	if (key != TOKEN_KEY_DECRYPTION) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	result = token_openpgp_track(
		response,
		token_key_import_decryption(
			key_data, private_length,
			(public_length != 0U) ? &key_data[private_length] : NULL, public_length));

	return (result == 0) ? TOKEN_APDU_STATUS_SUCCESS : token_openpgp_error_status_word(result);
}

/**
 * @brief PUT DATA of the algorithm attributes of a key (C1, C2, C3), after PW3.
 *
 * The attributes are an entry of the algorithm information for the key. New attributes delete
 * the key, before they are written: the wrapping of the decryption key depends on them. The
 * attributes that the key has already change nothing.
 *
 * @param session Application of the session.
 * @param command PUT DATA.
 * @param response Response of the command.
 * @param key Key.
 *
 * @return Status word.
 */
uint16_t token_openpgp_put_attributes(const struct token_openpgp_session *session,
				      const struct token_apdu_command *command,
				      struct token_openpgp_response *response, enum token_key key)
{
	uint8_t field[TOKEN_AREA_ATTRIBUTES_FIELD_SIZE] = {0};
	uint8_t current[TOKEN_AREA_ATTRIBUTES_SIZE_MAX];
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	size_t current_length;
	const uint8_t *area;
	int result;

	area = token_openpgp_operational_area(response, &status_word);
	if (area == NULL) {
		return status_word;
	}

	if (!session->admin_pin_verified) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	if (!token_data_attributes_are_supported((uint8_t)key, command->data,
						 command->data_length)) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	current_length = token_data_key_attributes(area, (uint8_t)key, current);
	if ((current_length == command->data_length) &&
	    (memcmp(current, command->data, current_length) == 0)) {
		return TOKEN_APDU_STATUS_SUCCESS;
	}

	result = token_openpgp_track(response, token_key_delete(key));
	if (result == 0) {
		field[0] = (uint8_t)command->data_length;
		(void)memcpy(&field[1], command->data, command->data_length);
		result = token_openpgp_track(
			response,
			token_store_update(TOKEN_AREA_ATTRIBUTES_OFFSET +
						   ((size_t)key * TOKEN_AREA_ATTRIBUTES_FIELD_SIZE),
					   field, sizeof(field)));
	}

	return (result == 0) ? TOKEN_APDU_STATUS_SUCCESS : token_openpgp_error_status_word(result);
}

/**
 * @brief GET CHALLENGE: random bytes of the local generator, as many as Ne, from 1 to 255.
 *
 * @param command GET CHALLENGE.
 * @param response Response of the command.
 *
 * @return Status word.
 */
uint16_t token_openpgp_get_challenge(const struct token_apdu_command *command,
				     struct token_openpgp_response *response)
{
	if ((command->parameter_1 != 0U) || (command->parameter_2 != 0U)) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	if ((command->data_length != 0U) || (command->expected_length == 0U) ||
	    (command->expected_length > TOKEN_OPENPGP_KEY_CHALLENGE_SIZE_MAX) ||
	    (command->expected_length > response->size)) {
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	if (tessera_crypto_generate_random(response->data, command->expected_length) !=
	    PSA_SUCCESS) {
		return TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS;
	}

	response->length = command->expected_length;

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief The last checks before the use of a key: the key exists, and the user confirmed the
 * command when the user interaction flag of the key is on.
 *
 * @param area Area of an operational card.
 * @param key Key.
 * @param confirmed The user confirmed the command.
 * @param response Response of the command: its confirmation when the user must confirm first.
 * @param[out] status_word Status word that ends the command: data not found without the key. Not
 *             written when the command waits for the user.
 *
 * @return true if the key may be used now.
 */
static bool token_openpgp_key_is_ready(const uint8_t *area, enum token_key key, bool confirmed,
				       struct token_openpgp_response *response,
				       uint16_t *status_word)
{
	if (area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_KEY_INFORMATION_OFFSET + (size_t)key] ==
	    TOKEN_AREA_KEY_ABSENT) {
		*status_word = TOKEN_APDU_STATUS_DATA_NOT_FOUND;
		return false;
	}

	if (!confirmed &&
	    (area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_USER_INTERACTION_OFFSET + (size_t)key] !=
	     TOKEN_OPENPGP_KEY_USER_INTERACTION_OFF)) {
		response->confirmation = TOKEN_OPENPGP_CONFIRMATION_KEY_USE;
		return false;
	}

	return true;
}

/**
 * @brief Sign the hash of the data field with the signature or the authentication key.
 *
 * @param session Application of the session: PW1 (81) is no longer verified after a signature
 *                with the signature key, unless the first byte of the PW status bytes is 01.
 * @param key TOKEN_KEY_SIGNATURE or TOKEN_KEY_AUTHENTICATION.
 * @param verified The PIN that the command needs is verified.
 * @param command The command, with the hash in its data field.
 * @param confirmed The user confirmed the command.
 * @param response Response of the command: r and s, or its confirmation.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_key_sign_hash(struct token_openpgp_session *session,
					    enum token_key key, bool verified,
					    const struct token_apdu_command *command,
					    bool confirmed, struct token_openpgp_response *response)
{
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	const uint8_t *area;
	size_t length = 0U;
	int result;

	area = token_openpgp_operational_area(response, &status_word);
	if (area == NULL) {
		return status_word;
	}

	if (!verified) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	if ((command->data_length < TOKEN_OPENPGP_HASH_SIZE_MIN) ||
	    (command->data_length > TOKEN_KEY_HASH_SIZE_MAX)) {
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	if (!token_openpgp_key_is_ready(area, key, confirmed, response, &status_word)) {
		return status_word;
	}

	/* PW1 (81) is used up by the signature that the card tries now. */
	if ((key == TOKEN_KEY_SIGNATURE) &&
	    (area[TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_PW_STATUS_OFFSET] !=
	     TOKEN_OPENPGP_KEY_SEVERAL_SIGNATURES)) {
		session->user_pin_signature_verified = false;
	}

	result = token_openpgp_track(response,
				     token_key_sign(key, command->data, command->data_length,
						    response->data, response->size, &length));
	if (result != 0) {
		return token_openpgp_error_status_word(result);
	}

	response->length = length;

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief PSO:DECIPHER: the ECDH shared secret of the decryption key and the public key of the
 * cipher DO A6 7F49 86.
 *
 * @param session Application of the session.
 * @param command The command, with the cipher DO in its data field.
 * @param confirmed The user confirmed the command.
 * @param response Response of the command: the shared secret, or its confirmation.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_key_decipher(const struct token_openpgp_session *session,
					   const struct token_apdu_command *command, bool confirmed,
					   struct token_openpgp_response *response)
{
	struct token_openpgp_key_reader reader = {command->data, command->data_length, 0U};
	struct token_openpgp_key_reader template_reader;
	struct token_openpgp_key_reader cipher_reader;
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	const uint8_t *template_value = NULL;
	const uint8_t *cipher_value = NULL;
	const uint8_t *point = NULL;
	size_t template_length = 0U;
	size_t cipher_length = 0U;
	size_t point_length = 0U;
	const uint8_t *area;
	size_t length = 0U;
	int result;

	area = token_openpgp_operational_area(response, &status_word);
	if (area == NULL) {
		return status_word;
	}

	if (!session->user_pin_verified) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	if (!token_openpgp_key_read_value(&reader, TOKEN_OPENPGP_KEY_TAG_CIPHER, &cipher_value,
					  &cipher_length) ||
	    (reader.offset != reader.length)) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	cipher_reader = (struct token_openpgp_key_reader){cipher_value, cipher_length, 0U};
	if (!token_openpgp_key_read_value(&cipher_reader, TOKEN_OPENPGP_KEY_TAG_PUBLIC_KEY_TEMPLATE,
					  &template_value, &template_length) ||
	    (cipher_reader.offset != cipher_reader.length)) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	template_reader = (struct token_openpgp_key_reader){template_value, template_length, 0U};
	if (!token_openpgp_key_read_value(&template_reader, TOKEN_OPENPGP_KEY_TAG_POINT, &point,
					  &point_length) ||
	    (template_reader.offset != template_reader.length)) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	if (!token_openpgp_key_is_ready(area, TOKEN_KEY_DECRYPTION, confirmed, response,
					&status_word)) {
		return status_word;
	}

	result = token_openpgp_track(response, token_key_agree(point, point_length, response->data,
							       response->size, &length));
	if (result != 0) {
		return token_openpgp_error_status_word(result);
	}

	response->length = length;

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief PERFORM SECURITY OPERATION: COMPUTE DIGITAL SIGNATURE (P1 P2 9E9A) after PW1 (81), or
 * DECIPHER (P1 P2 8086) after PW1 (82).
 *
 * The signature takes a hash of TOKEN_OPENPGP_HASH_SIZE_MIN to TOKEN_KEY_HASH_SIZE_MAX bytes and
 * answers r and s; it ends the verification of PW1 (81) unless the first byte of the PW status
 * bytes is 01. The decipher takes the cipher DO A6 7F49 86 with the public key of the peer, and
 * answers the ECDH shared secret.
 *
 * @param session Application of the session.
 * @param command PERFORM SECURITY OPERATION.
 * @param confirmed The user confirmed the command: it runs whatever its user interaction flag.
 * @param response Response of the command: its confirmation when the user must confirm first.
 *
 * @return Status word.
 */
uint16_t token_openpgp_perform_security_operation(struct token_openpgp_session *session,
						  const struct token_apdu_command *command,
						  bool confirmed,
						  struct token_openpgp_response *response)
{
	switch ((uint16_t)(((uint16_t)command->parameter_1 << TOKEN_OPENPGP_KEY_BITS_PER_BYTE) |
			   command->parameter_2)) {
	case TOKEN_OPENPGP_PSO_COMPUTE_DIGITAL_SIGNATURE:
		return token_openpgp_key_sign_hash(session, TOKEN_KEY_SIGNATURE,
						   session->user_pin_signature_verified, command,
						   confirmed, response);
	case TOKEN_OPENPGP_PSO_DECIPHER:
		return token_openpgp_key_decipher(session, command, confirmed, response);
	default:
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}
}

/**
 * @brief INTERNAL AUTHENTICATE: sign a hash with the authentication key, after PW1 (82).
 *
 * The hash has TOKEN_OPENPGP_HASH_SIZE_MIN to TOKEN_KEY_HASH_SIZE_MAX bytes; the answer is r and s.
 *
 * @param session Application of the session.
 * @param command INTERNAL AUTHENTICATE, P1 P2 0000.
 * @param confirmed The user confirmed the command: it runs whatever its user interaction flag.
 * @param response Response of the command: its confirmation when the user must confirm first.
 *
 * @return Status word.
 */
uint16_t token_openpgp_internal_authenticate(struct token_openpgp_session *session,
					     const struct token_apdu_command *command,
					     bool confirmed,
					     struct token_openpgp_response *response)
{
	if ((command->parameter_1 != 0U) || (command->parameter_2 != 0U)) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	return token_openpgp_key_sign_hash(session, TOKEN_KEY_AUTHENTICATION,
					   session->user_pin_verified, command, confirmed,
					   response);
}
