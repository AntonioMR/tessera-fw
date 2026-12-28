/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the commands of the data objects of the OpenPGP application.
 *
 * GET DATA, GET NEXT DATA, SELECT DATA and PUT DATA. See token_openpgp_internal.h. Runs on the
 * queue of the token only.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <tessera/token.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_data.h"
#include "token_openpgp.h"
#include "token_openpgp_internal.h"
#include "token_store.h"

/** Last occurrence of the cardholder certificates: SIG. */
#define TOKEN_OPENPGP_DATA_LAST_OCCURRENCE (TOKEN_STORE_CERTIFICATE_COUNT - 1U)

/** Size of the tag list of SELECT DATA: 60 L 5C L and a tag of two bytes. */
#define TOKEN_OPENPGP_DATA_TAG_LIST_SIZE 6U

/** Size of the header of the tag list of SELECT DATA, before the tag. */
#define TOKEN_OPENPGP_DATA_TAG_LIST_HEADER_SIZE 4U

/** Header of the tag list of SELECT DATA: a general reference with a tag list of one tag. */
static const uint8_t token_openpgp_data_tag_list_header[TOKEN_OPENPGP_DATA_TAG_LIST_HEADER_SIZE] = {
	0x60, 0x04, 0x5C, 0x02};

/** The area of a card in its factory state, or of a unit that is not paired: zeros. */
static const uint8_t token_openpgp_data_factory_area[TOKEN_AREA_SIZE];

/**
 * @brief The tag of a GET DATA, GET NEXT DATA or PUT DATA: P1 and P2.
 *
 * @param command The command.
 *
 * @return Tag.
 */
static uint16_t token_openpgp_data_tag(const struct token_apdu_command *command)
{
	return (uint16_t)(((uint16_t)command->parameter_1 << 8) | command->parameter_2);
}

/**
 * @brief Check an access condition against the verified PINs of the session.
 *
 * @param session Application of the session.
 * @param access Access condition.
 *
 * @return true if the session meets it.
 */
static bool token_openpgp_data_allowed(const struct token_openpgp_session *session,
				       enum token_data_access access)
{
	switch (access) {
	case TOKEN_DATA_ACCESS_ALWAYS:
		return true;
	case TOKEN_DATA_ACCESS_USER_PIN:
		return session->user_pin_verified;
	case TOKEN_DATA_ACCESS_ADMIN_PIN:
		return session->admin_pin_verified;
	default:
		return false;
	}
}

/**
 * @brief Read the cardholder certificate of the current occurrence into the response.
 *
 * A unit that is not paired has no certificate.
 *
 * @param session Application of the session.
 * @param response Response of the command.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_data_read_certificate(const struct token_openpgp_session *session,
						    struct token_openpgp_response *response)
{
	const int result = token_store_read_certificate(
		session->certificate_occurrence, response->data, response->size, &response->length);

	if (result == -EPERM) {
		response->length = 0U;
		return TOKEN_APDU_STATUS_SUCCESS;
	}

	if (token_openpgp_track(response, result) != 0) {
		response->length = 0U;
		return token_openpgp_error_status_word(result);
	}

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief GET DATA: read a data object, or the cardholder certificate of the current occurrence.
 *
 * Simple DOs give their value, constructed DOs their tag, length and child DOs. A unit that is
 * not paired gives the DOs of the factory state. 0103 needs PW1 (82), 0104 needs PW3.
 *
 * @param session Application of the session.
 * @param command GET DATA, the tag in P1 P2.
 * @param response Response of the command.
 *
 * @return Status word.
 */
uint16_t token_openpgp_get_data(struct token_openpgp_session *session,
				const struct token_apdu_command *command,
				struct token_openpgp_response *response)
{
	const uint16_t tag = token_openpgp_data_tag(command);
	const enum token_data_access access = token_data_read_access(tag);
	const uint8_t *area = token_openpgp_data_factory_area;
	int result;

	if (access == TOKEN_DATA_ACCESS_NEVER) {
		return TOKEN_APDU_STATUS_DATA_NOT_FOUND;
	}

	if (!token_openpgp_data_allowed(session, access)) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	if (tag == TOKEN_DATA_TAG_CERTIFICATE) {
		return token_openpgp_data_read_certificate(session, response);
	}

	result = token_store_load();
	if (result == 0) {
		(void)token_openpgp_track(response, result);
		if (!token_area_is_factory(token_store_area())) {
			area = token_store_area();
		}
	} else if (result != -EPERM) {
		(void)token_openpgp_track(response, result);
		return token_openpgp_error_status_word(result);
	}

	if (token_data_read(tag, area, token_openpgp_aid(), response->data, response->size,
			    &response->length) != 0) {
		response->length = 0U;
		return TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS;
	}

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief GET NEXT DATA: read the next occurrence of the cardholder certificates.
 *
 * @param session Application of the session.
 * @param command GET NEXT DATA, 7F21 in P1 P2.
 * @param response Response of the command.
 *
 * @return Status word: data not found after the last occurrence.
 */
uint16_t token_openpgp_get_next_data(struct token_openpgp_session *session,
				     const struct token_apdu_command *command,
				     struct token_openpgp_response *response)
{
	if ((token_openpgp_data_tag(command) != TOKEN_DATA_TAG_CERTIFICATE) ||
	    (session->certificate_occurrence >= TOKEN_OPENPGP_DATA_LAST_OCCURRENCE)) {
		return TOKEN_APDU_STATUS_DATA_NOT_FOUND;
	}

	session->certificate_occurrence++;

	return token_openpgp_data_read_certificate(session, response);
}

/**
 * @brief SELECT DATA: choose the occurrence of the cardholder certificates for the next GET DATA
 * and PUT DATA.
 *
 * P1 is the number of occurrences to skip (0 AUT, 1 DEC, 2 SIG), P2 is 04, and the data are the
 * tag list 60 04 5C 02 7F 21.
 *
 * @param session Application of the session.
 * @param command SELECT DATA.
 *
 * @return Status word.
 */
uint16_t token_openpgp_select_data(struct token_openpgp_session *session,
				   const struct token_apdu_command *command)
{
	uint16_t tag;

	if ((command->parameter_2 != TOKEN_OPENPGP_SELECT_DATA_NEXT_OCCURRENCE) ||
	    (command->parameter_1 > TOKEN_OPENPGP_DATA_LAST_OCCURRENCE)) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	if ((command->data_length != TOKEN_OPENPGP_DATA_TAG_LIST_SIZE) ||
	    (memcmp(command->data, token_openpgp_data_tag_list_header,
		    sizeof(token_openpgp_data_tag_list_header)) != 0)) {
		return TOKEN_APDU_STATUS_WRONG_DATA;
	}

	tag = (uint16_t)(((uint16_t)command->data[TOKEN_OPENPGP_DATA_TAG_LIST_HEADER_SIZE] << 8) |
			 command->data[TOKEN_OPENPGP_DATA_TAG_LIST_HEADER_SIZE + 1U]);
	if (tag != TOKEN_DATA_TAG_CERTIFICATE) {
		return TOKEN_APDU_STATUS_DATA_NOT_FOUND;
	}

	session->certificate_occurrence = command->parameter_1;

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief PUT DATA of the cardholder certificate of the current occurrence, after PW3.
 *
 * @param session Application of the session.
 * @param command PUT DATA.
 * @param response Response of the command.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_data_write_certificate(const struct token_openpgp_session *session,
						     const struct token_apdu_command *command,
						     struct token_openpgp_response *response)
{
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	int result;

	if (token_openpgp_operational_area(response, &status_word) == NULL) {
		return status_word;
	}

	if (!session->admin_pin_verified) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	if (command->data_length > TOKEN_STORE_CERTIFICATE_SIZE_MAX) {
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	result = token_openpgp_track(
		response, token_store_write_certificate(session->certificate_occurrence,
							command->data, command->data_length));

	return (result == 0) ? TOKEN_APDU_STATUS_SUCCESS : token_openpgp_error_status_word(result);
}

/**
 * @brief PUT DATA: write a data object, the resetting code, or the cardholder certificate of the
 * current occurrence.
 *
 * Every DO needs PW3 but 0101 and 0103, which need PW1 (82). Empty data erase a DO. The card in
 * its factory state refuses every write. The algorithm attributes C1 to C3 go to
 * token_openpgp_put_attributes().
 *
 * @param session Application of the session.
 * @param command PUT DATA, the tag in P1 P2.
 * @param response Response of the command.
 *
 * @return Status word.
 */
uint16_t token_openpgp_put_data(struct token_openpgp_session *session,
				const struct token_apdu_command *command,
				struct token_openpgp_response *response)
{
	const uint16_t tag = token_openpgp_data_tag(command);
	const enum token_data_access access = token_data_write_access(tag);
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	struct token_data_update update;
	const uint8_t *area;
	int result;

	if (tag == TOKEN_DATA_TAG_CERTIFICATE) {
		return token_openpgp_data_write_certificate(session, command, response);
	}

	if ((tag >= TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE) &&
	    (tag <= TOKEN_DATA_TAG_ATTRIBUTES_AUTHENTICATION)) {
		return token_openpgp_put_attributes(
			session, command, response,
			(enum token_key)(tag - TOKEN_DATA_TAG_ATTRIBUTES_SIGNATURE));
	}

	if ((tag != TOKEN_OPENPGP_TAG_RESETTING_CODE) && (access == TOKEN_DATA_ACCESS_NEVER)) {
		return TOKEN_APDU_STATUS_DATA_NOT_FOUND;
	}

	area = token_openpgp_operational_area(response, &status_word);
	if (area == NULL) {
		return status_word;
	}

	if (tag == TOKEN_OPENPGP_TAG_RESETTING_CODE) {
		if (!session->admin_pin_verified) {
			return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
		}
		return token_openpgp_set_pin(response, TOKEN_PIN_RESETTING_CODE, command->data,
					     command->data_length, SECURITY_LOG_PIN_CHANGE_SET);
	}

	if (!token_openpgp_data_allowed(session, access)) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	status_word =
		token_data_prepare_update(tag, area, command->data, command->data_length, &update);
	if (status_word != TOKEN_APDU_STATUS_SUCCESS) {
		return status_word;
	}

	result = token_openpgp_track(
		response, token_store_update(update.offset, update.bytes, update.length));

	return (result == 0) ? TOKEN_APDU_STATUS_SUCCESS : token_openpgp_error_status_word(result);
}
