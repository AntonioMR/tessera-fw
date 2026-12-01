/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: answer to reset and the APDU level of a session.
 *
 * See token_apdu.h. The data of a chain and the response are erased once they are no longer
 * needed: they may carry a PIN or a shared secret.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include "token_apdu.h"

/** Length of a command APDU of case 2: the header and Le. */
#define TOKEN_APDU_CASE_2_LENGTH (TOKEN_APDU_HEADER_SIZE + 1U)

/**
 * Answer to reset (ISO/IEC 7816-3): T=1 only, and the historical bytes of the card
 * (ISO/IEC 7816-4, 8.1.1).
 */
static const uint8_t token_apdu_answer_to_reset[TOKEN_APDU_ANSWER_TO_RESET_SIZE] = {
	0x3B, /* TS: direct convention. */
	0x8A, /* T0: TD1 follows; 10 historical bytes. */
	0x81, /* TD1: TD2 follows; protocol T=1. */
	0x31, /* TD2: TA3 and TB3 follow; protocol T=1. */
	0xFE, /* TA3: information field size of the card, 254 bytes. */
	0x45, /* TB3: block waiting integer 4, character waiting integer 5. */
	0x00, /* Category indicator: compact-TLV objects, then a status indicator. */
	0x31, /* Card service data, 1 byte: */
	0x80, /*   application selection by full DF name. */
	0x73, /* Card capabilities, 3 bytes: */
	0x80, /*   DF selection by full DF name, */
	0x01, /*   data coding byte, */
	0x80, /*   command chaining, without extended Lc and Le. */
	0x05, /* Status indicator: operational, with TERMINATE DF and ACTIVATE FILE, */
	0x90, /*   status word 9000, */
	0x00, /*   second byte. */
	0xD7, /* TCK: exclusive or of T0 to the last historical byte. */
};

BUILD_ASSERT(TOKEN_APDU_HISTORICAL_BYTES_OFFSET + TOKEN_APDU_HISTORICAL_BYTES_SIZE + 1U ==
		     TOKEN_APDU_ANSWER_TO_RESET_SIZE,
	     "The historical bytes end before TCK");

/**
 * @brief Write the answer to reset (ATR) of the token.
 *
 * T=1 only, with the interface bytes of T=1 and the historical bytes of the card.
 *
 * @param answer Buffer for the ATR.
 * @param size   Size of the buffer.
 *
 * @return Length of the ATR, 0 if it does not fit.
 */
size_t token_apdu_write_answer_to_reset(uint8_t *answer, size_t size)
{
	if (size < sizeof(token_apdu_answer_to_reset)) {
		return 0U;
	}

	(void)memcpy(answer, token_apdu_answer_to_reset, sizeof(token_apdu_answer_to_reset));

	return sizeof(token_apdu_answer_to_reset);
}

/**
 * @brief The historical bytes of the answer to reset.
 *
 * @return TOKEN_APDU_HISTORICAL_BYTES_SIZE bytes.
 */
const uint8_t *token_apdu_historical_bytes(void)
{
	return &token_apdu_answer_to_reset[TOKEN_APDU_HISTORICAL_BYTES_OFFSET];
}

/**
 * @brief Drop the chain being gathered, and erase its data.
 *
 * @param session APDU level of the session.
 */
static void token_apdu_drop_chain(struct token_apdu_session *session)
{
	(void)memset(session->chain, 0, session->chain_length);
	session->chain_length = 0U;
	session->chaining = false;
}

/**
 * @brief Drop the response that waits for GET RESPONSE, and erase it.
 *
 * @param session APDU level of the session.
 */
static void token_apdu_drop_response(struct token_apdu_session *session)
{
	(void)memset(session->response, 0, session->response_length);
	session->response_length = 0U;
	session->response_offset = 0U;
	session->response_status_word = TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief Forget the chain and the response of a session: a new session, or one that ends.
 *
 * @param session APDU level of the session.
 */
void token_apdu_reset(struct token_apdu_session *session)
{
	token_apdu_drop_chain(session);
	token_apdu_drop_response(session);
}

/**
 * @brief Write a response APDU made of a status word only.
 *
 * @param status_word Status word.
 * @param answer Buffer for the response APDU.
 * @param size Size of the buffer.
 *
 * @return Length of the response APDU, 0 if the buffer is too small.
 */
static size_t token_apdu_write_status_word(uint16_t status_word, uint8_t *answer, size_t size)
{
	if (size < TOKEN_APDU_STATUS_WORD_SIZE) {
		return 0U;
	}

	sys_put_be16(status_word, answer);

	return TOKEN_APDU_STATUS_WORD_SIZE;
}

/**
 * @brief Check the class byte of a command APDU.
 *
 * @param class_byte Class byte.
 * @param[out] chained The command is a piece of a chain, not its last one.
 *
 * @return TOKEN_APDU_STATUS_SUCCESS, or the status word that refuses the class.
 */
static uint16_t token_apdu_check_class(uint8_t class_byte, bool *chained)
{
	const uint8_t base = class_byte & (uint8_t)~TOKEN_APDU_CLASS_CHAINING;

	*chained = ((class_byte & TOKEN_APDU_CLASS_CHAINING) != 0U);

	if (base == TOKEN_APDU_CLASS_INTERINDUSTRY) {
		return TOKEN_APDU_STATUS_SUCCESS;
	}

	if ((base & (uint8_t)~TOKEN_APDU_CLASS_SECURE_MESSAGING) == 0U) {
		return TOKEN_APDU_STATUS_SECURE_MESSAGING_NOT_SUPPORTED;
	}

	return TOKEN_APDU_STATUS_CLASS_NOT_SUPPORTED;
}

/**
 * @brief Read the length fields of a short command APDU: case 1 to case 4.
 *
 * @param apdu Command APDU, at least its header.
 * @param length Length of the command APDU.
 * @param[out] command Data field and Ne of the command.
 *
 * @return TOKEN_APDU_STATUS_SUCCESS, or TOKEN_APDU_STATUS_WRONG_LENGTH for an extended length or
 *         a length that does not match Lc.
 */
static uint16_t token_apdu_read_body(const uint8_t *apdu, size_t length,
				     struct token_apdu_command *command)
{
	size_t data_length;

	command->data = NULL;
	command->data_length = 0U;
	command->expected_length = 0U;

	if (length == TOKEN_APDU_HEADER_SIZE) {
		/* Case 1: no data, no Le. */
		return TOKEN_APDU_STATUS_SUCCESS;
	}

	if (length == TOKEN_APDU_CASE_2_LENGTH) {
		/* Case 2: Le only, 00 for 256. */
		command->expected_length = (apdu[TOKEN_APDU_BODY_OFFSET] == 0U)
						   ? TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX
						   : apdu[TOKEN_APDU_BODY_OFFSET];
		return TOKEN_APDU_STATUS_SUCCESS;
	}

	data_length = apdu[TOKEN_APDU_BODY_OFFSET];
	if (data_length == 0U) {
		/* An extended Lc or Le. */
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	if (length == (TOKEN_APDU_CASE_2_LENGTH + data_length + 1U)) {
		/* Case 4: data, then Le. */
		const uint8_t expected_length = apdu[length - 1U];

		command->expected_length = (expected_length == 0U)
						   ? TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX
						   : expected_length;
	} else if (length != (TOKEN_APDU_CASE_2_LENGTH + data_length)) {
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	command->data = &apdu[TOKEN_APDU_CASE_2_LENGTH];
	command->data_length = data_length;

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief Write the next part of the response, with 61xx or, after its last part, its status
 * word.
 *
 * @param session APDU level of the session.
 * @param expected_length Ne of the command, 0 without Le.
 * @param answer Buffer for the response APDU.
 * @param size Size of the buffer.
 *
 * @return Length of the response APDU, 0 if the buffer is too small.
 */
static size_t token_apdu_send_part(struct token_apdu_session *session, size_t expected_length,
				   uint8_t *answer, size_t size)
{
	const size_t remaining = session->response_length - session->response_offset;
	const size_t part =
		MIN(remaining,
		    (expected_length == 0U) ? TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX : expected_length);
	uint16_t status_word;

	if (size < (part + TOKEN_APDU_STATUS_WORD_SIZE)) {
		return 0U;
	}

	(void)memcpy(answer, &session->response[session->response_offset], part);
	session->response_offset += part;

	if (part < remaining) {
		const size_t left = remaining - part;

		/* 61 00 announces 256 bytes or more. */
		status_word =
			(uint16_t)(((uint16_t)TOKEN_APDU_STATUS_BYTES_REMAINING << 8) |
				   ((left >= TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX) ? 0U
										 : (uint16_t)left));
	} else {
		status_word = session->response_status_word;
		token_apdu_drop_response(session);
	}

	sys_put_be16(status_word, &answer[part]);

	return part + TOKEN_APDU_STATUS_WORD_SIZE;
}

/**
 * @brief Answer GET RESPONSE: the next part of the response of the previous command.
 *
 * A wrong command keeps the response for a right one.
 *
 * @param session APDU level of the session.
 * @param command GET RESPONSE.
 * @param answer Buffer for the response APDU.
 * @param size Size of the buffer.
 *
 * @return Length of the response APDU, 0 if the buffer is too small.
 */
static size_t token_apdu_get_response(struct token_apdu_session *session,
				      const struct token_apdu_command *command, uint8_t *answer,
				      size_t size)
{
	if ((command->parameter_1 != 0U) || (command->parameter_2 != 0U)) {
		return token_apdu_write_status_word(TOKEN_APDU_STATUS_WRONG_PARAMETERS, answer,
						    size);
	}

	if (command->data_length != 0U) {
		return token_apdu_write_status_word(TOKEN_APDU_STATUS_WRONG_LENGTH, answer, size);
	}

	if (session->response_length == 0U) {
		return token_apdu_write_status_word(TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED,
						    answer, size);
	}

	return token_apdu_send_part(session, command->expected_length, answer, size);
}

/**
 * @brief Read a command APDU of a session.
 *
 * Either answers the command itself, or gives the whole command to the application, which then
 * writes its response into the session (token_apdu_response_buffer()) and calls
 * token_apdu_respond().
 *
 * @param session APDU level of the session.
 * @param apdu Command APDU. May be NULL if length is 0.
 * @param length Length of the command APDU.
 * @param[out] command The whole command, for TOKEN_APDU_RECEPTION_COMMAND. Its data point into
 *             apdu or into the session.
 * @param answer Buffer for the response APDU, at least TOKEN_APDU_STATUS_WORD_SIZE +
 *               TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX bytes.
 * @param size Size of the buffer.
 * @param[out] answer_length Length of the response APDU written, for
 *             TOKEN_APDU_RECEPTION_ANSWERED; 0 if the buffer is too small.
 *
 * @return What the APDU level did with the command.
 */
enum token_apdu_reception token_apdu_receive(struct token_apdu_session *session,
					     const uint8_t *apdu, size_t length,
					     struct token_apdu_command *command, uint8_t *answer,
					     size_t size, size_t *answer_length)
{
	uint16_t status_word = TOKEN_APDU_STATUS_WRONG_LENGTH;
	bool chained = false;

	*answer_length = 0U;

	if (length >= TOKEN_APDU_HEADER_SIZE) {
		command->instruction = apdu[TOKEN_APDU_INSTRUCTION_OFFSET];
		command->parameter_1 = apdu[TOKEN_APDU_PARAMETER_1_OFFSET];
		command->parameter_2 = apdu[TOKEN_APDU_PARAMETER_2_OFFSET];
		status_word = token_apdu_check_class(apdu[TOKEN_APDU_CLASS_OFFSET], &chained);
		if (status_word == TOKEN_APDU_STATUS_SUCCESS) {
			status_word = token_apdu_read_body(apdu, length, command);
		}
	}

	if ((status_word == TOKEN_APDU_STATUS_SUCCESS) &&
	    (command->instruction == TOKEN_APDU_INSTRUCTION_GET_RESPONSE)) {
		if (chained) {
			/* GET RESPONSE is never a piece of a chain. */
			status_word = TOKEN_APDU_STATUS_CLASS_NOT_SUPPORTED;
		} else if (session->chaining) {
			status_word = TOKEN_APDU_STATUS_LAST_COMMAND_EXPECTED;
		} else {
			*answer_length = token_apdu_get_response(session, command, answer, size);
			return TOKEN_APDU_RECEPTION_ANSWERED;
		}
	}

	/* Any command but GET RESPONSE drops the response of the previous one. */
	token_apdu_drop_response(session);

	if ((status_word == TOKEN_APDU_STATUS_SUCCESS) && session->chaining &&
	    ((command->instruction != session->chain_instruction) ||
	     (command->parameter_1 != session->chain_parameter_1) ||
	     (command->parameter_2 != session->chain_parameter_2))) {
		status_word = TOKEN_APDU_STATUS_LAST_COMMAND_EXPECTED;
	}

	if ((status_word == TOKEN_APDU_STATUS_SUCCESS) &&
	    ((session->chain_length + command->data_length) > TOKEN_APDU_DATA_SIZE_MAX)) {
		status_word = TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	if (status_word != TOKEN_APDU_STATUS_SUCCESS) {
		token_apdu_drop_chain(session);
		*answer_length = token_apdu_write_status_word(status_word, answer, size);
		return TOKEN_APDU_RECEPTION_ANSWERED;
	}

	if (!chained && !session->chaining) {
		return TOKEN_APDU_RECEPTION_COMMAND;
	}

	if (!session->chaining) {
		session->chaining = true;
		session->chain_instruction = command->instruction;
		session->chain_parameter_1 = command->parameter_1;
		session->chain_parameter_2 = command->parameter_2;
	}

	if (command->data_length != 0U) {
		(void)memcpy(&session->chain[session->chain_length], command->data,
			     command->data_length);
		session->chain_length += command->data_length;
	}

	if (chained) {
		*answer_length =
			token_apdu_write_status_word(TOKEN_APDU_STATUS_SUCCESS, answer, size);
		return TOKEN_APDU_RECEPTION_ANSWERED;
	}

	/* The last piece: the whole command, whose data stay in the chain until its response. */
	session->chaining = false;
	command->data = (session->chain_length != 0U) ? session->chain : NULL;
	command->data_length = session->chain_length;

	return TOKEN_APDU_RECEPTION_COMMAND;
}

/**
 * @brief The buffer of the session for the response of the application.
 *
 * @param session APDU level of the session.
 *
 * @return Buffer of TOKEN_APDU_DATA_SIZE_MAX bytes.
 */
uint8_t *token_apdu_response_buffer(struct token_apdu_session *session)
{
	return session->response;
}

/**
 * @brief Write the response APDU of a whole command: its first part and the status word.
 *
 * The rest of a response longer than the part waits for GET RESPONSE. The data of a chain are
 * erased: the command has run.
 *
 * @param session APDU level of the session.
 * @param command The command, from token_apdu_receive().
 * @param status_word Status word of the application.
 * @param response_length Length of the response data that the application wrote in the buffer
 *                        of the session, at most TOKEN_APDU_DATA_SIZE_MAX.
 * @param answer Buffer for the response APDU.
 * @param size Size of the buffer.
 *
 * @return Length of the response APDU, 0 if the buffer is too small.
 */
size_t token_apdu_respond(struct token_apdu_session *session,
			  const struct token_apdu_command *command, uint16_t status_word,
			  size_t response_length, uint8_t *answer, size_t size)
{
	__ASSERT_NO_MSG(response_length <= TOKEN_APDU_DATA_SIZE_MAX);

	token_apdu_drop_chain(session);

	session->response_length = MIN(response_length, TOKEN_APDU_DATA_SIZE_MAX);
	session->response_offset = 0U;
	session->response_status_word = status_word;

	return token_apdu_send_part(session, command->expected_length, answer, size);
}
