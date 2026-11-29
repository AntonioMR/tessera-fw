/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: answer to reset and answers to the command APDUs.
 *
 * The card holds no application yet: SELECT finds nothing, and no other instruction is
 * supported.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include "token_apdu.h"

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
	0x00, /* Status indicator: no life cycle status, */
	0x90, /*   status word 9000, */
	0x00, /*   second byte. */
	0xD2, /* TCK: exclusive or of T0 to the last historical byte. */
};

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
 * @brief Write the response APDU to a command APDU.
 *
 * @param command Command APDU.
 * @param length  Length of the command.
 * @param answer  Buffer for the response APDU.
 * @param size    Size of the buffer.
 *
 * @return Length of the response, 0 if it does not fit.
 */
size_t token_apdu_answer(const uint8_t *command, size_t length, uint8_t *answer, size_t size)
{
	uint16_t status_word = TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED;

	if (size < TOKEN_APDU_STATUS_WORD_SIZE) {
		return 0U;
	}

	if (length < TOKEN_APDU_HEADER_SIZE) {
		status_word = TOKEN_APDU_STATUS_WRONG_LENGTH;
	} else if (command[TOKEN_APDU_INSTRUCTION_OFFSET] == TOKEN_APDU_INSTRUCTION_SELECT) {
		status_word = TOKEN_APDU_STATUS_NOT_FOUND;
	}

	sys_put_be16(status_word, answer);

	return TOKEN_APDU_STATUS_WORD_SIZE;
}
