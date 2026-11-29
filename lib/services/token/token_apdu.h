/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: answer to reset and answers to the command APDUs. Internal header.
 *
 * Pure functions, without state: the module runs them on its queue.
 */

#ifndef TESSERA_TOKEN_APDU_H_
#define TESSERA_TOKEN_APDU_H_

#include <stddef.h>
#include <stdint.h>

/** Size of the header of a command APDU: CLA, INS, P1, P2. */
#define TOKEN_APDU_HEADER_SIZE 4U

/** Offset of the instruction byte (INS) in a command APDU. */
#define TOKEN_APDU_INSTRUCTION_OFFSET 1U

/** Instruction SELECT (ISO/IEC 7816-4). */
#define TOKEN_APDU_INSTRUCTION_SELECT 0xA4U

/** Size of the status word at the end of a response APDU. */
#define TOKEN_APDU_STATUS_WORD_SIZE 2U

/** Status word: wrong length. */
#define TOKEN_APDU_STATUS_WRONG_LENGTH 0x6700U

/** Status word: file or application not found. */
#define TOKEN_APDU_STATUS_NOT_FOUND 0x6A82U

/** Status word: instruction code not supported or invalid. */
#define TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED 0x6D00U

/** Size of the answer to reset of the token. */
#define TOKEN_APDU_ANSWER_TO_RESET_SIZE 17U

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
size_t token_apdu_write_answer_to_reset(uint8_t *answer, size_t size);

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
size_t token_apdu_answer(const uint8_t *command, size_t length, uint8_t *answer, size_t size);

#endif /* TESSERA_TOKEN_APDU_H_ */
