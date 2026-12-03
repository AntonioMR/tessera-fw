/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: answer to reset and the APDU level of a session. Internal header.
 *
 * The APDU level reads the command APDUs of a session (ISO/IEC 7816-4, short APDUs only) and
 * writes the response APDUs, without knowing the application:
 *
 * - **Commands.** Case 1 to case 4 of the short APDUs: Lc of 1 to 255 bytes, Le of 1 to 256
 *   bytes (00 is 256). An extended Lc or Le, or a length that does not match Lc, is a wrong
 *   length. The class is 00, or 10 for a piece of a chain; a class that asks for secure messaging
 *   ends with "secure messaging not supported", any other with "class not supported".
 * - **Command chaining.** The pieces of a chain (class 10) are gathered, up to
 *   TOKEN_APDU_DATA_SIZE_MAX bytes of data, and each is answered 9000. The piece without the
 *   chaining bit ends the chain, and the application receives the whole command. Another command
 *   in the middle of a chain drops it.
 * - **Responses.** The application writes its whole response in the session. The response APDU
 *   carries at most Le bytes of it, 256 without Le: the rest waits for GET RESPONSE, announced by
 *   61xx with the number of bytes left (00 for 256 or more). Any other command drops it.
 *
 * Pure functions: the module runs them on its queue, with the session of a transport.
 */

#ifndef TESSERA_TOKEN_APDU_H_
#define TESSERA_TOKEN_APDU_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Size of the header of a command APDU: CLA, INS, P1, P2. */
#define TOKEN_APDU_HEADER_SIZE 4U

/** Offset of the class byte (CLA) in a command APDU. */
#define TOKEN_APDU_CLASS_OFFSET 0U

/** Offset of the instruction byte (INS) in a command APDU. */
#define TOKEN_APDU_INSTRUCTION_OFFSET 1U

/** Offset of the first parameter (P1) in a command APDU. */
#define TOKEN_APDU_PARAMETER_1_OFFSET 2U

/** Offset of the second parameter (P2) in a command APDU. */
#define TOKEN_APDU_PARAMETER_2_OFFSET 3U

/** Offset of the first byte after the header: Lc, or Le of a command without data. */
#define TOKEN_APDU_BODY_OFFSET 4U

/** Longest data field of a short APDU: Lc 255. */
#define TOKEN_APDU_SHORT_DATA_SIZE_MAX 255U

/** Longest response data of a short APDU: Le 00. */
#define TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX 256U

/**
 * Longest data of a whole command, gathered by command chaining, and of a whole response, sent
 * in parts with GET RESPONSE: a cardholder certificate.
 */
#define TOKEN_APDU_DATA_SIZE_MAX 768U

/** Class of an interindustry command, without chaining or secure messaging. */
#define TOKEN_APDU_CLASS_INTERINDUSTRY 0x00U

/** Bit of the class byte: the command is a piece of a chain, not its last one. */
#define TOKEN_APDU_CLASS_CHAINING 0x10U

/** Bits of the class byte that ask for secure messaging. */
#define TOKEN_APDU_CLASS_SECURE_MESSAGING 0x0CU

/** Instruction GET RESPONSE: the next part of a response. */
#define TOKEN_APDU_INSTRUCTION_GET_RESPONSE 0xC0U

/** Size of the status word at the end of a response APDU. */
#define TOKEN_APDU_STATUS_WORD_SIZE 2U

/** Status word: done. */
#define TOKEN_APDU_STATUS_SUCCESS 0x9000U

/** First byte of the status word that announces more response bytes for GET RESPONSE. */
#define TOKEN_APDU_STATUS_BYTES_REMAINING 0x61U

/** Status word: warning, the selected file is in its termination state. It is selected. */
#define TOKEN_APDU_STATUS_TERMINATED 0x6285U

/** Status word, with the retries in its low 4 bits: the PIN is not verified. */
#define TOKEN_APDU_STATUS_PIN_NOT_VERIFIED 0x63C0U

/** Status word: memory failure, the secure element did not store the data. */
#define TOKEN_APDU_STATUS_MEMORY_FAILURE 0x6581U

/** Status word: security-related issue, the user did not confirm the command on the button. */
#define TOKEN_APDU_STATUS_SECURITY_ISSUE 0x6600U

/** Status word: wrong length. */
#define TOKEN_APDU_STATUS_WRONG_LENGTH 0x6700U

/** Status word: secure messaging not supported. */
#define TOKEN_APDU_STATUS_SECURE_MESSAGING_NOT_SUPPORTED 0x6882U

/** Status word: the last command of a chain was expected. */
#define TOKEN_APDU_STATUS_LAST_COMMAND_EXPECTED 0x6883U

/** Status word: security status not satisfied, a wrong PIN or a PIN not verified. */
#define TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED 0x6982U

/** Status word: authentication method blocked, a PIN without retries. */
#define TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED 0x6983U

/** Status word: conditions of use not satisfied. */
#define TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED 0x6985U

/** Status word: wrong data in the data field. */
#define TOKEN_APDU_STATUS_WRONG_DATA 0x6A80U

/** Status word: file or application not found. */
#define TOKEN_APDU_STATUS_NOT_FOUND 0x6A82U

/** Status word: referenced data or data object not found. */
#define TOKEN_APDU_STATUS_DATA_NOT_FOUND 0x6A88U

/** Status word: wrong parameters P1-P2. */
#define TOKEN_APDU_STATUS_WRONG_PARAMETERS 0x6B00U

/** Status word: instruction code not supported or invalid. */
#define TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED 0x6D00U

/** Status word: class not supported. */
#define TOKEN_APDU_STATUS_CLASS_NOT_SUPPORTED 0x6E00U

/** Status word: no precise diagnosis, the secure element failed. */
#define TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS 0x6F00U

/** Size of the answer to reset of the token. */
#define TOKEN_APDU_ANSWER_TO_RESET_SIZE 17U

/** Offset of the historical bytes in the answer to reset: after TS, T0, TD1, TD2, TA3 and TB3. */
#define TOKEN_APDU_HISTORICAL_BYTES_OFFSET 6U

/** Size of the historical bytes of the answer to reset, also DO 5F52. */
#define TOKEN_APDU_HISTORICAL_BYTES_SIZE 10U

/** A whole command, as the application receives it: class 00. */
struct token_apdu_command {
	/** Instruction. */
	uint8_t instruction;
	/** First parameter. */
	uint8_t parameter_1;
	/** Second parameter. */
	uint8_t parameter_2;
	/** Data field, NULL without data. Valid while the command runs. */
	const uint8_t *data;
	/** Length of the data field: Nc, every piece of a chain together. */
	size_t data_length;
	/** Longest response data that the host expects: Ne, 0 without Le. */
	size_t expected_length;
};

/** APDU level of a session: the chain being gathered and the response being sent. */
struct token_apdu_session {
	/** A chain is being gathered: its pieces so far are in chain. */
	bool chaining;
	/** Instruction of the chain. */
	uint8_t chain_instruction;
	/** First parameter of the chain. */
	uint8_t chain_parameter_1;
	/** Second parameter of the chain. */
	uint8_t chain_parameter_2;
	/** Length of the data gathered. */
	size_t chain_length;
	/** Data of the pieces of the chain. */
	uint8_t chain[TOKEN_APDU_DATA_SIZE_MAX];
	/** Length of the response of the last command, 0 without one. */
	size_t response_length;
	/** Bytes of the response already sent. */
	size_t response_offset;
	/** Status word of the response, sent with its last part. */
	uint16_t response_status_word;
	/** Response of the last command, written by the application. */
	uint8_t response[TOKEN_APDU_DATA_SIZE_MAX];
};

/** What the APDU level did with a command APDU. */
enum token_apdu_reception {
	/** The APDU level answered the command: an error, a piece of a chain, GET RESPONSE. */
	TOKEN_APDU_RECEPTION_ANSWERED,
	/** A whole command waits for the application, then for token_apdu_respond(). */
	TOKEN_APDU_RECEPTION_COMMAND,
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
size_t token_apdu_write_answer_to_reset(uint8_t *answer, size_t size);

/**
 * @brief The historical bytes of the answer to reset.
 *
 * @return TOKEN_APDU_HISTORICAL_BYTES_SIZE bytes.
 */
const uint8_t *token_apdu_historical_bytes(void);

/**
 * @brief Forget the chain and the response of a session: a new session, or one that ends.
 *
 * @param session APDU level of the session.
 */
void token_apdu_reset(struct token_apdu_session *session);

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
					     size_t size, size_t *answer_length);

/**
 * @brief The buffer of the session for the response of the application.
 *
 * @param session APDU level of the session.
 *
 * @return Buffer of TOKEN_APDU_DATA_SIZE_MAX bytes.
 */
uint8_t *token_apdu_response_buffer(struct token_apdu_session *session);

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
			  size_t response_length, uint8_t *answer, size_t size);

#endif /* TESSERA_TOKEN_APDU_H_ */
