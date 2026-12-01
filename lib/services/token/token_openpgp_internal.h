/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service, internal to the OpenPGP application: what its source files share.
 *
 * token_openpgp.c holds the dispatcher, the selection and the PIN commands; token_openpgp_data.c
 * holds the commands of the data objects.
 */

#ifndef TESSERA_TOKEN_OPENPGP_INTERNAL_H_
#define TESSERA_TOKEN_OPENPGP_INTERNAL_H_

#include <stddef.h>
#include <stdint.h>

#include <tessera/token.h>

#include "token_apdu.h"
#include "token_openpgp.h"

/**
 * @brief Note the result of an operation of the secure element in the health of a response.
 *
 * A fault (a failed read or update, an area that is not valid) wins over a success in the same
 * command. A unit that is not paired, and a stopped crypto service, are not faults.
 *
 * @param response Response of the command.
 * @param result Result of the operation: 0, or an error of token_store.h or token_pin.h.
 *
 * @return result.
 */
int token_openpgp_track(struct token_openpgp_response *response, int result);

/**
 * @brief Status word of an error of an operation of the secure element.
 *
 * @param result Error of token_store.h or token_pin.h.
 *
 * @return Status word: conditions of use not satisfied for a unit that is not paired, memory
 *         failure for data that the secure element did not store, no precise diagnosis otherwise.
 */
uint16_t token_openpgp_error_status_word(int result);

/**
 * @brief Read the OpenPGP area for a command that needs PINs.
 *
 * @param response Response of the command, whose health it notes.
 * @param[out] status_word Status word that ends the command when the area cannot be used:
 *             conditions of use not satisfied in the factory state or for a unit that is not
 *             paired, or the status word of the error.
 *
 * @return The area of an operational card, NULL when the command ends with status_word.
 */
const uint8_t *token_openpgp_operational_area(struct token_openpgp_response *response,
					      uint16_t *status_word);

/**
 * @brief Set a new value of a PIN after its checks.
 *
 * @param response Response of the command, whose health it notes.
 * @param pin PIN.
 * @param value New value. May be NULL if length is 0.
 * @param length Length of the new value.
 *
 * @return TOKEN_APDU_STATUS_SUCCESS, wrong length for a value out of the limits of the PIN, or
 *         the status word of the error.
 */
uint16_t token_openpgp_set_pin(struct token_openpgp_response *response, enum token_pin pin,
			       const uint8_t *value, size_t length);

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
				struct token_openpgp_response *response);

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
				     struct token_openpgp_response *response);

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
				   const struct token_apdu_command *command);

/**
 * @brief PUT DATA: write a data object, the resetting code, or the cardholder certificate of the
 * current occurrence.
 *
 * Every DO needs PW3 but 0101 and 0103, which need PW1 (82). Empty data erase a DO. The card in
 * its factory state refuses every write.
 *
 * @param session Application of the session.
 * @param command PUT DATA, the tag in P1 P2.
 * @param response Response of the command.
 *
 * @return Status word.
 */
uint16_t token_openpgp_put_data(struct token_openpgp_session *session,
				const struct token_apdu_command *command,
				struct token_openpgp_response *response);

#endif /* TESSERA_TOKEN_OPENPGP_INTERNAL_H_ */
