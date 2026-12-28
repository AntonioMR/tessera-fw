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
 * holds the commands of the data objects; token_openpgp_key.c holds the commands of the keys and
 * of their use.
 */

#ifndef TESSERA_TOKEN_OPENPGP_INTERNAL_H_
#define TESSERA_TOKEN_OPENPGP_INTERNAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/security_log.h>
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_key.h"
#include "token_openpgp.h"

/**
 * @brief Note the result of an operation of the secure element in the health of a response.
 *
 * A fault (a failed read or update, an area that is not valid) wins over a success in the same
 * command. A unit that is not paired, and a stopped crypto service, are not faults.
 *
 * @param response Response of the command.
 * @param result Result of the operation: 0, or an error of token_store.h, token_pin.h or
 *               token_key.h.
 *
 * @return result.
 */
int token_openpgp_track(struct token_openpgp_response *response, int result);

/**
 * @brief Status word of an error of an operation of the secure element.
 *
 * @param result Error of token_store.h, token_pin.h or token_key.h.
 *
 * @return Status word: conditions of use not satisfied for a unit that is not paired, memory
 *         failure for data that the secure element did not store, data not found for a key that
 *         does not exist, wrong data for key material that the curve does not take, no precise
 *         diagnosis otherwise.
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
 * @brief Set a new value of a PIN after its checks, and record the change in the security event
 * log.
 *
 * @param response Response of the command, whose health it notes.
 * @param pin PIN.
 * @param value New value. May be NULL if length is 0.
 * @param length Length of the new value: 0 clears the resetting code.
 * @param change How the PIN changes, for the security event log: an empty value is recorded as
 *               cleared.
 *
 * @return TOKEN_APDU_STATUS_SUCCESS, wrong length for a value out of the limits of the PIN, or
 *         the status word of the error.
 */
uint16_t token_openpgp_set_pin(struct token_openpgp_response *response, enum token_pin pin,
			       const uint8_t *value, size_t length,
			       enum security_log_pin_change change);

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
				struct token_openpgp_response *response);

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
				struct token_openpgp_response *response);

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
				  struct token_openpgp_response *response);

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
				      struct token_openpgp_response *response, enum token_key key);

/**
 * @brief GET CHALLENGE: random bytes of the local generator, as many as Ne, from 1 to 255.
 *
 * @param command GET CHALLENGE.
 * @param response Response of the command.
 *
 * @return Status word.
 */
uint16_t token_openpgp_get_challenge(const struct token_apdu_command *command,
				     struct token_openpgp_response *response);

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
						  struct token_openpgp_response *response);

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
					     struct token_openpgp_response *response);

#endif /* TESSERA_TOKEN_OPENPGP_INTERNAL_H_ */
