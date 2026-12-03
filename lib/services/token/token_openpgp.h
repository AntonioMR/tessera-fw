/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the OpenPGP card application. Internal header.
 *
 * The application of the card, OpenPGP card 3.4 on elliptic curves. It receives the whole
 * commands of the APDU level (token_apdu.h) and writes their responses.
 *
 * - **Selection.** SELECT by DF name with the first bytes of the AID, at least its registered
 *   application provider and application (D2 76 00 01 24 01), selects the application for the
 *   session. A SELECT of another application finds nothing and changes nothing. Until the
 *   application is selected, its instructions are not supported.
 * - **AID.** D2 76 00 01 24 01, version 3.4, manufacturer FF FF, the serial number of the card,
 *   and 00 00.
 * - **Factory state.** Without PINs, every command that needs one, VERIFY, CHANGE REFERENCE DATA
 *   and RESET RETRY COUNTER included, ends with "conditions of use not satisfied". So does a unit
 *   that is not paired with its secure element: its card stays in the factory state.
 * - **Data objects.** GET DATA and PUT DATA of the DOs of token_data.h, of the resetting code,
 *   and of the cardholder certificates, whose occurrence SELECT DATA and GET NEXT DATA choose.
 * - **Keys.** GENERATE ASYMMETRIC KEY PAIR, the import of the decryption key, and PUT DATA of the
 *   algorithm attributes, of token_key.h. GET CHALLENGE gives random bytes.
 * - **Use of the keys.** PSO:COMPUTE DIGITAL SIGNATURE after PW1 (81), INTERNAL AUTHENTICATE and
 *   PSO:DECIPHER after PW1 (82). PW1 (81) lasts for one signature unless the first byte of the PW
 *   status bytes is 01.
 * - **User interaction.** With the user interaction flag of its key on, such a command waits for
 *   a confirmation of the user after its checks: token_openpgp_handle() runs nothing and names
 *   the confirmation in the response, and token_openpgp_handle_confirmed() runs the command once
 *   the user confirms. TERMINATE DF always waits for one.
 * - **Life cycle** (token_lifecycle.h). TERMINATE DF, after PW3 or with PW3 blocked, terminates
 *   the card and erases the token. A terminated card answers SELECT with "selected file in
 *   termination state", still selecting the application, and every other command but ACTIVATE
 *   FILE with "conditions of use not satisfied". ACTIVATE FILE brings back the factory state; on
 *   a card that is not terminated, it does nothing.
 * - **Verified PINs.** Each session keeps its own: PW1 for a signature (81), PW1 for the other
 *   commands (82), PW3 (83). VERIFY with P1 FF and the end of the session clear them.
 * - **Health.** Each response tells whether the secure element worked or failed for the command,
 *   so that the module keeps the health of the service.
 */

#ifndef TESSERA_TOKEN_OPENPGP_H_
#define TESSERA_TOKEN_OPENPGP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "token_apdu.h"

/** Size of the application identifier (AID) of the OpenPGP application. */
#define TOKEN_OPENPGP_AID_SIZE 16U

/** Size of the part of the AID that names the application: the RID and the application. */
#define TOKEN_OPENPGP_AID_NAME_SIZE 6U

/** Offset of the serial number of the card in the AID. */
#define TOKEN_OPENPGP_AID_SERIAL_NUMBER_OFFSET 10U

/** Size of the serial number of the card in the AID. */
#define TOKEN_OPENPGP_SERIAL_NUMBER_SIZE 4U

/** Largest product serial number: 8 decimal digits, written as 8 BCD digits in the AID. */
#define TOKEN_OPENPGP_PRODUCT_SERIAL_NUMBER_MAX 99999999U

/** Instruction SELECT. */
#define TOKEN_OPENPGP_INSTRUCTION_SELECT 0xA4U

/** Instruction VERIFY. */
#define TOKEN_OPENPGP_INSTRUCTION_VERIFY 0x20U

/** Instruction CHANGE REFERENCE DATA. */
#define TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA 0x24U

/** Instruction RESET RETRY COUNTER. */
#define TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER 0x2CU

/** Instruction PUT DATA. */
#define TOKEN_OPENPGP_INSTRUCTION_PUT_DATA 0xDAU

/** Instruction GET DATA. */
#define TOKEN_OPENPGP_INSTRUCTION_GET_DATA 0xCAU

/** Instruction GET NEXT DATA. */
#define TOKEN_OPENPGP_INSTRUCTION_GET_NEXT_DATA 0xCCU

/** Instruction SELECT DATA. */
#define TOKEN_OPENPGP_INSTRUCTION_SELECT_DATA 0xA5U

/** Instruction PUT DATA with an odd instruction byte: the key import. */
#define TOKEN_OPENPGP_INSTRUCTION_IMPORT_KEY 0xDBU

/** Instruction GENERATE ASYMMETRIC KEY PAIR. */
#define TOKEN_OPENPGP_INSTRUCTION_GENERATE 0x47U

/** Instruction GET CHALLENGE. */
#define TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE 0x84U

/** Instruction PERFORM SECURITY OPERATION (PSO). */
#define TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION 0x2AU

/** Instruction INTERNAL AUTHENTICATE. */
#define TOKEN_OPENPGP_INSTRUCTION_INTERNAL_AUTHENTICATE 0x88U

/** Instruction TERMINATE DF: the factory reset of the card. */
#define TOKEN_OPENPGP_INSTRUCTION_TERMINATE_DF 0xE6U

/** Instruction ACTIVATE FILE: a terminated card back to its factory state. */
#define TOKEN_OPENPGP_INSTRUCTION_ACTIVATE_FILE 0x44U

/** P1 P2 of PSO: COMPUTE DIGITAL SIGNATURE, a hash in, a signature out. */
#define TOKEN_OPENPGP_PSO_COMPUTE_DIGITAL_SIGNATURE 0x9E9AU

/** P1 P2 of PSO: DECIPHER, a cipher DO in, a shared secret out. */
#define TOKEN_OPENPGP_PSO_DECIPHER 0x8086U

/** Shortest hash of a signature or an authentication: SHA-224. */
#define TOKEN_OPENPGP_HASH_SIZE_MIN 28U

/** P1 of GENERATE ASYMMETRIC KEY PAIR: generate a key, which replaces the key that existed. */
#define TOKEN_OPENPGP_GENERATE_NEW 0x80U

/** P1 of GENERATE ASYMMETRIC KEY PAIR: read the public key of the key that exists. */
#define TOKEN_OPENPGP_GENERATE_READ 0x81U

/** P1 P2 of the key import: an extended header list. */
#define TOKEN_OPENPGP_TAG_EXTENDED_HEADER_LIST 0x3FFFU

/** P2 of SELECT DATA: the first occurrence after the P1 occurrences skipped. */
#define TOKEN_OPENPGP_SELECT_DATA_NEXT_OCCURRENCE 0x04U

/** P1 of SELECT: selection by DF name. */
#define TOKEN_OPENPGP_SELECT_BY_NAME 0x04U

/** P2 of SELECT: first or only occurrence. */
#define TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE 0x00U

/** P2 of SELECT: first or only occurrence, without response data. */
#define TOKEN_OPENPGP_SELECT_WITHOUT_RESPONSE 0x0CU

/** P1 of VERIFY: present the PIN, or read its state without data. */
#define TOKEN_OPENPGP_VERIFY_PRESENT 0x00U

/** P1 of VERIFY: the PIN is no longer verified. */
#define TOKEN_OPENPGP_VERIFY_RESET 0xFFU

/** P1 of CHANGE REFERENCE DATA: the current PIN, then the new one. */
#define TOKEN_OPENPGP_CHANGE_CURRENT_AND_NEW 0x00U

/** P1 of RESET RETRY COUNTER: the resetting code, then the new PW1. */
#define TOKEN_OPENPGP_RESET_WITH_RESETTING_CODE 0x00U

/** P1 of RESET RETRY COUNTER: the new PW1, after PW3. */
#define TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN 0x02U

/** P2 reference of PW1 for a signature. */
#define TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE 0x81U

/** P2 reference of PW1 for the other commands. */
#define TOKEN_OPENPGP_REFERENCE_USER_PIN 0x82U

/** P2 reference of PW3. */
#define TOKEN_OPENPGP_REFERENCE_ADMIN_PIN 0x83U

/** Tag of the resetting code (PUT DATA, P1 P2). */
#define TOKEN_OPENPGP_TAG_RESETTING_CODE 0x00D3U

/** OpenPGP application of a session. */
struct token_openpgp_session {
	/** The application is selected. */
	bool selected;
	/** PW1 is verified for a signature (81). */
	bool user_pin_signature_verified;
	/** PW1 is verified for the other commands (82). */
	bool user_pin_verified;
	/** PW3 is verified (83). */
	bool admin_pin_verified;
	/** Current occurrence of the cardholder certificates: 0 AUT, 1 DEC, 2 SIG. */
	uint8_t certificate_occurrence;
};

/** What a command tells of the health of the secure element. */
enum token_openpgp_health {
	/** The command did not use the secure element, or its failure is not a fault. */
	TOKEN_OPENPGP_HEALTH_UNCHANGED,
	/** The secure element worked for the command. */
	TOKEN_OPENPGP_HEALTH_HEALTHY,
	/** The secure element failed, or the OpenPGP area is not valid. */
	TOKEN_OPENPGP_HEALTH_FAULTY,
};

/** What a command waits for the user to confirm on a button. */
enum token_openpgp_confirmation {
	/** Nothing: the command ran. */
	TOKEN_OPENPGP_CONFIRMATION_NONE,
	/** The use of a key whose user interaction flag is on. */
	TOKEN_OPENPGP_CONFIRMATION_KEY_USE,
	/** The factory reset of TERMINATE DF. */
	TOKEN_OPENPGP_CONFIRMATION_FACTORY_RESET,
};

/** Response of the application to a whole command. */
struct token_openpgp_response {
	/** Buffer for the response data. */
	uint8_t *data;
	/** Size of the buffer. */
	size_t size;
	/** Length of the response data written. */
	size_t length;
	/** Status word. */
	uint16_t status_word;
	/** Health of the secure element seen by the command. */
	enum token_openpgp_health health;
	/**
	 * What the command waits for the user to confirm. Unless TOKEN_OPENPGP_CONFIRMATION_NONE,
	 * nothing ran and there is no status word: token_openpgp_handle_confirmed() runs the
	 * command once the user confirms.
	 */
	enum token_openpgp_confirmation confirmation;
};

/**
 * @brief Write a product serial number as the serial number of the card: 8 BCD digits.
 *
 * 12345678 is 12 34 56 78, so the host shows the digits of the label of the unit.
 *
 * @param product_serial_number Product serial number, at most
 *                              TOKEN_OPENPGP_PRODUCT_SERIAL_NUMBER_MAX.
 * @param[out] serial_number Serial number of the card, TOKEN_OPENPGP_SERIAL_NUMBER_SIZE bytes.
 *
 * @retval 0       Written.
 * @retval -ERANGE The product serial number has more than 8 digits: nothing is written.
 */
int token_openpgp_encode_product_serial_number(uint32_t product_serial_number,
					       uint8_t *serial_number);

/**
 * @brief Take the serial number of the card from a device ID: its low 32 bits.
 *
 * For a unit without a product serial number. The low 32 bits are the last bytes of the device
 * ID, which HWINFO gives in big-endian order: the last 8 hexadecimal digits of the USB serial
 * number.
 *
 * @param device_id Device ID.
 * @param length Length of the device ID.
 * @param[out] serial_number Serial number of the card, TOKEN_OPENPGP_SERIAL_NUMBER_SIZE bytes.
 *
 * @retval 0       Written.
 * @retval -EINVAL The device ID is shorter than a serial number: nothing is written.
 */
int token_openpgp_take_device_id(const uint8_t *device_id, size_t length, uint8_t *serial_number);

/**
 * @brief Set the serial number of the card, in its AID.
 *
 * @param serial_number Serial number, TOKEN_OPENPGP_SERIAL_NUMBER_SIZE bytes.
 */
void token_openpgp_set_serial_number(const uint8_t *serial_number);

/**
 * @brief The AID of the OpenPGP application, with the serial number of the card.
 *
 * @return TOKEN_OPENPGP_AID_SIZE bytes.
 */
const uint8_t *token_openpgp_aid(void);

/**
 * @brief Forget the state of the application in a session: a new session, or one that ends.
 *
 * @param session Application of the session.
 */
void token_openpgp_reset(struct token_openpgp_session *session);

/**
 * @brief Run a whole command.
 *
 * @param session Application of the session.
 * @param command The command.
 * @param[in,out] response Buffer of the response, then its length, status word and health, or
 *                confirmation.
 */
void token_openpgp_handle(struct token_openpgp_session *session,
			  const struct token_apdu_command *command,
			  struct token_openpgp_response *response);

/**
 * @brief Run the command that waited for the user, who confirmed it.
 *
 * The command goes through its checks again, then runs without waiting.
 *
 * @param session Application of the session.
 * @param command The command given to token_openpgp_handle(), with its data.
 * @param[in,out] response Buffer of the response, then its length, status word and health.
 */
void token_openpgp_handle_confirmed(struct token_openpgp_session *session,
				    const struct token_apdu_command *command,
				    struct token_openpgp_response *response);

#endif /* TESSERA_TOKEN_OPENPGP_H_ */
