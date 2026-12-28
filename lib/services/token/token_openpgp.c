/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the OpenPGP card application.
 *
 * See token_openpgp.h. Runs on the queue of the token only.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <tessera/security_log.h>
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_lifecycle.h"
#include "token_openpgp.h"
#include "token_openpgp_internal.h"
#include "token_pin.h"
#include "token_store.h"

/** Radix of the digits of the product serial number. */
#define TOKEN_OPENPGP_DECIMAL_RADIX 10U

/** Bits of one BCD digit. */
#define TOKEN_OPENPGP_BCD_DIGIT_BITS 4U

/**
 * AID of the OpenPGP application (OpenPGP card 3.4, 4.2.1). The serial number is set by
 * token_openpgp_set_serial_number().
 */
static uint8_t token_openpgp_application_identifier[TOKEN_OPENPGP_AID_SIZE] = {
	0xD2, 0x76, 0x00, 0x01, 0x24, /* RID of FSF Europe. */
	0x01,                         /* Application: OpenPGP. */
	0x03, 0x04,                   /* Version 3.4. */
	0xFF, 0xFF,                   /* Manufacturer: FF FF, for tests. */
	0x00, 0x00, 0x00, 0x00,       /* Serial number of the card. */
	0x00, 0x00,                   /* Reserved for future use. */
};

BUILD_ASSERT(TOKEN_OPENPGP_AID_SERIAL_NUMBER_OFFSET + TOKEN_OPENPGP_SERIAL_NUMBER_SIZE <=
		     TOKEN_OPENPGP_AID_SIZE,
	     "The serial number is inside the AID");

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
					       uint8_t *serial_number)
{
	uint32_t remaining = product_serial_number;

	if (product_serial_number > TOKEN_OPENPGP_PRODUCT_SERIAL_NUMBER_MAX) {
		return -ERANGE;
	}

	/* From the last byte, which holds the two lowest digits. */
	for (size_t index = TOKEN_OPENPGP_SERIAL_NUMBER_SIZE; index > 0U; index--) {
		const uint32_t low = remaining % TOKEN_OPENPGP_DECIMAL_RADIX;
		uint32_t high;

		remaining /= TOKEN_OPENPGP_DECIMAL_RADIX;
		high = remaining % TOKEN_OPENPGP_DECIMAL_RADIX;
		remaining /= TOKEN_OPENPGP_DECIMAL_RADIX;

		serial_number[index - 1U] = (uint8_t)((high << TOKEN_OPENPGP_BCD_DIGIT_BITS) | low);
	}

	return 0;
}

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
int token_openpgp_take_device_id(const uint8_t *device_id, size_t length, uint8_t *serial_number)
{
	if (length < TOKEN_OPENPGP_SERIAL_NUMBER_SIZE) {
		return -EINVAL;
	}

	(void)memcpy(serial_number, &device_id[length - TOKEN_OPENPGP_SERIAL_NUMBER_SIZE],
		     TOKEN_OPENPGP_SERIAL_NUMBER_SIZE);

	return 0;
}

/**
 * @brief Set the serial number of the card, in its AID.
 *
 * @param serial_number Serial number, TOKEN_OPENPGP_SERIAL_NUMBER_SIZE bytes.
 */
void token_openpgp_set_serial_number(const uint8_t *serial_number)
{
	(void)memcpy(&token_openpgp_application_identifier[TOKEN_OPENPGP_AID_SERIAL_NUMBER_OFFSET],
		     serial_number, TOKEN_OPENPGP_SERIAL_NUMBER_SIZE);
}

/**
 * @brief The AID of the OpenPGP application, with the serial number of the card.
 *
 * @return TOKEN_OPENPGP_AID_SIZE bytes.
 */
const uint8_t *token_openpgp_aid(void)
{
	return token_openpgp_application_identifier;
}

/**
 * @brief Forget the state of the application in a session: a new session, or one that ends.
 *
 * @param session Application of the session.
 */
void token_openpgp_reset(struct token_openpgp_session *session)
{
	session->selected = false;
	session->user_pin_signature_verified = false;
	session->user_pin_verified = false;
	session->admin_pin_verified = false;
	session->certificate_occurrence = 0U;
}

/**
 * @brief SELECT: select the application by its DF name.
 *
 * The name is the AID or its first bytes, at least TOKEN_OPENPGP_AID_NAME_SIZE. Any other name
 * finds nothing and leaves the selection as it is. No response data: the host needs no FCI.
 *
 * @param session Application of the session.
 * @param command SELECT.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_select(struct token_openpgp_session *session,
				     const struct token_apdu_command *command)
{
	if ((command->parameter_1 != TOKEN_OPENPGP_SELECT_BY_NAME) ||
	    ((command->parameter_2 != TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE) &&
	     (command->parameter_2 != TOKEN_OPENPGP_SELECT_WITHOUT_RESPONSE))) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	if ((command->data_length < TOKEN_OPENPGP_AID_NAME_SIZE) ||
	    (command->data_length > TOKEN_OPENPGP_AID_SIZE) ||
	    (memcmp(command->data, token_openpgp_application_identifier, command->data_length) !=
	     0)) {
		return TOKEN_APDU_STATUS_NOT_FOUND;
	}

	session->selected = true;
	session->certificate_occurrence = 0U;

	return TOKEN_APDU_STATUS_SUCCESS;
}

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
int token_openpgp_track(struct token_openpgp_response *response, int result)
{
	switch (result) {
	case 0:
		if (response->health == TOKEN_OPENPGP_HEALTH_UNCHANGED) {
			response->health = TOKEN_OPENPGP_HEALTH_HEALTHY;
		}
		break;
	case -EIO:
	case -ENOSPC:
	case -EBADMSG:
		response->health = TOKEN_OPENPGP_HEALTH_FAULTY;
		break;
	default:
		break;
	}

	return result;
}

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
uint16_t token_openpgp_error_status_word(int result)
{
	switch (result) {
	case -EPERM:
		return TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED;
	case -ENOSPC:
		return TOKEN_APDU_STATUS_MEMORY_FAILURE;
	case -ENOENT:
		return TOKEN_APDU_STATUS_DATA_NOT_FOUND;
	case -EINVAL:
		return TOKEN_APDU_STATUS_WRONG_DATA;
	default:
		return TOKEN_APDU_STATUS_NO_PRECISE_DIAGNOSIS;
	}
}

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
					      uint16_t *status_word)
{
	const int result = token_openpgp_track(response, token_store_load());

	if (result != 0) {
		*status_word = token_openpgp_error_status_word(result);
		return NULL;
	}

	if (token_area_is_factory(token_store_area())) {
		*status_word = TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED;
		return NULL;
	}

	return token_store_area();
}

/**
 * @brief Status word of the presentation of a PIN.
 *
 * @param response Response of the command, whose health it notes.
 * @param result Result of token_pin_present().
 * @param outcome Outcome of token_pin_present(), on success.
 *
 * @return TOKEN_APDU_STATUS_SUCCESS for a right PIN, security status not satisfied for a wrong
 *         one, authentication blocked for a PIN blocked or not set, or the status word of the
 *         error.
 */
static uint16_t token_openpgp_presentation_status_word(struct token_openpgp_response *response,
						       int result, enum token_pin_outcome outcome)
{
	if (token_openpgp_track(response, result) != 0) {
		return token_openpgp_error_status_word(result);
	}

	switch (outcome) {
	case TOKEN_PIN_OUTCOME_RIGHT:
		return TOKEN_APDU_STATUS_SUCCESS;
	case TOKEN_PIN_OUTCOME_WRONG:
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	default:
		return TOKEN_APDU_STATUS_AUTHENTICATION_BLOCKED;
	}
}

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
			       enum security_log_pin_change change)
{
	int result;

	if (!token_area_pin_length_is_valid(pin, length)) {
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	result = token_openpgp_track(response, token_pin_set(pin, value, length));
	if (result != 0) {
		return token_openpgp_error_status_word(result);
	}

	security_log_record(SECURITY_LOG_EVENT_PIN_CHANGED, (uint8_t)token_pin_log_pin(pin),
			    (length == 0U) ? SECURITY_LOG_PIN_CHANGE_CLEARED : change, 0U);

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief VERIFY: present a PIN, read its state, or end its verification.
 *
 * P2 81 and 82 both present PW1, for a signature and for the other commands; 83 presents PW3.
 * Without data the command answers 9000 for a verified PIN and 63Cx otherwise, x the retries
 * left. P1 FF ends the verification. A wrong PIN, or a blocked one, also ends it.
 *
 * @param session Application of the session.
 * @param command VERIFY.
 * @param response Response of the command.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_verify(struct token_openpgp_session *session,
				     const struct token_apdu_command *command,
				     struct token_openpgp_response *response)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_BLOCKED;
	enum token_pin pin = TOKEN_PIN_USER;
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	const uint8_t *area;
	bool *verified;
	int result;

	switch (command->parameter_2) {
	case TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE:
		verified = &session->user_pin_signature_verified;
		break;
	case TOKEN_OPENPGP_REFERENCE_USER_PIN:
		verified = &session->user_pin_verified;
		break;
	case TOKEN_OPENPGP_REFERENCE_ADMIN_PIN:
		pin = TOKEN_PIN_ADMIN;
		verified = &session->admin_pin_verified;
		break;
	default:
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	if (command->parameter_1 == TOKEN_OPENPGP_VERIFY_RESET) {
		if (command->data_length != 0U) {
			return TOKEN_APDU_STATUS_WRONG_LENGTH;
		}
		*verified = false;
		return TOKEN_APDU_STATUS_SUCCESS;
	}

	if (command->parameter_1 != TOKEN_OPENPGP_VERIFY_PRESENT) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	area = token_openpgp_operational_area(response, &status_word);
	if (area == NULL) {
		return status_word;
	}

	if (command->data_length == 0U) {
		return *verified ? TOKEN_APDU_STATUS_SUCCESS
				 : (uint16_t)(TOKEN_APDU_STATUS_PIN_NOT_VERIFIED |
					      token_area_pin_retries(area, pin));
	}

	if (command->data_length > TOKEN_PIN_SIZE_MAX) {
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	result = token_pin_present(pin, command->data, command->data_length, &outcome);
	status_word = token_openpgp_presentation_status_word(response, result, outcome);
	*verified = (status_word == TOKEN_APDU_STATUS_SUCCESS);

	return status_word;
}

/**
 * @brief CHANGE REFERENCE DATA: the current PIN, then its new value.
 *
 * The card knows the length of the current PIN, so the data split there. A data field shorter
 * than the current PIN presents a wrong PIN. The verified states do not change.
 *
 * @param command CHANGE REFERENCE DATA.
 * @param response Response of the command.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_change_reference_data(const struct token_apdu_command *command,
						    struct token_openpgp_response *response)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_BLOCKED;
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	const uint8_t *area;
	enum token_pin pin;
	size_t current_length;
	int result;

	if (command->parameter_1 != TOKEN_OPENPGP_CHANGE_CURRENT_AND_NEW) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	switch (command->parameter_2) {
	case TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE:
		pin = TOKEN_PIN_USER;
		break;
	case TOKEN_OPENPGP_REFERENCE_ADMIN_PIN:
		pin = TOKEN_PIN_ADMIN;
		break;
	default:
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	area = token_openpgp_operational_area(response, &status_word);
	if (area == NULL) {
		return status_word;
	}

	current_length = MIN(token_area_pin_length(area, pin), command->data_length);
	result = token_pin_present(pin, command->data, current_length, &outcome);
	status_word = token_openpgp_presentation_status_word(response, result, outcome);
	if (status_word != TOKEN_APDU_STATUS_SUCCESS) {
		return status_word;
	}

	return token_openpgp_set_pin(
		response, pin,
		(command->data_length > current_length) ? &command->data[current_length] : NULL,
		command->data_length - current_length, SECURITY_LOG_PIN_CHANGE_CHANGED);
}

/**
 * @brief RESET RETRY COUNTER: a new PW1, after the resetting code (P1 00) or after PW3 (P1 02).
 *
 * The new PW1 has no wrong presentation: a blocked PW1 is unblocked. A resetting code that is not
 * set is blocked.
 *
 * @param session Application of the session.
 * @param command RESET RETRY COUNTER.
 * @param response Response of the command.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_reset_retry_counter(const struct token_openpgp_session *session,
						  const struct token_apdu_command *command,
						  struct token_openpgp_response *response)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_BLOCKED;
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	size_t code_length = 0U;
	const uint8_t *area;
	int result;

	if ((command->parameter_2 != TOKEN_OPENPGP_REFERENCE_USER_PIN_SIGNATURE) ||
	    ((command->parameter_1 != TOKEN_OPENPGP_RESET_WITH_RESETTING_CODE) &&
	     (command->parameter_1 != TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN))) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	area = token_openpgp_operational_area(response, &status_word);
	if (area == NULL) {
		return status_word;
	}

	if (command->parameter_1 == TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN) {
		if (!session->admin_pin_verified) {
			return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
		}
	} else {
		code_length = MIN(token_area_pin_length(area, TOKEN_PIN_RESETTING_CODE),
				  command->data_length);
		result = token_pin_present(TOKEN_PIN_RESETTING_CODE, command->data, code_length,
					   &outcome);
		status_word = token_openpgp_presentation_status_word(response, result, outcome);
		if (status_word != TOKEN_APDU_STATUS_SUCCESS) {
			return status_word;
		}
	}

	return token_openpgp_set_pin(
		response, TOKEN_PIN_USER,
		(command->data_length > code_length) ? &command->data[code_length] : NULL,
		command->data_length - code_length,
		(command->parameter_1 == TOKEN_OPENPGP_RESET_AFTER_ADMIN_PIN)
			? SECURITY_LOG_PIN_CHANGE_RESET_WITH_ADMIN_PIN
			: SECURITY_LOG_PIN_CHANGE_RESET_WITH_RESETTING_CODE);
}

/**
 * @brief TERMINATE DF: the factory reset of the card, after PW3 or with PW3 blocked, and always
 * after a confirmation of the user.
 *
 * GnuPG blocks PW3 with wrong PINs first, so that a forgotten PW3 still allows the reset; the
 * confirmation keeps a program of the host from erasing the keys that way alone. The verified
 * PINs of the session end with the reset.
 *
 * @param session Application of the session.
 * @param command TERMINATE DF, P1 P2 0000, without data.
 * @param confirmed The user confirmed the command.
 * @param response Response of the command: its confirmation before the user confirms.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_terminate_df(struct token_openpgp_session *session,
					   const struct token_apdu_command *command, bool confirmed,
					   struct token_openpgp_response *response)
{
	uint16_t status_word = TOKEN_APDU_STATUS_SUCCESS;
	const uint8_t *area;
	int result;

	if ((command->parameter_1 != 0U) || (command->parameter_2 != 0U)) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	area = token_openpgp_operational_area(response, &status_word);
	if (area == NULL) {
		return status_word;
	}

	if (!session->admin_pin_verified && (token_area_pin_retries(area, TOKEN_PIN_ADMIN) != 0U)) {
		return TOKEN_APDU_STATUS_SECURITY_STATUS_NOT_SATISFIED;
	}

	if (command->data_length != 0U) {
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	if (!confirmed) {
		response->confirmation = TOKEN_OPENPGP_CONFIRMATION_FACTORY_RESET;
		return TOKEN_APDU_STATUS_SUCCESS;
	}

	session->user_pin_signature_verified = false;
	session->user_pin_verified = false;
	session->admin_pin_verified = false;
	session->certificate_occurrence = 0U;

	result = token_openpgp_track(response, token_lifecycle_terminate());

	return (result == 0) ? TOKEN_APDU_STATUS_SUCCESS : token_openpgp_error_status_word(result);
}

/**
 * @brief ACTIVATE FILE: a terminated card back to its factory state. Any other card is left as it
 * is.
 *
 * @param command ACTIVATE FILE, P1 P2 0000, without data.
 * @param response Response of the command.
 *
 * @return Status word.
 */
static uint16_t token_openpgp_activate_file(const struct token_apdu_command *command,
					    struct token_openpgp_response *response)
{
	int result;

	if ((command->parameter_1 != 0U) || (command->parameter_2 != 0U)) {
		return TOKEN_APDU_STATUS_WRONG_PARAMETERS;
	}

	if (command->data_length != 0U) {
		return TOKEN_APDU_STATUS_WRONG_LENGTH;
	}

	result = token_openpgp_track(response, token_lifecycle_activate());

	return (result == 0) ? TOKEN_APDU_STATUS_SUCCESS : token_openpgp_error_status_word(result);
}

/**
 * @brief Whether the card is terminated.
 *
 * Not a part of the health: an area that cannot be read is not terminated, and the commands that
 * need it end with its error.
 *
 * @return true for a terminating or terminated card.
 */
static bool token_openpgp_is_terminated(void)
{
	return (token_store_load() == 0) && token_area_is_terminated(token_store_area());
}

/**
 * @brief Run a whole command, before or after the confirmation of the user.
 *
 * @param session Application of the session.
 * @param command The command.
 * @param confirmed The user confirmed the command.
 * @param[in,out] response Buffer of the response, then its length, status word and health, or
 *                confirmation.
 */
static void token_openpgp_dispatch(struct token_openpgp_session *session,
				   const struct token_apdu_command *command, bool confirmed,
				   struct token_openpgp_response *response)
{
	response->length = 0U;
	response->health = TOKEN_OPENPGP_HEALTH_UNCHANGED;
	response->confirmation = TOKEN_OPENPGP_CONFIRMATION_NONE;

	if (command->instruction == TOKEN_OPENPGP_INSTRUCTION_SELECT) {
		response->status_word = token_openpgp_select(session, command);
		if ((response->status_word == TOKEN_APDU_STATUS_SUCCESS) &&
		    token_openpgp_is_terminated()) {
			response->status_word = TOKEN_APDU_STATUS_TERMINATED;
		}
		return;
	}

	if (!session->selected) {
		response->status_word = TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED;
		return;
	}

	/* A terminated card takes ACTIVATE FILE only. */
	if (token_openpgp_is_terminated()) {
		response->status_word =
			(command->instruction == TOKEN_OPENPGP_INSTRUCTION_ACTIVATE_FILE)
				? token_openpgp_activate_file(command, response)
				: TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED;
		return;
	}

	switch (command->instruction) {
	case TOKEN_OPENPGP_INSTRUCTION_VERIFY:
		response->status_word = token_openpgp_verify(session, command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_CHANGE_REFERENCE_DATA:
		response->status_word = token_openpgp_change_reference_data(command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_RESET_RETRY_COUNTER:
		response->status_word =
			token_openpgp_reset_retry_counter(session, command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_GET_DATA:
		response->status_word = token_openpgp_get_data(session, command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_GET_NEXT_DATA:
		response->status_word = token_openpgp_get_next_data(session, command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_SELECT_DATA:
		response->status_word = token_openpgp_select_data(session, command);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_PUT_DATA:
		response->status_word = token_openpgp_put_data(session, command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_IMPORT_KEY:
		response->status_word = token_openpgp_import_key(session, command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_GENERATE:
		response->status_word = token_openpgp_generate(session, command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_GET_CHALLENGE:
		response->status_word = token_openpgp_get_challenge(command, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_PERFORM_SECURITY_OPERATION:
		response->status_word = token_openpgp_perform_security_operation(
			session, command, confirmed, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_INTERNAL_AUTHENTICATE:
		response->status_word =
			token_openpgp_internal_authenticate(session, command, confirmed, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_TERMINATE_DF:
		response->status_word =
			token_openpgp_terminate_df(session, command, confirmed, response);
		break;
	case TOKEN_OPENPGP_INSTRUCTION_ACTIVATE_FILE:
		response->status_word = token_openpgp_activate_file(command, response);
		break;
	default:
		response->status_word = TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED;
		break;
	}
}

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
			  struct token_openpgp_response *response)
{
	token_openpgp_dispatch(session, command, false, response);
}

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
				    struct token_openpgp_response *response)
{
	token_openpgp_dispatch(session, command, true, response);
}
