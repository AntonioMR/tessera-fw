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
 * See token_openpgp.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "token_apdu.h"
#include "token_openpgp.h"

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

	return TOKEN_APDU_STATUS_SUCCESS;
}

/**
 * @brief Run a whole command.
 *
 * @param session Application of the session.
 * @param command The command.
 * @param[in,out] response Buffer of the response, then its length and status word.
 */
void token_openpgp_handle(struct token_openpgp_session *session,
			  const struct token_apdu_command *command,
			  struct token_openpgp_response *response)
{
	response->length = 0U;

	if (command->instruction == TOKEN_OPENPGP_INSTRUCTION_SELECT) {
		response->status_word = token_openpgp_select(session, command);
		return;
	}

	response->status_word = TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED;
}
