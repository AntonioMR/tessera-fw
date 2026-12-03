/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the OpenPGP card application, its AID and its selection.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "fake_crypto.h"
#include "token_apdu.h"
#include "token_openpgp.h"
#include "token_store.h"

/* Instruction of the application that the tests send after SELECT: GET DATA. */
#define TEST_INSTRUCTION_GET_DATA 0xCAU

/* Serial number of the card in the tests. */
static const uint8_t test_serial_number[TOKEN_OPENPGP_SERIAL_NUMBER_SIZE] = {0x12, 0x34, 0x56,
									     0x78};

/* The AID of the card with test_serial_number. */
static const uint8_t test_aid[TOKEN_OPENPGP_AID_SIZE] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01,
							 0x03, 0x04, 0xFF, 0xFF, 0x12, 0x34,
							 0x56, 0x78, 0x00, 0x00};

/* Application of the session of the tests. */
static struct token_openpgp_session test_session;

/* Response buffer of the tests. */
static uint8_t test_data[TOKEN_APDU_DATA_SIZE_MAX];

/**
 * @brief Run a command of the application.
 *
 * @param instruction Instruction.
 * @param parameter_1 P1.
 * @param parameter_2 P2.
 * @param data Data field, NULL without data.
 * @param data_length Length of the data field.
 *
 * @return Status word of the response.
 */
static uint16_t test_handle(uint8_t instruction, uint8_t parameter_1, uint8_t parameter_2,
			    const uint8_t *data, size_t data_length)
{
	const struct token_apdu_command command = {
		.instruction = instruction,
		.parameter_1 = parameter_1,
		.parameter_2 = parameter_2,
		.data = data,
		.data_length = data_length,
		.expected_length = TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX,
	};
	struct token_openpgp_response response = {
		.data = test_data,
		.size = sizeof(test_data),
		.length = 1U,
	};

	token_openpgp_handle(&test_session, &command, &response);
	zassert_equal(response.length, 0U);

	return response.status_word;
}

/**
 * @brief SELECT by DF name.
 *
 * @param name DF name.
 * @param length Length of the name.
 *
 * @return Status word of the response.
 */
static uint16_t test_select(const uint8_t *name, size_t length)
{
	return test_handle(TOKEN_OPENPGP_INSTRUCTION_SELECT, TOKEN_OPENPGP_SELECT_BY_NAME,
			   TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE, name, length);
}

/**
 * @brief Before each test: the serial number of the tests, and a new session.
 *
 * @param fixture Unused.
 */
static void openpgp_before(void *fixture)
{
	ARG_UNUSED(fixture);

	/* A card in its factory state, whatever an earlier suite left. */
	fake_crypto_reset();
	token_store_forget();
	token_openpgp_set_serial_number(test_serial_number);
	token_openpgp_reset(&test_session);
}

ZTEST_SUITE(token_openpgp, NULL, NULL, openpgp_before, NULL, NULL);

/** @verifies FR-04 */
ZTEST(token_openpgp, test_product_serial_number_is_written_in_bcd)
{
	static const uint8_t label[] = {0x12, 0x34, 0x56, 0x78};
	static const uint8_t one[] = {0x00, 0x00, 0x00, 0x01};
	static const uint8_t largest[] = {0x99, 0x99, 0x99, 0x99};
	uint8_t serial_number[TOKEN_OPENPGP_SERIAL_NUMBER_SIZE];

	zassert_ok(token_openpgp_encode_product_serial_number(12345678U, serial_number));
	zassert_mem_equal(serial_number, label, sizeof(label));
	zassert_ok(token_openpgp_encode_product_serial_number(1U, serial_number));
	zassert_mem_equal(serial_number, one, sizeof(one));
	zassert_ok(token_openpgp_encode_product_serial_number(
		TOKEN_OPENPGP_PRODUCT_SERIAL_NUMBER_MAX, serial_number));
	zassert_mem_equal(serial_number, largest, sizeof(largest));

	/* Nine digits: nothing written. */
	zassert_equal(token_openpgp_encode_product_serial_number(
			      TOKEN_OPENPGP_PRODUCT_SERIAL_NUMBER_MAX + 1U, serial_number),
		      -ERANGE);
	zassert_mem_equal(serial_number, largest, sizeof(largest));
}

/** @verifies FR-04 */
ZTEST(token_openpgp, test_serial_number_from_the_device_id)
{
	/* The FICR device ID of the nRF52840, as HWINFO gives it: 8 bytes, big-endian. */
	static const uint8_t device_id[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	static const uint8_t low_32_bits[] = {0x89, 0xAB, 0xCD, 0xEF};
	uint8_t serial_number[TOKEN_OPENPGP_SERIAL_NUMBER_SIZE] = {0};

	zassert_ok(token_openpgp_take_device_id(device_id, sizeof(device_id), serial_number));
	zassert_mem_equal(serial_number, low_32_bits, sizeof(low_32_bits));

	/* A shorter device ID: nothing written. */
	zassert_equal(token_openpgp_take_device_id(device_id, TOKEN_OPENPGP_SERIAL_NUMBER_SIZE - 1U,
						   serial_number),
		      -EINVAL);
	zassert_mem_equal(serial_number, low_32_bits, sizeof(low_32_bits));
}

/** @verifies FR-04 */
ZTEST(token_openpgp, test_aid_carries_the_serial_number)
{
	zassert_mem_equal(token_openpgp_aid(), test_aid, sizeof(test_aid));
}

/** @verifies FR-04 */
ZTEST(token_openpgp, test_select_by_the_first_bytes_of_the_aid)
{
	static const size_t lengths[] = {TOKEN_OPENPGP_AID_NAME_SIZE, 8U, 10U, 14U,
					 TOKEN_OPENPGP_AID_SIZE};

	for (size_t index = 0U; index < ARRAY_SIZE(lengths); index++) {
		token_openpgp_reset(&test_session);
		zassert_equal(test_select(test_aid, lengths[index]), TOKEN_APDU_STATUS_SUCCESS,
			      "%u bytes", (unsigned int)lengths[index]);
		zassert_true(test_session.selected);
	}

	/* Without response data. */
	token_openpgp_reset(&test_session);
	zassert_equal(test_handle(TOKEN_OPENPGP_INSTRUCTION_SELECT, TOKEN_OPENPGP_SELECT_BY_NAME,
				  TOKEN_OPENPGP_SELECT_WITHOUT_RESPONSE, test_aid,
				  TOKEN_OPENPGP_AID_NAME_SIZE),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_true(test_session.selected);
}

/** @verifies FR-04 */
ZTEST(token_openpgp, test_select_of_another_application_finds_nothing)
{
	/* The PIV application, which OpenSC looks for. */
	static const uint8_t piv[] = {0xA0, 0x00, 0x00, 0x03, 0x08};
	uint8_t other_serial_number[TOKEN_OPENPGP_AID_SIZE];
	uint8_t longer[TOKEN_OPENPGP_AID_SIZE + 1U];

	(void)memcpy(other_serial_number, test_aid, sizeof(test_aid));
	other_serial_number[TOKEN_OPENPGP_AID_SERIAL_NUMBER_OFFSET]++;
	(void)memcpy(longer, test_aid, sizeof(test_aid));
	longer[TOKEN_OPENPGP_AID_SIZE] = 0x00U;

	zassert_equal(test_select(piv, sizeof(piv)), TOKEN_APDU_STATUS_NOT_FOUND);
	zassert_equal(test_select(other_serial_number, sizeof(other_serial_number)),
		      TOKEN_APDU_STATUS_NOT_FOUND);
	zassert_equal(test_select(test_aid, TOKEN_OPENPGP_AID_NAME_SIZE - 1U),
		      TOKEN_APDU_STATUS_NOT_FOUND);
	zassert_equal(test_select(longer, sizeof(longer)), TOKEN_APDU_STATUS_NOT_FOUND);
	zassert_equal(test_select(NULL, 0U), TOKEN_APDU_STATUS_NOT_FOUND);
	zassert_false(test_session.selected);

	/* A selected application stays selected. */
	zassert_equal(test_select(test_aid, TOKEN_OPENPGP_AID_NAME_SIZE),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_select(piv, sizeof(piv)), TOKEN_APDU_STATUS_NOT_FOUND);
	zassert_true(test_session.selected);
}

/** @verifies SW-06 */
ZTEST(token_openpgp, test_select_with_wrong_parameters_is_refused)
{
	zassert_equal(test_handle(TOKEN_OPENPGP_INSTRUCTION_SELECT, 0x00U,
				  TOKEN_OPENPGP_SELECT_FIRST_OCCURRENCE, test_aid,
				  TOKEN_OPENPGP_AID_NAME_SIZE),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_handle(TOKEN_OPENPGP_INSTRUCTION_SELECT, TOKEN_OPENPGP_SELECT_BY_NAME,
				  0x02U, test_aid, TOKEN_OPENPGP_AID_NAME_SIZE),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_false(test_session.selected);
}

/** @verifies SW-06 */
ZTEST(token_openpgp, test_other_instructions_are_not_supported)
{
	zassert_equal(test_handle(TEST_INSTRUCTION_GET_DATA, 0x00U, 0x6EU, NULL, 0U),
		      TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
	zassert_equal(test_select(test_aid, TOKEN_OPENPGP_AID_NAME_SIZE),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_handle(0xFFU, 0x00U, 0x00U, NULL, 0U),
		      TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
}

ZTEST(token_openpgp, test_reset_ends_the_selection)
{
	zassert_equal(test_select(test_aid, TOKEN_OPENPGP_AID_NAME_SIZE),
		      TOKEN_APDU_STATUS_SUCCESS);
	token_openpgp_reset(&test_session);
	zassert_false(test_session.selected);
}
