/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the answer to reset and the APDU level of a session (short
 * APDUs, classes, command chaining, responses in parts with GET RESPONSE).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/token.h>

#include "token_apdu.h"

/* Initial character TS of the direct convention (ISO/IEC 7816-3). */
#define TEST_ATR_DIRECT_CONVENTION 0x3BU

/* Mask of the number of historical bytes in T0, and of the protocol in TDi. */
#define TEST_ATR_LOW_NIBBLE 0x0FU

/* Bits of TDi (and T0) that announce TAi+1, TBi+1, TCi+1 and TDi+1. */
#define TEST_ATR_TA_PRESENT 0x10U
#define TEST_ATR_TB_PRESENT 0x20U
#define TEST_ATR_TC_PRESENT 0x40U
#define TEST_ATR_TD_PRESENT 0x80U

/* Protocol T=1. */
#define TEST_ATR_PROTOCOL_T1 1U

/* Offset of the status indicator in the ATR: its last three historical bytes, before TCK. */
#define TEST_ATR_STATUS_INDICATOR_OFFSET (TOKEN_APDU_ANSWER_TO_RESET_SIZE - 4U)

/* Status indicator: operational, with TERMINATE DF and ACTIVATE FILE. */
#define TEST_ATR_STATUS_OPERATIONAL 0x05U

/* Instruction of the commands of the tests: PUT DATA, which takes data. */
#define TEST_INSTRUCTION 0xDAU

/* Second instruction of the tests: GET DATA. */
#define TEST_OTHER_INSTRUCTION 0xCAU

/* Data bytes of a piece of a chain in the tests. */
#define TEST_PIECE_SIZE 200U

/* Status word of a complete response in the tests. */
#define TEST_STATUS_WORD TOKEN_APDU_STATUS_SUCCESS

/* APDU level of the session of the tests. */
static struct token_apdu_session test_session;

/* Command APDU being built. */
static uint8_t test_apdu[TOKEN_COMMAND_SIZE_MAX + 1U];

/* Whole command given by the APDU level. */
static struct token_apdu_command test_command;

/* Answer buffer of the tests. */
static uint8_t test_answer[TOKEN_ANSWER_SIZE_MAX];

/* Length of test_answer. */
static size_t test_answer_length;

/* Response data of the application in the tests, and the data read back in parts. */
static uint8_t test_data[TOKEN_APDU_DATA_SIZE_MAX];
static uint8_t test_read_back[TOKEN_APDU_DATA_SIZE_MAX];

/**
 * @brief Interface bytes announced by a T0 or TDi byte.
 *
 * @param indicator T0 or TDi.
 *
 * @return Number of TAi+1, TBi+1, TCi+1 and TDi+1 bytes that follow.
 */
static size_t test_interface_byte_count(uint8_t indicator)
{
	size_t count = 0U;

	count += ((indicator & TEST_ATR_TA_PRESENT) != 0U) ? 1U : 0U;
	count += ((indicator & TEST_ATR_TB_PRESENT) != 0U) ? 1U : 0U;
	count += ((indicator & TEST_ATR_TC_PRESENT) != 0U) ? 1U : 0U;
	count += ((indicator & TEST_ATR_TD_PRESENT) != 0U) ? 1U : 0U;

	return count;
}

/**
 * @brief Build a command APDU in test_apdu.
 *
 * @param class_byte Class.
 * @param instruction Instruction.
 * @param data_length Length of the data field, 0 for none. The data are a counting pattern from
 *                    first.
 * @param first First byte of the data.
 * @param expected Le byte, or -1 without Le.
 *
 * @return Length of the APDU.
 */
static size_t test_build(uint8_t class_byte, uint8_t instruction, size_t data_length, uint8_t first,
			 int expected)
{
	size_t length = TOKEN_APDU_HEADER_SIZE;

	test_apdu[0] = class_byte;
	test_apdu[1] = instruction;
	test_apdu[2] = 0x01U;
	test_apdu[3] = 0x02U;

	if (data_length != 0U) {
		test_apdu[length] = (uint8_t)data_length;
		length++;
		for (size_t index = 0U; index < data_length; index++) {
			test_apdu[length] = (uint8_t)(first + index);
			length++;
		}
	}

	if (expected >= 0) {
		test_apdu[length] = (uint8_t)expected;
		length++;
	}

	return length;
}

/**
 * @brief Give a command APDU to the APDU level.
 *
 * @param apdu Command APDU.
 * @param length Length of the command APDU.
 *
 * @return What the APDU level did with the command.
 */
static enum token_apdu_reception test_receive(const uint8_t *apdu, size_t length)
{
	(void)memset(&test_command, 0xA5, sizeof(test_command));

	return token_apdu_receive(&test_session, apdu, length, &test_command, test_answer,
				  sizeof(test_answer), &test_answer_length);
}

/**
 * @brief Give a command APDU that the APDU level must answer with a bare status word.
 *
 * @param apdu Command APDU.
 * @param length Length of the command APDU.
 *
 * @return Status word of the answer.
 */
static uint16_t test_status_word(const uint8_t *apdu, size_t length)
{
	zassert_equal(test_receive(apdu, length), TOKEN_APDU_RECEPTION_ANSWERED);
	zassert_equal(test_answer_length, TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(test_answer);
}

/**
 * @brief Give a command APDU that must reach the application as a whole command.
 *
 * @param apdu Command APDU.
 * @param length Length of the command APDU.
 */
static void test_expect_command(const uint8_t *apdu, size_t length)
{
	zassert_equal(test_receive(apdu, length), TOKEN_APDU_RECEPTION_COMMAND);
	zassert_equal(test_answer_length, 0U);
}

/**
 * @brief Answer the whole command with the first bytes of test_data, as the application does.
 *
 * @param status_word Status word of the application.
 * @param length Length of the response data.
 */
static void test_respond(uint16_t status_word, size_t length)
{
	(void)memcpy(token_apdu_response_buffer(&test_session), test_data, length);
	test_answer_length = token_apdu_respond(&test_session, &test_command, status_word, length,
						test_answer, sizeof(test_answer));
}

/**
 * @brief Status word at the end of the answer.
 *
 * @return Status word.
 */
static uint16_t test_answer_status_word(void)
{
	zassert_true(test_answer_length >= TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(&test_answer[test_answer_length - TOKEN_APDU_STATUS_WORD_SIZE]);
}

/**
 * @brief Send GET RESPONSE and append its data to test_read_back.
 *
 * @param expected Le byte.
 * @param[in,out] offset Bytes read back so far.
 *
 * @return Status word of the answer.
 */
static uint16_t test_get_response(uint8_t expected, size_t *offset)
{
	const uint8_t get_response[] = {0x00, TOKEN_APDU_INSTRUCTION_GET_RESPONSE, 0x00, 0x00,
					expected};
	size_t data_length;

	zassert_equal(test_receive(get_response, sizeof(get_response)),
		      TOKEN_APDU_RECEPTION_ANSWERED);
	data_length = test_answer_length - TOKEN_APDU_STATUS_WORD_SIZE;
	zassert_true((*offset + data_length) <= sizeof(test_read_back));
	(void)memcpy(&test_read_back[*offset], test_answer, data_length);
	*offset += data_length;

	return test_answer_status_word();
}

/**
 * @brief Check that a buffer holds zeros only.
 *
 * @param buffer Buffer.
 * @param size Size of the buffer.
 *
 * @return true if every byte is zero.
 */
static bool test_is_erased(const uint8_t *buffer, size_t size)
{
	for (size_t index = 0U; index < size; index++) {
		if (buffer[index] != 0U) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Before each test: a new session, and a counting pattern as response data.
 *
 * @param fixture Unused.
 */
static void apdu_before(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)memset(&test_session, 0, sizeof(test_session));
	token_apdu_reset(&test_session);
	(void)memset(test_answer, 0, sizeof(test_answer));
	(void)memset(test_read_back, 0, sizeof(test_read_back));
	test_answer_length = 0U;
	for (size_t index = 0U; index < sizeof(test_data); index++) {
		test_data[index] = (uint8_t)(index * 7U + 1U);
	}
}

ZTEST_SUITE(token_apdu, NULL, NULL, apdu_before, NULL, NULL);

/** @verifies SW-06 */
ZTEST(token_apdu, test_answer_to_reset_is_well_formed)
{
	uint8_t atr[TOKEN_ANSWER_SIZE_MAX];
	const size_t atr_length = token_apdu_write_answer_to_reset(atr, sizeof(atr));
	uint8_t check = 0U;
	size_t interface_bytes = 0U;
	size_t offset = 1U;
	uint8_t indicator;
	size_t historical_bytes;

	zassert_equal(atr_length, TOKEN_APDU_ANSWER_TO_RESET_SIZE);
	zassert_equal(atr[0], TEST_ATR_DIRECT_CONVENTION);

	/* Walk T0, then each TDi: the interface bytes they announce. */
	indicator = atr[offset];
	historical_bytes = indicator & TEST_ATR_LOW_NIBBLE;
	offset++;
	while (true) {
		const size_t count = test_interface_byte_count(indicator);

		interface_bytes += count;
		offset += count;
		if ((indicator & TEST_ATR_TD_PRESENT) == 0U) {
			break;
		}
		indicator = atr[offset - 1U];
		/* Every TDi announces T=1: no T=0, which the CCID interface does not offer. */
		zassert_equal(indicator & TEST_ATR_LOW_NIBBLE, TEST_ATR_PROTOCOL_T1);
	}

	/* TS, T0, the interface bytes, the historical bytes and TCK. */
	zassert_equal(atr_length, 1U + 1U + interface_bytes + historical_bytes + 1U);

	/* TCK: the exclusive or from T0 to TCK is zero. */
	for (size_t index = 1U; index < atr_length; index++) {
		check ^= atr[index];
	}
	zassert_equal(check, 0U);
}

/** @verifies FR-04 */
ZTEST(token_apdu, test_answer_to_reset_announces_the_life_cycle_commands)
{
	uint8_t atr[TOKEN_ANSWER_SIZE_MAX];

	zassert_equal(token_apdu_write_answer_to_reset(atr, sizeof(atr)),
		      TOKEN_APDU_ANSWER_TO_RESET_SIZE);

	/* Status indicator 05, then 9000: GnuPG allows its factory-reset. */
	zassert_equal(atr[TEST_ATR_STATUS_INDICATOR_OFFSET], TEST_ATR_STATUS_OPERATIONAL);
	zassert_equal(sys_get_be16(&atr[TEST_ATR_STATUS_INDICATOR_OFFSET + 1U]),
		      TOKEN_APDU_STATUS_SUCCESS);
}

ZTEST(token_apdu, test_answer_to_reset_does_not_overflow)
{
	(void)memset(test_answer, 0xA5, sizeof(test_answer));

	zassert_equal(
		token_apdu_write_answer_to_reset(test_answer, TOKEN_APDU_ANSWER_TO_RESET_SIZE - 1U),
		0U);
	zassert_equal(test_answer[0], 0xA5U);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_command_shorter_than_its_header_has_a_wrong_length)
{
	static const uint8_t command[] = {0x00, 0xA4, 0x04};

	for (size_t length = 0U; length < TOKEN_APDU_HEADER_SIZE; length++) {
		zassert_equal(test_status_word(command, length), TOKEN_APDU_STATUS_WRONG_LENGTH);
	}
	zassert_equal(test_status_word(NULL, 0U), TOKEN_APDU_STATUS_WRONG_LENGTH);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_cases_of_the_short_apdus)
{
	size_t length;

	/* Case 1: the header only. */
	length = test_build(0x00, TEST_INSTRUCTION, 0U, 0U, -1);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.instruction, TEST_INSTRUCTION);
	zassert_equal(test_command.parameter_1, 0x01U);
	zassert_equal(test_command.parameter_2, 0x02U);
	zassert_is_null(test_command.data);
	zassert_equal(test_command.data_length, 0U);
	zassert_equal(test_command.expected_length, 0U);

	/* Case 2: Le, 00 for 256. */
	length = test_build(0x00, TEST_INSTRUCTION, 0U, 0U, 0x10);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, 0U);
	zassert_equal(test_command.expected_length, 0x10U);
	length = test_build(0x00, TEST_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.expected_length, TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX);

	/* Case 3: Lc and its data. */
	length = test_build(0x00, TEST_INSTRUCTION, 3U, 0x40U, -1);
	test_expect_command(test_apdu, length);
	zassert_equal_ptr(test_command.data, &test_apdu[TOKEN_APDU_HEADER_SIZE + 1U]);
	zassert_equal(test_command.data_length, 3U);
	zassert_equal(test_command.expected_length, 0U);

	/* Case 4: Lc, its data and Le. */
	length = test_build(0x00, TEST_INSTRUCTION, 3U, 0x40U, 0x20);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, 3U);
	zassert_equal(test_command.expected_length, 0x20U);
	length = test_build(0x00, TEST_INSTRUCTION, 3U, 0x40U, 0x00);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.expected_length, TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX);

	/* The longest one. */
	length = test_build(0x00, TEST_INSTRUCTION, TOKEN_APDU_SHORT_DATA_SIZE_MAX, 0U, 0x00);
	zassert_equal(length, TOKEN_COMMAND_SIZE_MAX);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, TOKEN_APDU_SHORT_DATA_SIZE_MAX);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_lengths_that_do_not_match_lc_are_wrong)
{
	/* Extended Le, and extended Lc: the first byte of the body is 00. */
	static const uint8_t extended_le[] = {0x00, 0xCA, 0x00, 0x6E, 0x00, 0x01, 0x00};
	static const uint8_t extended_lc[] = {0x00, 0xDA, 0x00, 0x5E, 0x00, 0x00, 0x01, 0x41};
	/* Lc 00, which would announce no data, then Le. */
	static const uint8_t empty_lc[] = {0x00, 0xCA, 0x00, 0x6E, 0x00, 0x00};
	size_t length;

	zassert_equal(test_status_word(extended_le, sizeof(extended_le)),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_status_word(extended_lc, sizeof(extended_lc)),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_status_word(empty_lc, sizeof(empty_lc)), TOKEN_APDU_STATUS_WRONG_LENGTH);

	/* Lc 3 with one byte missing, and a byte after Le. */
	length = test_build(0x00, TEST_INSTRUCTION, 3U, 0x40U, -1);
	zassert_equal(test_status_word(test_apdu, length - 1U), TOKEN_APDU_STATUS_WRONG_LENGTH);
	length = test_build(0x00, TEST_INSTRUCTION, 3U, 0x40U, 0x00);
	test_apdu[length] = 0x00U;
	zassert_equal(test_status_word(test_apdu, length + 1U), TOKEN_APDU_STATUS_WRONG_LENGTH);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_classes_other_than_00_and_10_are_refused)
{
	static const uint8_t secure_messaging[] = {0x04U, 0x08U, 0x0CU, 0x1CU};
	static const uint8_t others[] = {0x01U, 0x20U, 0x40U, 0x80U, 0x90U, 0xFFU};
	size_t length;

	for (size_t index = 0U; index < ARRAY_SIZE(secure_messaging); index++) {
		length = test_build(secure_messaging[index], TEST_INSTRUCTION, 1U, 0U, -1);
		zassert_equal(test_status_word(test_apdu, length),
			      TOKEN_APDU_STATUS_SECURE_MESSAGING_NOT_SUPPORTED, "class 0x%02x",
			      secure_messaging[index]);
	}

	for (size_t index = 0U; index < ARRAY_SIZE(others); index++) {
		length = test_build(others[index], TEST_INSTRUCTION, 1U, 0U, -1);
		zassert_equal(test_status_word(test_apdu, length),
			      TOKEN_APDU_STATUS_CLASS_NOT_SUPPORTED, "class 0x%02x", others[index]);
	}
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_chain_is_gathered_into_one_command)
{
	size_t length;

	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, TEST_PIECE_SIZE, 0U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, TEST_PIECE_SIZE,
			    (uint8_t)TEST_PIECE_SIZE, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);

	/* The last piece, without the chaining bit, ends the chain with its own Le. */
	length = test_build(0x00, TEST_INSTRUCTION, 100U, (uint8_t)(2U * TEST_PIECE_SIZE), 0x00);
	test_expect_command(test_apdu, length);

	zassert_equal(test_command.instruction, TEST_INSTRUCTION);
	zassert_equal(test_command.data_length, 2U * TEST_PIECE_SIZE + 100U);
	zassert_equal(test_command.expected_length, TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX);
	for (size_t index = 0U; index < test_command.data_length; index++) {
		zassert_equal(test_command.data[index], (uint8_t)index, "byte %u",
			      (unsigned int)index);
	}
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_chain_holds_at_most_the_longest_data)
{
	size_t length;

	/* Three pieces of 255 bytes and a last one of 3: 768 bytes. */
	for (int piece = 0; piece < 3; piece++) {
		length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION,
				    TOKEN_APDU_SHORT_DATA_SIZE_MAX, 0U, -1);
		zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	}
	length = test_build(0x00, TEST_INSTRUCTION, 3U, 0U, -1);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, TOKEN_APDU_DATA_SIZE_MAX);
	test_respond(TEST_STATUS_WORD, 0U);

	/* One byte more is a wrong length, and drops the chain. */
	for (int piece = 0; piece < 3; piece++) {
		length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION,
				    TOKEN_APDU_SHORT_DATA_SIZE_MAX, 0U, -1);
		zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	}
	length = test_build(0x00, TEST_INSTRUCTION, 4U, 0U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_WRONG_LENGTH);

	/* The same piece again is a command of its own. */
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, 4U);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_another_command_breaks_the_chain)
{
	size_t length;

	/* Another instruction. */
	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, 10U, 0U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_LAST_COMMAND_EXPECTED);

	/* The chain is gone: the next command runs alone. */
	length = test_build(0x00, TEST_INSTRUCTION, 5U, 0U, -1);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, 5U);
	test_respond(TEST_STATUS_WORD, 0U);

	/* Other parameters. */
	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, 10U, 0U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	length = test_build(0x00, TEST_INSTRUCTION, 5U, 0U, -1);
	test_apdu[TOKEN_APDU_PARAMETER_2_OFFSET]++;
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_LAST_COMMAND_EXPECTED);

	/* The right last piece now comes too late: the 10 bytes of the chain are gone. */
	test_apdu[TOKEN_APDU_PARAMETER_2_OFFSET]--;
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, 5U);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_malformed_piece_drops_the_chain)
{
	static const uint8_t short_command[] = {0x10, TEST_INSTRUCTION, 0x01};
	size_t length;

	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, 10U, 0U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_status_word(short_command, sizeof(short_command)),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);

	length = test_build(0x00, TEST_INSTRUCTION, 5U, 0U, -1);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, 5U);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_get_response_is_never_part_of_a_chain)
{
	static const uint8_t chained_get_response[] = {0x10, TOKEN_APDU_INSTRUCTION_GET_RESPONSE,
						       0x00, 0x00, 0x00};
	static const uint8_t get_response[] = {0x00, TOKEN_APDU_INSTRUCTION_GET_RESPONSE, 0x00,
					       0x00, 0x00};
	size_t length;

	zassert_equal(test_status_word(chained_get_response, sizeof(chained_get_response)),
		      TOKEN_APDU_STATUS_CLASS_NOT_SUPPORTED);

	/* GET RESPONSE in the middle of a chain breaks it. */
	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, 10U, 0U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_status_word(get_response, sizeof(get_response)),
		      TOKEN_APDU_STATUS_LAST_COMMAND_EXPECTED);
	length = test_build(0x00, TEST_INSTRUCTION, 5U, 0U, -1);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, 5U);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_long_response_comes_in_parts)
{
	const size_t response_length = 600U;
	size_t offset;
	size_t length;

	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, response_length);

	/* 256 bytes, and 61 00: 256 or more left. */
	zassert_equal(test_answer_length,
		      TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX + TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_equal(test_answer_status_word(), 0x6100U);
	(void)memcpy(test_read_back, test_answer, TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX);
	offset = TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX;

	/* 256 bytes more, and 61 58: 88 left. */
	zassert_equal(test_get_response(0x00, &offset), 0x6158U);
	zassert_equal(test_get_response(0x00, &offset), TEST_STATUS_WORD);
	zassert_equal(offset, response_length);
	zassert_mem_equal(test_read_back, test_data, response_length);

	/* Nothing left. */
	zassert_equal(test_get_response(0x00, &offset), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_parts_follow_le)
{
	size_t offset;
	size_t length;

	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x10);
	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, 50U);

	zassert_equal(test_answer_length, 16U + TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_equal(test_answer_status_word(), 0x6122U);
	(void)memcpy(test_read_back, test_answer, 16U);
	offset = 16U;

	zassert_equal(test_get_response(0x10, &offset), 0x6112U);
	zassert_equal(test_get_response(0x00, &offset), TEST_STATUS_WORD);
	zassert_equal(offset, 50U);
	zassert_mem_equal(test_read_back, test_data, 50U);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_response_without_le_comes_in_parts_of_256_bytes)
{
	size_t length;

	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, -1);
	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, 300U);

	zassert_equal(test_answer_length,
		      TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX + TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_equal(test_answer_status_word(), 0x612CU);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_short_response_comes_whole)
{
	size_t offset = 0U;
	size_t length;

	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, 10U);

	zassert_equal(test_answer_length, 10U + TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_mem_equal(test_answer, test_data, 10U);
	zassert_equal(test_answer_status_word(), TEST_STATUS_WORD);
	zassert_equal(test_get_response(0x00, &offset), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_error_is_a_bare_status_word)
{
	size_t length;

	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	test_respond(TOKEN_APDU_STATUS_NOT_FOUND, 0U);

	zassert_equal(test_answer_length, TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_equal(test_answer_status_word(), TOKEN_APDU_STATUS_NOT_FOUND);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_get_response_without_a_response_is_refused)
{
	size_t offset = 0U;

	zassert_equal(test_get_response(0x00, &offset), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
	zassert_equal(offset, 0U);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_wrong_get_response_keeps_the_response)
{
	static const uint8_t wrong_parameters[] = {0x00, TOKEN_APDU_INSTRUCTION_GET_RESPONSE, 0x01,
						   0x00, 0x00};
	static const uint8_t with_data[] = {
		0x00, TOKEN_APDU_INSTRUCTION_GET_RESPONSE, 0x00, 0x00, 0x01, 0x00};
	size_t offset;
	size_t length;

	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, 300U);
	offset = TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX;
	(void)memcpy(test_read_back, test_answer, offset);

	zassert_equal(test_status_word(wrong_parameters, sizeof(wrong_parameters)),
		      TOKEN_APDU_STATUS_WRONG_PARAMETERS);
	zassert_equal(test_status_word(with_data, sizeof(with_data)),
		      TOKEN_APDU_STATUS_WRONG_LENGTH);

	zassert_equal(test_get_response(0x00, &offset), TEST_STATUS_WORD);
	zassert_mem_equal(test_read_back, test_data, 300U);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_another_command_drops_the_response)
{
	size_t offset = 0U;
	size_t length;

	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, 300U);

	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, 0U);
	zassert_equal(test_get_response(0x00, &offset), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);

	/* An error drops it too. */
	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, 300U);
	zassert_equal(test_status_word(NULL, 0U), TOKEN_APDU_STATUS_WRONG_LENGTH);
	zassert_equal(test_get_response(0x00, &offset), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_reset_forgets_the_chain_and_the_response)
{
	size_t offset = 0U;
	size_t length;

	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, 10U, 0U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	token_apdu_reset(&test_session);
	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	zassert_equal(test_command.data_length, 0U);

	test_respond(TEST_STATUS_WORD, 300U);
	token_apdu_reset(&test_session);
	zassert_equal(test_get_response(0x00, &offset), TOKEN_APDU_STATUS_CONDITIONS_NOT_SATISFIED);
}

ZTEST(token_apdu, test_used_data_are_erased)
{
	size_t offset = TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX;
	size_t length;

	/* The data of a chain, once its command has run. */
	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, 10U, 1U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	length = test_build(0x00, TEST_INSTRUCTION, 10U, 11U, 0x00);
	test_expect_command(test_apdu, length);
	zassert_equal_ptr(test_command.data, test_session.chain);
	test_respond(TEST_STATUS_WORD, 300U);
	zassert_true(test_is_erased(test_session.chain, sizeof(test_session.chain)));

	/* The response, once its last part has left. */
	zassert_equal(test_get_response(0x00, &offset), TEST_STATUS_WORD);
	zassert_true(test_is_erased(test_session.response, sizeof(test_session.response)));

	/* A chain dropped by a reset, and a response dropped by another command. */
	length = test_build(TOKEN_APDU_CLASS_CHAINING, TEST_INSTRUCTION, 10U, 1U, -1);
	zassert_equal(test_status_word(test_apdu, length), TOKEN_APDU_STATUS_SUCCESS);
	token_apdu_reset(&test_session);
	zassert_true(test_is_erased(test_session.chain, sizeof(test_session.chain)));
	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	test_respond(TEST_STATUS_WORD, 300U);
	test_expect_command(test_apdu, length);
	zassert_true(test_is_erased(test_session.response, sizeof(test_session.response)));
}

ZTEST(token_apdu, test_answers_do_not_overflow)
{
	size_t length;

	zassert_equal(token_apdu_receive(&test_session, NULL, 0U, &test_command, test_answer,
					 TOKEN_APDU_STATUS_WORD_SIZE - 1U, &test_answer_length),
		      TOKEN_APDU_RECEPTION_ANSWERED);
	zassert_equal(test_answer_length, 0U);

	length = test_build(0x00, TEST_OTHER_INSTRUCTION, 0U, 0U, 0x00);
	test_expect_command(test_apdu, length);
	(void)memset(test_answer, 0, sizeof(test_answer));
	zassert_equal(token_apdu_respond(&test_session, &test_command, TEST_STATUS_WORD, 10U,
					 test_answer, 10U + TOKEN_APDU_STATUS_WORD_SIZE - 1U),
		      0U);
	zassert_true(test_is_erased(test_answer, sizeof(test_answer)));
}
