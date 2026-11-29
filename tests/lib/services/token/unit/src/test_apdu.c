/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the answer to reset and the answers of the card to the
 * command APDUs.
 */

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

/* Answer buffer of the tests. */
static uint8_t test_answer[TOKEN_ANSWER_SIZE_MAX];

/* The answer to reset, as the card writes it. */
static uint8_t test_atr[TOKEN_ANSWER_SIZE_MAX];

/* Length of test_atr. */
static size_t test_atr_length;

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
 * @brief Answer of the card to a command, which must be a bare status word.
 *
 * @param command Command APDU.
 * @param length Length of the command.
 *
 * @return Status word of the answer.
 */
static uint16_t test_status_word(const uint8_t *command, size_t length)
{
	zassert_equal(token_apdu_answer(command, length, test_answer, sizeof(test_answer)),
		      TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(test_answer);
}

/**
 * @brief Before each test: the answer to reset written into a buffer.
 *
 * @param fixture Unused.
 */
static void apdu_before(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)memset(test_answer, 0, sizeof(test_answer));
	(void)memset(test_atr, 0, sizeof(test_atr));
	test_atr_length = token_apdu_write_answer_to_reset(test_atr, sizeof(test_atr));
}

ZTEST_SUITE(token_apdu, NULL, NULL, apdu_before, NULL, NULL);

/** @verifies SW-06 */
ZTEST(token_apdu, test_answer_to_reset_is_well_formed)
{
	uint8_t check = 0U;
	size_t interface_bytes = 0U;
	size_t offset = 1U;
	uint8_t indicator;
	size_t historical_bytes;

	zassert_equal(test_atr_length, TOKEN_APDU_ANSWER_TO_RESET_SIZE);
	zassert_equal(test_atr[0], TEST_ATR_DIRECT_CONVENTION);

	/* Walk T0, then each TDi: the interface bytes they announce. */
	indicator = test_atr[offset];
	historical_bytes = indicator & TEST_ATR_LOW_NIBBLE;
	offset++;
	while (true) {
		const size_t count = test_interface_byte_count(indicator);

		interface_bytes += count;
		offset += count;
		if ((indicator & TEST_ATR_TD_PRESENT) == 0U) {
			break;
		}
		indicator = test_atr[offset - 1U];
		/* Every TDi announces T=1: no T=0, which the CCID interface does not offer. */
		zassert_equal(indicator & TEST_ATR_LOW_NIBBLE, TEST_ATR_PROTOCOL_T1);
	}

	/* TS, T0, the interface bytes, the historical bytes and TCK. */
	zassert_equal(test_atr_length, 1U + 1U + interface_bytes + historical_bytes + 1U);

	/* TCK: the exclusive or from T0 to TCK is zero. */
	for (size_t index = 1U; index < test_atr_length; index++) {
		check ^= test_atr[index];
	}
	zassert_equal(check, 0U);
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
ZTEST(token_apdu, test_select_finds_no_application)
{
	/* SELECT of the OpenPGP application by its DF name. */
	static const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2,
					 0x76, 0x00, 0x01, 0x24, 0x01, 0x00};
	/* SELECT with its header only. */
	static const uint8_t header[] = {0x00, 0xA4, 0x00, 0x0C};

	zassert_equal(test_status_word(select, sizeof(select)), TOKEN_APDU_STATUS_NOT_FOUND);
	zassert_equal(test_status_word(header, sizeof(header)), TOKEN_APDU_STATUS_NOT_FOUND);
}

/** @verifies SW-06 */
ZTEST(token_apdu, test_other_instructions_are_not_supported)
{
	/* GET DATA of the application related data, and VERIFY. */
	static const uint8_t get_data[] = {0x00, 0xCA, 0x00, 0x6E, 0x00};
	static const uint8_t verify[] = {0x00, 0x20, 0x00, 0x81, 0x06, '1',
					 '2',  '3',  '4',  '5',  '6'};

	zassert_equal(test_status_word(get_data, sizeof(get_data)),
		      TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
	zassert_equal(test_status_word(verify, sizeof(verify)),
		      TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
}

ZTEST(token_apdu, test_command_shorter_than_its_header_has_a_wrong_length)
{
	static const uint8_t command[] = {0x00, 0xA4, 0x04};

	for (size_t length = 0U; length < TOKEN_APDU_HEADER_SIZE; length++) {
		zassert_equal(test_status_word(command, length), TOKEN_APDU_STATUS_WRONG_LENGTH);
	}
	zassert_equal(test_status_word(NULL, 0U), TOKEN_APDU_STATUS_WRONG_LENGTH);
}

ZTEST(token_apdu, test_answer_does_not_overflow)
{
	static const uint8_t command[] = {0x00, 0xA4, 0x04, 0x00};

	zassert_equal(token_apdu_answer(command, sizeof(command), test_answer,
					TOKEN_APDU_STATUS_WORD_SIZE - 1U),
		      0U);
	zassert_equal(test_answer[0], 0U);
}
