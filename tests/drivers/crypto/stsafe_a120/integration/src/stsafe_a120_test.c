/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 driver against its emulator: command frames and responses
 * for the tests that bypass the driver. See "stsafe_a120_test.h".
 */

#include <errno.h>
#include <string.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/crc.h>

#include "stsafe_a120_test.h"

/* Status and length of a response, before its data. */
#define STSAFE_A120_TEST_RESPONSE_HEADER_SIZE 3U

/* CRC-16/X-25: polynomial 0x1021 reflected, seed and final XOR 0xFFFF. */
#define STSAFE_A120_TEST_CRC_SEED      0xFFFFU
#define STSAFE_A120_TEST_CRC_FINAL_XOR 0xFFFFU

/* Command frame of stsafe_a120_test_command(): one byte more than the longest frame, for the tests
 * of a frame that is too long.
 */
static uint8_t stsafe_a120_test_command_frame[STSAFE_A120_TEST_COMMAND_SIZE_MAX + 1U];

/* Response frame of stsafe_a120_test_read_response(). */
static uint8_t stsafe_a120_test_response_frame[STSAFE_A120_TEST_RESPONSE_HEADER_SIZE +
					       STSAFE_A120_TEST_RESPONSE_DATA_SIZE_MAX +
					       STSAFE_A120_TEST_CRC_SIZE];

size_t stsafe_a120_test_build_command(uint8_t command, const uint8_t *data, size_t length,
				      uint8_t *frame)
{
	uint16_t crc;

	frame[0] = command;
	if (length > 0U) {
		memcpy(&frame[1], data, length);
	}

	crc = crc16_ccitt(STSAFE_A120_TEST_CRC_SEED, frame, 1U + length) ^
	      STSAFE_A120_TEST_CRC_FINAL_XOR;
	sys_put_be16(crc, &frame[1U + length]);

	return 1U + length + STSAFE_A120_TEST_CRC_SIZE;
}

int stsafe_a120_test_read_response(struct stsafe_a120_test_response *response)
{
	uint8_t *frame = stsafe_a120_test_response_frame;
	uint8_t header[STSAFE_A120_TEST_RESPONSE_HEADER_SIZE];
	size_t length;
	uint16_t crc;
	int result;

	result = i2c_read_dt(&stsafe_a120_test_bus, header, sizeof(header));
	if (result < 0) {
		return result;
	}

	length = sys_get_be16(&header[1]);
	if ((length < STSAFE_A120_TEST_CRC_SIZE) ||
	    ((length - STSAFE_A120_TEST_CRC_SIZE) > STSAFE_A120_TEST_RESPONSE_DATA_SIZE_MAX)) {
		return -EMSGSIZE;
	}

	result = i2c_read_dt(&stsafe_a120_test_bus, frame,
			     STSAFE_A120_TEST_RESPONSE_HEADER_SIZE + length);
	if (result < 0) {
		return result;
	}

	response->status = frame[0];
	response->length = length - STSAFE_A120_TEST_CRC_SIZE;
	memcpy(response->data, &frame[STSAFE_A120_TEST_RESPONSE_HEADER_SIZE], response->length);

	crc = crc16_ccitt(STSAFE_A120_TEST_CRC_SEED, frame, 1U);
	crc = crc16_ccitt(crc, response->data, response->length) ^ STSAFE_A120_TEST_CRC_FINAL_XOR;
	response->crc_is_valid =
		crc ==
		sys_get_be16(&frame[STSAFE_A120_TEST_RESPONSE_HEADER_SIZE + response->length]);

	return 0;
}

int stsafe_a120_test_command(uint8_t command, const uint8_t *data, size_t length,
			     struct stsafe_a120_test_response *response)
{
	size_t frame_length = stsafe_a120_test_build_command(command, data, length,
							     stsafe_a120_test_command_frame);
	int result;

	result = i2c_write_dt(&stsafe_a120_test_bus, stsafe_a120_test_command_frame, frame_length);
	if (result < 0) {
		return result;
	}

	k_sleep(K_MSEC(STSAFE_A120_TEST_PROCESSING_TIME_MAX_MS));

	return stsafe_a120_test_read_response(response);
}
