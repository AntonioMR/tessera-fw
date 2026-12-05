/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 emulator: frames, processing time, commands, standby and
 * injected faults. The tests send command frames and read responses on the bus directly,
 * bypassing the driver; the driver only powers the device.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "stsafe_a120_test.h"

/** Read option without change of access condition. */
#define TEST_OPTION 0x00U

/** Offset of the device serial number in the certificate, and its size. */
#define TEST_SERIAL_NUMBER_OFFSET 15U
#define TEST_SERIAL_NUMBER_SIZE   11U

/** Idle bus time to standby of the standby tests: the shortest of the datasheet. */
#define TEST_IDLE_TIME_TO_STANDBY_MS 50U

/** Response of the current test. */
static struct stsafe_a120_test_response test_response;

/** Command frame of the current test. */
static uint8_t test_frame[STSAFE_A120_TEST_COMMAND_SIZE_MAX + 1U];

/**
 * @brief Send a Read command and read its response.
 *
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param length Number of bytes.
 *
 * @retval 0  Success: the response is in test_response.
 * @retval <0 Error of the I2C transfers.
 */
static int test_read_zone(uint8_t zone, uint16_t offset, uint16_t length)
{
	uint8_t data[6] = {TEST_OPTION, zone};

	sys_put_be16(offset, &data[2]);
	sys_put_be16(length, &data[4]);

	return stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_READ, data, sizeof(data),
					&test_response);
}

/**
 * @brief Send an Update command and read its response.
 *
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param content Bytes to write.
 * @param length Number of bytes.
 *
 * @retval 0  Success: the response is in test_response.
 * @retval <0 Error of the I2C transfers.
 */
static int test_update_zone(uint8_t zone, uint16_t offset, const uint8_t *content, size_t length)
{
	static uint8_t data[4 + STSAFE_A120_TEST_RESPONSE_DATA_SIZE_MAX];

	data[0] = TEST_OPTION;
	data[1] = zone;
	sys_put_be16(offset, &data[2]);
	memcpy(&data[4], content, length);

	return stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_UPDATE, data, 4U + length,
					&test_response);
}

/**
 * @brief Send a Query command and read its response.
 *
 * @param tag Subject tag.
 *
 * @retval 0  Success: the response is in test_response.
 * @retval <0 Error of the I2C transfers.
 */
static int test_query(uint8_t tag)
{
	return stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_QUERY, &tag, 1U,
					&test_response);
}

/**
 * @brief Check that the response has a status, no data and a correct CRC.
 *
 * @param status Expected status.
 */
static void test_assert_status(uint8_t status)
{
	zassert_equal(test_response.status, status, "status 0x%02x instead of 0x%02x",
		      test_response.status, status);
	zassert_true(test_response.crc_is_valid, "wrong CRC");
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		zassert_equal(test_response.length, 0, "data in an error response");
	}
}

ZTEST(stsafe_a120_emulator_commands, test_echo_returns_the_command_data)
{
	const uint8_t message[] = {0x01, 0x02, 0x03};
	struct stsafe_a120_emulator_statistics statistics;

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(message));
	zassert_mem_equal(test_response.data, message, sizeof(message));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.commands, 1);
	zassert_equal(statistics.invalid_frames, 0);
}

ZTEST(stsafe_a120_emulator_commands, test_longest_frame_is_processed)
{
	static uint8_t message[STSAFE_A120_TEST_FRAME_SIZE_MAX];

	for (size_t index = 0; index < sizeof(message); index++) {
		message[index] = (uint8_t)index;
	}

	/* The command code and 751 bytes: the longest frame. */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    STSAFE_A120_TEST_FRAME_SIZE_MAX - 1U, &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, STSAFE_A120_TEST_FRAME_SIZE_MAX - 1U);
	zassert_mem_equal(test_response.data, message, STSAFE_A120_TEST_FRAME_SIZE_MAX - 1U);

	/* One byte more. */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    STSAFE_A120_TEST_FRAME_SIZE_MAX, &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMUNICATION_ERROR);
}

ZTEST(stsafe_a120_emulator_commands, test_device_does_not_answer_while_it_processes_a_command)
{
	const uint8_t message[] = {0xa5};
	struct stsafe_a120_emulator_statistics statistics;
	size_t length = stsafe_a120_test_build_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
						       sizeof(message), test_frame);

	zassert_ok(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length));

	/* Echo takes 2 ms: no read and no new command before. */
	zassert_equal(stsafe_a120_test_read_response(&test_response), -EIO);
	zassert_equal(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length), -EIO);
	k_sleep(K_USEC(1900));
	zassert_equal(stsafe_a120_test_read_response(&test_response), -EIO);

	k_sleep(K_USEC(100));
	zassert_ok(stsafe_a120_test_read_response(&test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.refused_while_processing, 3);
	zassert_equal(statistics.commands, 1);
}

ZTEST(stsafe_a120_emulator_commands, test_each_read_returns_the_response_from_its_start)
{
	const uint8_t message[] = {0x10, 0x20, 0x30, 0x40};
	uint8_t start[5] = {0};
	uint8_t whole[10] = {0};

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));

	/* As STSELib does: the first bytes, then the whole response, twice. */
	zassert_ok(i2c_read_dt(&stsafe_a120_test_bus, start, sizeof(start)));
	zassert_ok(i2c_read_dt(&stsafe_a120_test_bus, whole, sizeof(whole)));
	zassert_mem_equal(whole, start, sizeof(start));
	zassert_equal(whole[0], STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(sys_get_be16(&whole[1]), sizeof(message) + STSAFE_A120_TEST_CRC_SIZE);
	zassert_mem_equal(&whole[3], message, sizeof(message));
}

ZTEST(stsafe_a120_emulator_commands, test_read_without_command_is_not_acknowledged)
{
	uint8_t buffer[5];

	zassert_equal(i2c_read_dt(&stsafe_a120_test_bus, buffer, sizeof(buffer)), -EIO);
}

ZTEST(stsafe_a120_emulator_commands, test_invalid_frames_get_a_communication_error)
{
	const uint8_t message[] = {0x01, 0x02};
	const uint8_t too_short[] = {STSAFE_A120_EMULATOR_COMMAND_ECHO, 0x00};
	struct stsafe_a120_emulator_statistics statistics;
	size_t length = stsafe_a120_test_build_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
						       sizeof(message), test_frame);

	/* Wrong CRC. */
	test_frame[length - 1U] ^= 0x01U;
	zassert_ok(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length));
	k_sleep(K_MSEC(STSAFE_A120_TEST_PROCESSING_TIME_MAX_MS));
	zassert_ok(stsafe_a120_test_read_response(&test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMUNICATION_ERROR);

	/* No room for a command code and a CRC. */
	zassert_ok(i2c_write_dt(&stsafe_a120_test_bus, too_short, sizeof(too_short)));
	k_sleep(K_MSEC(STSAFE_A120_TEST_PROCESSING_TIME_MAX_MS));
	zassert_ok(stsafe_a120_test_read_response(&test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMUNICATION_ERROR);

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.invalid_frames, 2);
}

ZTEST(stsafe_a120_emulator_commands, test_address_only_write_is_no_command)
{
	static const uint8_t no_data;
	struct stsafe_a120_emulator_statistics statistics;

	zassert_ok(i2c_write_dt(&stsafe_a120_test_bus, &no_data, 0));

	/* No frame was processed, so there is no response to read and no processing time. */
	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.commands, 0);
	zassert_equal(i2c_read_dt(&stsafe_a120_test_bus, test_frame, 5), -EIO);
}

ZTEST(stsafe_a120_emulator_commands, test_commands_not_modelled_are_not_supported)
{
	const uint8_t unknown_tag = 0x0a;

	zassert_ok(stsafe_a120_test_command(0x1e, NULL, 0, &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED);

	zassert_ok(test_query(unknown_tag));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED);
}

ZTEST(stsafe_a120_emulator_commands, test_product_data_starts_with_the_mask_identification)
{
	zassert_ok(test_query(STSAFE_A120_EMULATOR_QUERY_PRODUCT_DATA));

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_true(test_response.length > 5U, "a single entry");
	/* Mask identification entry: sub-tag 0x01, 3 bytes, an STSAFE-A120 mask number. */
	zassert_equal(test_response.data[0], 0x01);
	zassert_equal(test_response.data[1], 3);
	zassert_equal(sys_get_be16(&test_response.data[3]),
		      STSAFE_A120_EMULATOR_DEFAULT_MASK_NUMBER);
	zassert_true(sys_get_be16(&test_response.data[3]) >= 0x6000U, "not an STSAFE-A120");

	/* Another model. */
	stsafe_a120_emulator_set_mask_number(stsafe_a120_test_emulator, 0x4600U);
	zassert_ok(test_query(STSAFE_A120_EMULATOR_QUERY_PRODUCT_DATA));
	zassert_equal(sys_get_be16(&test_response.data[3]), 0x4600U);
}

ZTEST(stsafe_a120_emulator_commands, test_command_authorization_grants_every_modelled_command)
{
	/* Command code, and the extended command code for the extended command prefix. */
	const uint8_t commands[][2] = {
		{STSAFE_A120_EMULATOR_COMMAND_ECHO, 0},
		{STSAFE_A120_EMULATOR_COMMAND_RESET, 0},
		{STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM, 0},
		{STSAFE_A120_EMULATOR_COMMAND_READ, 0},
		{STSAFE_A120_EMULATOR_COMMAND_UPDATE, 0},
		{STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC, 0},
		{STSAFE_A120_EMULATOR_COMMAND_VERIFY_MAC, 0},
		{STSAFE_A120_EMULATOR_COMMAND_PUT_ATTRIBUTE, 0},
		{STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, 0},
		{STSAFE_A120_EMULATOR_COMMAND_QUERY, 0},
		{STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE, 0},
		{STSAFE_A120_EMULATOR_COMMAND_ENCRYPT, 0},
		{STSAFE_A120_EMULATOR_COMMAND_DECRYPT, 0},
		{STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		 STSAFE_A120_EMULATOR_EXTENDED_WRITE_HOST_KEY_PLAINTEXT},
		{STSAFE_A120_EMULATOR_COMMAND_EXTENDED, STSAFE_A120_EMULATOR_EXTENDED_DERIVE_KEYS},
		{STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		 STSAFE_A120_EMULATOR_EXTENDED_WRITE_SYMMETRIC_KEY_PLAINTEXT},
		{STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		 STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY},
	};
	size_t offset = 2;

	zassert_ok(test_query(STSAFE_A120_EMULATOR_QUERY_COMMAND_AUTHORIZATION));

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	/* Change rights, number of records, then code (and extended code), access condition and
	 * encryption flags.
	 */
	zassert_equal(test_response.data[1], ARRAY_SIZE(commands));
	for (size_t index = 0; index < ARRAY_SIZE(commands); index++) {
		zassert_equal(test_response.data[offset++], commands[index][0], "record %zu",
			      index);
		if (commands[index][0] == STSAFE_A120_EMULATOR_COMMAND_EXTENDED) {
			zassert_equal(test_response.data[offset++], commands[index][1],
				      "record %zu", index);
		}
		zassert_equal(test_response.data[offset++],
			      STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE,
			      "record %zu: access condition not free", index);
		zassert_equal(test_response.data[offset++], 0, "record %zu: encrypted", index);
	}
	zassert_equal(test_response.length, offset);
}

ZTEST(stsafe_a120_emulator_commands, test_data_partition_describes_the_zones)
{
	/*
	 * Index, type (0 data, 1 counter), access conditions (read change right in bit 7, read in
	 * bits 6-4, update change right in bit 3, update in bits 2-0), size, and the value of the
	 * counter of a counter zone: the SPL05 partition (AN6053 table 4).
	 */
	const uint8_t expected[] = {
		12,   0x00, 0x00, 0x07, 0x03, 0xe8,                   /* Certificate */
		0x01, 0x00, 0x88, 0x03, 0xe8,                         /* Zones 1 to 4 */
		0x02, 0x00, 0x88, 0x03, 0xe8,                         /* */
		0x03, 0x00, 0x88, 0x03, 0xe8,                         /* */
		0x04, 0x00, 0x88, 0x03, 0xe8,                         /* */
		0x05, 0x01, 0x88, 0x00, 0x40, 0xff, 0xff, 0xff, 0xff, /* Counter zones */
		0x06, 0x01, 0x88, 0x00, 0x40, 0xff, 0xff, 0xff, 0xff, /* */
		0x07, 0x01, 0x88, 0x00, 0x40, 0xff, 0xff, 0xff, 0xff, /* */
		0x08, 0x01, 0x88, 0x00, 0x40, 0xff, 0xff, 0xff, 0xff, /* */
		0x09, 0x00, 0x88, 0x14, 0x00,                         /* 5120 bytes */
		0x0a, 0x00, 0x88, 0x0c, 0x00,                         /* 3072 bytes */
		0x0b, 0x00, 0x88, 0x0b, 0x80,                         /* 2944 bytes */
	};

	zassert_ok(test_query(STSAFE_A120_EMULATOR_QUERY_DATA_PARTITION));

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(expected));
	zassert_mem_equal(test_response.data, expected, sizeof(expected));
}

ZTEST(stsafe_a120_emulator_commands, test_read_returns_the_zone_content)
{
	const uint8_t content[] = {0xc0, 0xff, 0xee, 0x00, 0x11, 0x22, 0x33, 0x44};

	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator,
						   STSAFE_A120_EMULATOR_DATA_ZONE, 100, content,
						   sizeof(content)));

	zassert_ok(test_read_zone(STSAFE_A120_EMULATOR_DATA_ZONE, 100, sizeof(content)));

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(content));
	zassert_mem_equal(test_response.data, content, sizeof(content));
}

ZTEST(stsafe_a120_emulator_commands, test_certificate_zone_holds_a_serial_number)
{
	/* INTEGER of 11 bytes, then the serial number. */
	zassert_ok(test_read_zone(STSAFE_A120_EMULATOR_CERTIFICATE_ZONE,
				  TEST_SERIAL_NUMBER_OFFSET - 2U, TEST_SERIAL_NUMBER_SIZE + 2U));

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.data[0], 0x02);
	zassert_equal(test_response.data[1], TEST_SERIAL_NUMBER_SIZE);
}

ZTEST(stsafe_a120_emulator_commands, test_read_errors)
{
	const uint8_t short_data[] = {TEST_OPTION, STSAFE_A120_EMULATOR_DATA_ZONE, 0x00, 0x00};
	/* Changes of access condition: to an unknown one, and in the certificate zone, which has
	 * no change right.
	 */
	const uint8_t unknown_access[] = {STSAFE_A120_EMULATOR_OPTION_CHANGE | 0x02U,
					  STSAFE_A120_EMULATOR_DATA_ZONE,
					  0,
					  0,
					  0,
					  1};
	const uint8_t no_change_right[] = {STSAFE_A120_EMULATOR_OPTION_CHANGE |
						   STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST,
					   STSAFE_A120_EMULATOR_CERTIFICATE_ZONE,
					   0,
					   0,
					   0,
					   1};

	zassert_ok(test_read_zone(STSAFE_A120_EMULATOR_ZONE_COUNT, 0, 1));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND);

	zassert_ok(test_read_zone(STSAFE_A120_EMULATOR_DATA_ZONE,
				  STSAFE_A120_EMULATOR_DATA_ZONE_SIZE - 1U, 2));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_BOUNDARY_EXCEEDED);

	zassert_ok(stsafe_a120_emulator_set_zone_access(
		stsafe_a120_test_emulator, STSAFE_A120_TEST_PROTECTED_ZONE,
		STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST));
	zassert_ok(test_read_zone(STSAFE_A120_TEST_PROTECTED_ZONE, 0, 1));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	zassert_ok(test_read_zone(STSAFE_A120_EMULATOR_DATA_ZONE, 0, 0));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	zassert_ok(test_read_zone(STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0,
				  STSAFE_A120_TEST_RESPONSE_DATA_SIZE_MAX + 1U));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_READ, short_data,
					    sizeof(short_data), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_READ, unknown_access,
					    sizeof(unknown_access), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_READ, no_change_right,
					    sizeof(no_change_right), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);
}

ZTEST(stsafe_a120_emulator_commands, test_update_writes_the_zone)
{
	const uint8_t content[] = {0x5a, 0x5b, 0x5c};
	uint8_t written[sizeof(content)] = {0};

	zassert_ok(test_update_zone(STSAFE_A120_EMULATOR_DATA_ZONE, 200, content, sizeof(content)));

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, 0);
	zassert_ok(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator,
						  STSAFE_A120_EMULATOR_DATA_ZONE, 200, written,
						  sizeof(written)));
	zassert_mem_equal(written, content, sizeof(content));
}

ZTEST(stsafe_a120_emulator_commands, test_update_errors)
{
	const uint8_t content[] = {0x01, 0x02};
	/* Change of the access condition of Update to a less strict one. */
	const uint8_t less_strict[] = {STSAFE_A120_EMULATOR_OPTION_CHANGE |
					       STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS,
				       STSAFE_A120_EMULATOR_DATA_ZONE, 0, 0, 0x01};

	zassert_ok(test_update_zone(STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0, content,
				    sizeof(content)));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	zassert_ok(stsafe_a120_emulator_set_zone_access(
		stsafe_a120_test_emulator, STSAFE_A120_TEST_PROTECTED_ZONE,
		STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST));
	zassert_ok(test_update_zone(STSAFE_A120_TEST_PROTECTED_ZONE, 0, content, sizeof(content)));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	/* The data of a counter zone change with Decrement only. */
	zassert_ok(
		test_update_zone(STSAFE_A120_EMULATOR_COUNTER_ZONE, 0, content, sizeof(content)));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_WRONG_ZONE_TYPE);

	zassert_ok(test_update_zone(STSAFE_A120_EMULATOR_DATA_ZONE,
				    STSAFE_A120_EMULATOR_DATA_ZONE_SIZE - 1U, content,
				    sizeof(content)));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_BOUNDARY_EXCEEDED);

	zassert_ok(test_update_zone(STSAFE_A120_EMULATOR_ZONE_COUNT, 0, content, sizeof(content)));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND);

	/* No byte to write. */
	zassert_ok(test_update_zone(STSAFE_A120_EMULATOR_DATA_ZONE, 0, content, 0));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* A zone whose access condition of Update is the host session goes back to always. */
	zassert_ok(stsafe_a120_emulator_set_zone_access(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_DATA_ZONE,
		STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST));
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_UPDATE, less_strict,
					    sizeof(less_strict), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
}

ZTEST(stsafe_a120_emulator_commands, test_access_condition_changes_to_a_stricter_one)
{
	const uint8_t to_host[] = {STSAFE_A120_EMULATOR_OPTION_CHANGE |
					   STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST,
				   STSAFE_A120_EMULATOR_DATA_ZONE, 0, 0, 0xa5};
	const uint8_t to_never_keeping_the_right[] = {
		STSAFE_A120_EMULATOR_OPTION_CHANGE | STSAFE_A120_EMULATOR_OPTION_CHANGE_RIGHT |
			STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER,
		STSAFE_A120_EMULATOR_DATA_ZONE,
		0,
		0,
		0,
		1};
	struct stsafe_a120_emulator_zone_access_rights rights;
	uint8_t written = 0;

	/* The Update writes its byte, then its access condition becomes the host session and its
	 * change right is given up.
	 */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_UPDATE, to_host,
					    sizeof(to_host), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_ok(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator,
						  STSAFE_A120_EMULATOR_DATA_ZONE, 0, &written, 1));
	zassert_equal(written, 0xa5);
	zassert_ok(stsafe_a120_emulator_get_zone_access(stsafe_a120_test_emulator,
							STSAFE_A120_EMULATOR_DATA_ZONE, &rights));
	zassert_equal(rights.update, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST);
	zassert_false(rights.update_change_right);
	zassert_equal(rights.read, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS);
	zassert_true(rights.read_change_right);

	/* Without the host session the zone is no longer written, and the change is final. */
	zassert_ok(test_update_zone(STSAFE_A120_EMULATOR_DATA_ZONE, 0, &written, 1));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_UPDATE, to_host,
					    sizeof(to_host), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	/* The Read is served under the old access condition; the new one keeps the change right
	 * when asked.
	 */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_READ,
					    to_never_keeping_the_right,
					    sizeof(to_never_keeping_the_right), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, 1);
	zassert_ok(stsafe_a120_emulator_get_zone_access(stsafe_a120_test_emulator,
							STSAFE_A120_EMULATOR_DATA_ZONE, &rights));
	zassert_equal(rights.read, STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER);
	zassert_true(rights.read_change_right);
	zassert_ok(test_read_zone(STSAFE_A120_EMULATOR_DATA_ZONE, 0, 1));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	/* The data partition reports them: read never with its change right, update host. */
	zassert_ok(test_query(STSAFE_A120_EMULATOR_QUERY_DATA_PARTITION));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.data[1 + 5 + 2], 0xf1, "zone 1 access 0x%02x",
		      test_response.data[1 + 5 + 2]);

	/* A reset restores the new device. */
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(stsafe_a120_emulator_get_zone_access(stsafe_a120_test_emulator,
							STSAFE_A120_EMULATOR_DATA_ZONE, &rights));
	zassert_equal(rights.update, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS);
	zassert_true(rights.update_change_right);
}

ZTEST(stsafe_a120_emulator_commands, test_query_takes_one_tag)
{
	const uint8_t two_tags[] = {STSAFE_A120_EMULATOR_QUERY_PRODUCT_DATA,
				    STSAFE_A120_EMULATOR_QUERY_DATA_PARTITION};

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_QUERY, NULL, 0,
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_QUERY, two_tags,
					    sizeof(two_tags), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
}

ZTEST(stsafe_a120_emulator_commands, test_zones_keep_their_content_across_power_cycles)
{
	const uint8_t content[] = {0x77, 0x88};
	const uint8_t message[] = {0x01};
	uint8_t buffer[5];

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(test_update_zone(STSAFE_A120_EMULATOR_DATA_ZONE, 0, content, sizeof(content)));
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));

	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));

	/* The response was lost with the supply. */
	zassert_equal(i2c_read_dt(&stsafe_a120_test_bus, buffer, sizeof(buffer)), -EIO);

	zassert_ok(test_read_zone(STSAFE_A120_EMULATOR_DATA_ZONE, 0, sizeof(content)));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_mem_equal(test_response.data, content, sizeof(content));
	zassert_equal(stsafe_a120_emulator_violations(stsafe_a120_test_emulator), 0);
}

ZTEST(stsafe_a120_emulator_commands, test_generate_random_returns_the_requested_bytes)
{
	uint8_t first[32];
	uint8_t request[] = {0x00, sizeof(first)};

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM, request,
					    sizeof(request), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(first));
	memcpy(first, test_response.data, sizeof(first));

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM, request,
					    sizeof(request), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_true(memcmp(first, test_response.data, sizeof(first)) != 0, "same bytes twice");

	/* No byte requested. */
	request[1] = 0;
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM, request,
					    sizeof(request), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* Subject other than 0x00. */
	request[0] = 0x01;
	request[1] = 1;
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM, request,
					    sizeof(request), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED);
}

ZTEST(stsafe_a120_emulator_commands, test_reset_command_takes_no_data)
{
	const uint8_t data[] = {0x00};

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_RESET, NULL, 0,
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_RESET, data, sizeof(data),
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_commands, test_device_in_standby_refuses_the_first_transfer)
{
	const uint8_t message[] = {0x42};
	struct stsafe_a120_emulator_statistics statistics;
	size_t length = stsafe_a120_test_build_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
						       sizeof(message), test_frame);

	stsafe_a120_emulator_set_standby(stsafe_a120_test_emulator, true,
					 TEST_IDLE_TIME_TO_STANDBY_MS);

	/* Awake: the bus has been idle for less than the idle time. */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));

	/* In standby: the first transfer wakes the device up, which takes tWAKE-STDBY (60 us). A
	 * transfer at once is refused too. A sleep lasts at least one tick (30.5 us) more than
	 * asked, so the test does not sleep less than the wake-up time.
	 */
	k_sleep(K_MSEC(TEST_IDLE_TIME_TO_STANDBY_MS));
	zassert_equal(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length), -EIO);
	zassert_equal(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length), -EIO);
	k_sleep(K_USEC(60));
	zassert_ok(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.refused_in_standby, 2);
}

ZTEST(stsafe_a120_emulator_commands, test_standby_is_disabled_after_a_reset)
{
	const uint8_t message[] = {0x42};

	k_sleep(K_MSEC(2 * TEST_IDLE_TIME_TO_STANDBY_MS));

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
}

ZTEST(stsafe_a120_emulator_commands, test_injected_refusals_are_not_acknowledged)
{
	const uint8_t message[] = {0x42};
	struct stsafe_a120_emulator_statistics statistics;
	size_t length = stsafe_a120_test_build_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
						       sizeof(message), test_frame);

	stsafe_a120_emulator_refuse_next_transfers(stsafe_a120_test_emulator, 2);

	zassert_equal(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length), -EIO);
	zassert_equal(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length), -EIO);
	zassert_ok(i2c_write_dt(&stsafe_a120_test_bus, test_frame, length));

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.refused_by_injection, 2);
	zassert_equal(statistics.commands, 1);
}

ZTEST(stsafe_a120_emulator_commands, test_corrupted_response_has_a_wrong_crc)
{
	const uint8_t message[] = {0x42};

	stsafe_a120_emulator_corrupt_next_response(stsafe_a120_test_emulator);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));
	zassert_false(test_response.crc_is_valid, "CRC not corrupted");

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));
	zassert_true(test_response.crc_is_valid, "next response corrupted too");
}

ZTEST(stsafe_a120_emulator_commands, test_reset_restores_the_zones)
{
	const uint8_t content[] = {0x99};
	uint8_t restored = 0xff;
	uint8_t certificate_start = 0;

	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator,
						   STSAFE_A120_EMULATOR_DATA_ZONE, 0, content,
						   sizeof(content)));
	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator,
						   STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0,
						   content, sizeof(content)));

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	zassert_ok(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator,
						  STSAFE_A120_EMULATOR_DATA_ZONE, 0, &restored, 1));
	zassert_equal(restored, 0x00);
	zassert_ok(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator,
						  STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0,
						  &certificate_start, 1));
	zassert_equal(certificate_start, 0x30, "not the start of a certificate");
}

ZTEST(stsafe_a120_emulator_commands, test_direct_zone_access_checks_the_bounds)
{
	uint8_t byte = 0;

	zassert_equal(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator,
						     STSAFE_A120_EMULATOR_ZONE_COUNT, 0, &byte, 1),
		      -EINVAL);
	zassert_equal(stsafe_a120_emulator_write_zone(
			      stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COUNTER_ZONE,
			      STSAFE_A120_EMULATOR_COUNTER_ZONE_SIZE, &byte, 1),
		      -EINVAL);
	zassert_equal(stsafe_a120_emulator_set_zone_access(stsafe_a120_test_emulator,
							   STSAFE_A120_EMULATOR_ZONE_COUNT,
							   STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST,
							   STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST),
		      -EINVAL);
}

/**
 * @brief Suite setup before each test: new device, powered through the driver.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_commands_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
}

/**
 * @brief Suite teardown after each test: release the power references.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_commands_after(void *fixture)
{
	ARG_UNUSED(fixture);

	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

ZTEST_SUITE(stsafe_a120_emulator_commands, NULL, NULL, stsafe_a120_emulator_commands_before,
	    stsafe_a120_emulator_commands_after, NULL);
