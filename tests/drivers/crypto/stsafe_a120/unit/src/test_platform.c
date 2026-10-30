/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the STSAFE-A120 driver: platform layer of STSELib (I2C, delay, CRC, power).
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/ztest.h>

#include <tessera/test/fake_i2c.h>

#include "core/stse_frame.h"
#include "core/stse_platform.h"
#include "services/stsafea/stsafea_commands.h"

#include "stsafe_a120_test.h"

/** Bus identifier of the device in STSELib. */
#define TEST_BUS 0U

/** I2C address of the device. */
#define TEST_ADDRESS STSAFE_A120_TEST_ADDRESS

/** I2C speed passed by STSELib, ignored by the platform layer. */
#define TEST_SPEED 100U

/** Longest I2C transaction: a response of the longest frame, with its length and its CRC. */
#define TEST_TRANSACTION_SIZE_MAX                                                                  \
	(STSE_FRAME_LENGTH_SIZE + STSAFEA_MAX_FRAME_LENGTH_A120 + STSE_FRAME_CRC_SIZE)

/** Check input of the CRC catalogue, without its terminating null character. */
static uint8_t test_crc_check_input[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

/** CRC-16/X-25 of the check input (CRC catalogue of Greg Cook, reveng). */
#define TEST_CRC_CHECK_VALUE 0x906EU

ZTEST(stsafe_a120_platform, test_initialisation_functions_succeed)
{
	zassert_equal(stse_platform_delay_init(), STSE_OK);
	zassert_equal(stse_platform_power_init(), STSE_OK);
	zassert_equal(stse_platform_crc16_init(), STSE_OK);
	zassert_equal(stse_platform_crypto_init(), STSE_OK);
	zassert_equal(stse_platform_generate_random_init(), STSE_OK);
	zassert_equal(stse_platform_i2c_init(TEST_BUS), STSE_OK);
	zassert_equal(stse_platform_i2c_wake(TEST_BUS, TEST_ADDRESS, TEST_SPEED), STSE_OK);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_equal(stsafe_a120_test_record_count, 0, "the device was powered");
}

ZTEST(stsafe_a120_platform, test_calls_for_another_device_are_refused)
{
	uint8_t element[1] = {0};

	zassert_equal(stse_platform_i2c_init(TEST_BUS + 1U), STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_i2c_wake(TEST_BUS + 1U, TEST_ADDRESS, TEST_SPEED),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS + 1U, TEST_SPEED, 1U),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_i2c_send_continue(TEST_BUS + 1U, TEST_ADDRESS, TEST_SPEED,
						      element, sizeof(element)),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_i2c_send_stop(TEST_BUS, TEST_ADDRESS + 1U, TEST_SPEED, element,
						  sizeof(element)),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_i2c_receive_start(TEST_BUS + 1U, TEST_ADDRESS, TEST_SPEED, 1U),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_i2c_receive_continue(TEST_BUS, TEST_ADDRESS + 1U, TEST_SPEED,
							 element, sizeof(element)),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_i2c_receive_stop(TEST_BUS + 1U, TEST_ADDRESS, TEST_SPEED,
						     element, sizeof(element)),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_power_on(TEST_BUS, TEST_ADDRESS + 1U),
		      STSE_PLATFORM_INVALID_PARAMETER);
	zassert_equal(stse_platform_power_off(TEST_BUS + 1U, TEST_ADDRESS),
		      STSE_PLATFORM_INVALID_PARAMETER);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_equal(stsafe_a120_test_record_count, 0, "the device was powered");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform, test_crc_is_crc16_x25)
{
	zassert_equal(
		stse_platform_Crc16_Calculate(test_crc_check_input, sizeof(test_crc_check_input)),
		TEST_CRC_CHECK_VALUE);
}

ZTEST(stsafe_a120_platform, test_crc_accumulates_over_pieces)
{
	(void)stse_platform_Crc16_Calculate(test_crc_check_input, 4U);

	zassert_equal(stse_platform_Crc16_Accumulate(&test_crc_check_input[4],
						     sizeof(test_crc_check_input) - 4U),
		      TEST_CRC_CHECK_VALUE);
}

ZTEST(stsafe_a120_platform, test_crc_calculate_starts_a_new_accumulation)
{
	uint8_t other[] = {0x00, 0x01, 0x02};

	(void)stse_platform_Crc16_Calculate(other, sizeof(other));

	zassert_equal(
		stse_platform_Crc16_Calculate(test_crc_check_input, sizeof(test_crc_check_input)),
		TEST_CRC_CHECK_VALUE);
}

ZTEST(stsafe_a120_platform, test_delay_waits_the_given_time)
{
	int64_t start = k_uptime_get();

	stse_platform_Delay_ms(5U);

	zassert_true(k_uptime_get() - start >= 5, "waited %lld ms", k_uptime_get() - start);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform, test_request_pieces_are_written_as_one_transfer)
{
	uint8_t header[] = {0x00};
	uint8_t payload[] = {0xa1, 0xa2, 0xa3};
	uint8_t crc[] = {0x12, 0x34};
	const uint8_t expected[] = {0x00, 0xa1, 0xa2, 0xa3, 0x12, 0x34};

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(
		stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, sizeof(expected)),
		STSE_OK);
	zassert_equal(stse_platform_i2c_send_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED, header,
						      sizeof(header)),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_send_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED, payload,
						      sizeof(payload)),
		      STSE_OK);
	zassert_equal(fake_i2c_transfer_fake.call_count, 0, "written before the last piece");
	zassert_equal(
		stse_platform_i2c_send_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, crc, sizeof(crc)),
		STSE_OK);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_equal(fake_i2c_transfer_fake.call_count, 1);
	zassert_equal(stsafe_a120_test_last_message.address, TEST_ADDRESS);
	zassert_equal(stsafe_a120_test_last_message.message_count, 1);
	zassert_equal(stsafe_a120_test_last_message.flags, I2C_MSG_WRITE | I2C_MSG_STOP);
	zassert_equal(stsafe_a120_test_last_message.length, sizeof(expected));
	zassert_mem_equal(stsafe_a120_test_last_message.data, expected, sizeof(expected));
}

ZTEST(stsafe_a120_platform, test_request_longer_than_the_longest_transaction_is_refused)
{
	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED,
						   TEST_TRANSACTION_SIZE_MAX + 1U),
		      STSE_PLATFORM_BUFFER_ERR);
	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED,
						   TEST_TRANSACTION_SIZE_MAX),
		      STSE_OK);
}

ZTEST(stsafe_a120_platform, test_request_pieces_beyond_its_length_are_refused)
{
	uint8_t element[3] = {0};

	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 2U),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_send_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						      sizeof(element)),
		      STSE_PLATFORM_BUFFER_ERR);
	zassert_equal(stse_platform_i2c_send_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						  sizeof(element)),
		      STSE_PLATFORM_BUFFER_ERR);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
}

ZTEST(stsafe_a120_platform, test_incomplete_request_is_not_written)
{
	uint8_t element[1] = {0};

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 3U),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_send_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						      sizeof(element)),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_send_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						  sizeof(element)),
		      STSE_PLATFORM_BUFFER_ERR);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
}

ZTEST(stsafe_a120_platform, test_request_piece_without_bytes_is_refused)
{
	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 2U),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_send_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED, NULL, 1U),
		      STSE_PLATFORM_INVALID_PARAMETER);
}

ZTEST(stsafe_a120_platform, test_empty_request_piece_is_accepted)
{
	uint8_t header[] = {0x00};
	uint8_t crc[] = {0x12, 0x34};
	const uint8_t expected[] = {0x00, 0x12, 0x34};

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(
		stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, sizeof(expected)),
		STSE_OK);
	zassert_equal(stse_platform_i2c_send_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED, header,
						      sizeof(header)),
		      STSE_OK);
	/* An element of length 0, such as an empty payload. */
	zassert_equal(stse_platform_i2c_send_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED, NULL, 0U),
		      STSE_OK);
	zassert_equal(
		stse_platform_i2c_send_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, crc, sizeof(crc)),
		STSE_OK);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_equal(fake_i2c_transfer_fake.call_count, 1);
	zassert_mem_equal(stsafe_a120_test_last_message.data, expected, sizeof(expected));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform, test_response_is_read_at_its_start_and_handed_out_in_pieces)
{
	/* Header, length, two payload bytes and the CRC. */
	const uint8_t response[] = {0x00, 0x00, 0x05, 0xb1, 0xb2, 0xc1, 0xc2};
	uint8_t header = 0xff;
	uint8_t payload[2] = {0};
	uint8_t crc[2] = {0};

	memcpy(stsafe_a120_test_read_data, response, sizeof(response));

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(stse_platform_i2c_receive_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED,
						      sizeof(response)),
		      STSE_OK);
	zassert_equal(fake_i2c_transfer_fake.call_count, 1);
	zassert_equal(stse_platform_i2c_receive_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED,
							 &header, sizeof(header)),
		      STSE_OK);
	/* The length is skipped. */
	zassert_equal(stse_platform_i2c_receive_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED, NULL,
							 STSE_FRAME_LENGTH_SIZE),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_receive_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED,
							 payload, sizeof(payload)),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_receive_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, crc,
						     sizeof(crc)),
		      STSE_OK);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_equal(fake_i2c_transfer_fake.call_count, 1, "read more than once");
	zassert_equal(stsafe_a120_test_last_message.address, TEST_ADDRESS);
	zassert_equal(stsafe_a120_test_last_message.flags, I2C_MSG_READ | I2C_MSG_STOP);
	zassert_equal(stsafe_a120_test_last_message.length, sizeof(response));
	zassert_equal(header, response[0]);
	zassert_mem_equal(payload, &response[3], sizeof(payload));
	zassert_mem_equal(crc, &response[5], sizeof(crc));
}

ZTEST(stsafe_a120_platform, test_response_longer_than_the_longest_transaction_is_not_read)
{
	zassert_equal(stse_platform_i2c_receive_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED,
						      TEST_TRANSACTION_SIZE_MAX + 1U),
		      STSE_PLATFORM_BUFFER_ERR);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
}

ZTEST(stsafe_a120_platform, test_response_pieces_beyond_its_end_are_refused)
{
	uint8_t element[2] = {0};

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(stse_platform_i2c_receive_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 3U),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_receive_continue(TEST_BUS, TEST_ADDRESS, TEST_SPEED,
							 element, sizeof(element)),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_receive_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						     sizeof(element)),
		      STSE_PLATFORM_BUFFER_ERR);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform, test_unacknowledged_transfers_are_reported_for_retry)
{
	uint8_t element[1] = {0};

	/* The device does not acknowledge its address while it processes a command. */
	fake_i2c_transfer_fake.return_val = -EIO;

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 1U),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_send_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						  sizeof(element)),
		      STSE_PLATFORM_BUS_ACK_ERROR);
	zassert_equal(stse_platform_i2c_receive_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 1U),
		      STSE_PLATFORM_BUS_ACK_ERROR);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
}

ZTEST(stsafe_a120_platform, test_failed_response_read_has_nothing_to_hand_out)
{
	uint8_t element[1] = {0};

	fake_i2c_transfer_fake.return_val = -EIO;

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(stse_platform_i2c_receive_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 1U),
		      STSE_PLATFORM_BUS_ACK_ERROR);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_equal(stse_platform_i2c_receive_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						     sizeof(element)),
		      STSE_PLATFORM_BUFFER_ERR);
}

ZTEST(stsafe_a120_platform, test_other_bus_errors_are_not_reported_for_retry)
{
	uint8_t element[1] = {0};

	fake_i2c_transfer_fake.return_val = -ETIMEDOUT;

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 1U),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_send_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						  sizeof(element)),
		      STSE_PLATFORM_BUS_ERR);
	zassert_equal(stse_platform_i2c_receive_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 1U),
		      STSE_PLATFORM_BUS_ERR);
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform, test_transfers_while_the_device_is_off_report_a_power_error)
{
	uint8_t element[1] = {0};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_equal(stse_platform_i2c_send_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 1U),
		      STSE_OK);
	zassert_equal(stse_platform_i2c_send_stop(TEST_BUS, TEST_ADDRESS, TEST_SPEED, element,
						  sizeof(element)),
		      STSE_PLATFORM_POWER_ERROR);
	zassert_equal(stse_platform_i2c_receive_start(TEST_BUS, TEST_ADDRESS, TEST_SPEED, 1U),
		      STSE_PLATFORM_POWER_ERROR);

	zassert_equal(fake_i2c_transfer_fake.call_count, 0);
	zassert_equal(stsafe_a120_test_record_count, 0, "the device was powered");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_platform, test_power_functions_take_and_release_a_power_reference)
{
	static const enum stsafe_a120_test_event expected[] = {
		STSAFE_A120_TEST_SUPPLY_ON,
		STSAFE_A120_TEST_RESET_HIGH,
		STSAFE_A120_TEST_RESET_LOW,
		STSAFE_A120_TEST_SUPPLY_OFF,
	};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_equal(stse_platform_power_on(TEST_BUS, TEST_ADDRESS), STSE_OK);
	zassert_equal(pm_device_runtime_usage(stsafe_a120_test_device), 1);
	zassert_equal(stse_platform_power_off(TEST_BUS, TEST_ADDRESS), STSE_OK);
	zassert_equal(pm_device_runtime_usage(stsafe_a120_test_device), 0);

	stsafe_a120_test_assert_events(expected, ARRAY_SIZE(expected));

	/* No reference left to release. */
	zassert_equal(stse_platform_power_off(TEST_BUS, TEST_ADDRESS), STSE_PLATFORM_POWER_ERROR);
}

ZTEST_SUITE(stsafe_a120_platform, NULL, NULL, stsafe_a120_test_reset, stsafe_a120_test_release,
	    NULL);
