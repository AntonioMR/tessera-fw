/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 driver against its emulator: the driver API, through
 * STSELib and its platform layer.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/stsafe_a120.h>

#include "stsafe_a120_bus.h"
#include "stsafe_a120_test.h"

/** Offset of the serial number in the device certificate. */
#define TEST_SERIAL_NUMBER_OFFSET 15U

/** Idle bus time to standby of the standby test: the shortest of the datasheet. */
#define TEST_IDLE_TIME_TO_STANDBY_MS 50U

/** Reads of the first thread of the concurrency test. */
#define TEST_CONCURRENT_READS 2

/** Echo calls of the second thread of the concurrency test. */
#define TEST_CONCURRENT_ECHOES 20

/** Start of the second thread of the concurrency test: during the first Read command. */
#define TEST_CONCURRENT_ECHO_START_MS 5

/** Stack of each thread of the concurrency test: STSELib keeps its frames on the stack. */
#define TEST_THREAD_STACK_SIZE 4096

/** Bytes of a zone, read or written by the current test. */
static uint8_t test_zone[STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE];

/** Message and echoed message of the current test. */
static uint8_t test_message[STSAFE_A120_ECHO_SIZE_MAX + 1U];
static uint8_t test_echoed_message[STSAFE_A120_ECHO_SIZE_MAX + 1U];

K_THREAD_STACK_DEFINE(test_first_thread_stack, TEST_THREAD_STACK_SIZE);
K_THREAD_STACK_DEFINE(test_second_thread_stack, TEST_THREAD_STACK_SIZE);
static struct k_thread test_first_thread;
static struct k_thread test_second_thread;

/** Failed calls of each thread of the concurrency test: reader, then echo. */
static int test_thread_failures[2];

/** Results of the first calls of the binary, made by the suite setup. */
static struct {
	/** Identification with a corrupted response. */
	int corrupted_response;
	/** Identification of an STSAFE-A110. */
	int other_model;
	/** Identification of a device whose mask number is no known model. */
	int unknown_model;
	/** Identification of the STSAFE-A120. */
	int expected_model;
	/** Commands of the last call: its identification and its own command. */
	unsigned int expected_model_commands;
} test_first_calls;

/**
 * @brief Commands processed by the emulator since its last reset.
 *
 * @return Number of command frames.
 */
static unsigned int test_commands(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);

	return statistics.commands;
}

/**
 * @brief Make sure that the driver has identified the device, so that a call sends only its own
 * commands.
 */
static void test_identify(void)
{
	const uint8_t message[] = {0x00};
	uint8_t echoed_message[sizeof(message)];

	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_identification_is_tried_again_until_it_succeeds)
{
	zassert_equal(test_first_calls.corrupted_response, -EBADMSG);
	zassert_equal(test_first_calls.other_model, -ENODEV);
	zassert_equal(test_first_calls.unknown_model, -ENODEV);
	zassert_ok(test_first_calls.expected_model);
	/* Product data, command count, command authorization, then the Echo of the call. */
	zassert_equal(test_first_calls.expected_model_commands, 4);
}

/** @verifies SW-09, FR-13 */
ZTEST(stsafe_a120_driver, test_echo_returns_the_message)
{
	const uint8_t message[] = {0x45, 0x63, 0x68, 0x6f};
	uint8_t echoed_message[sizeof(message)] = {0};

	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));

	zassert_mem_equal(echoed_message, message, sizeof(message));
	zassert_equal(stsafe_a120_emulator_violations(stsafe_a120_test_emulator), 0);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_random_bytes_take_one_command)
{
	static uint8_t first[STSAFE_A120_RANDOM_SIZE_MAX];
	static uint8_t second[STSAFE_A120_RANDOM_SIZE_MAX];
	static const uint8_t zeros[STSAFE_A120_RANDOM_SIZE_MAX];
	unsigned int commands;

	test_identify();
	commands = test_commands();

	zassert_ok(stsafe_a120_generate_random(stsafe_a120_test_device, first, sizeof(first)));
	zassert_equal(test_commands() - commands, 1U, "one Generate Random command");
	zassert_ok(stsafe_a120_generate_random(stsafe_a120_test_device, second, sizeof(second)));

	zassert_true(memcmp(first, zeros, sizeof(first)) != 0, "no random bytes");
	zassert_true(memcmp(first, second, sizeof(first)) != 0, "the same bytes twice");
	zassert_equal(stsafe_a120_emulator_violations(stsafe_a120_test_emulator), 0);
}

ZTEST(stsafe_a120_driver, test_random_bytes_take_1_to_255_bytes)
{
	uint8_t random[STSAFE_A120_RANDOM_SIZE_MAX + 1U] = {0};

	zassert_ok(stsafe_a120_generate_random(stsafe_a120_test_device, random, 1U));
	zassert_equal(stsafe_a120_generate_random(stsafe_a120_test_device, random, 0U), -EINVAL);
	zassert_equal(stsafe_a120_generate_random(stsafe_a120_test_device, random,
						  STSAFE_A120_RANDOM_SIZE_MAX + 1U),
		      -EINVAL);
	zassert_equal(stsafe_a120_generate_random(stsafe_a120_test_device, NULL, 1U), -EINVAL);
}

ZTEST(stsafe_a120_driver, test_echo_takes_1_to_750_bytes)
{
	for (size_t index = 0; index < sizeof(test_message); index++) {
		test_message[index] = (uint8_t)(index * 7U);
	}
	test_identify();
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, test_message, test_echoed_message,
				    STSAFE_A120_ECHO_SIZE_MAX));
	zassert_mem_equal(test_echoed_message, test_message, STSAFE_A120_ECHO_SIZE_MAX);

	zassert_equal(
		stsafe_a120_echo(stsafe_a120_test_device, test_message, test_echoed_message, 0),
		-EINVAL);
	zassert_equal(stsafe_a120_echo(stsafe_a120_test_device, test_message, test_echoed_message,
				       STSAFE_A120_ECHO_SIZE_MAX + 1U),
		      -EINVAL);
	zassert_equal(test_commands(), 1, "a refused length reached the device");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_serial_number_comes_from_the_device_certificate)
{
	const uint8_t serial_number[STSAFE_A120_SERIAL_NUMBER_SIZE] = {
		0x02, 0x0c, 0x1d, 0x2e, 0x3f, 0x40, 0x51, 0x62, 0x73, 0x84, 0x95,
	};
	uint8_t read[STSAFE_A120_SERIAL_NUMBER_SIZE] = {0};

	zassert_ok(stsafe_a120_emulator_write_zone(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_CERTIFICATE_ZONE,
		TEST_SERIAL_NUMBER_OFFSET, serial_number, sizeof(serial_number)));

	zassert_ok(stsafe_a120_read_serial_number(stsafe_a120_test_device, read));

	zassert_mem_equal(read, serial_number, sizeof(serial_number));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_read_zone_returns_its_content)
{
	uint8_t read[32] = {0};

	for (size_t index = 0; index < STSAFE_A120_EMULATOR_DATA_ZONE_SIZE; index++) {
		test_zone[index] = (uint8_t)(0xff - index);
	}
	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator,
						   STSAFE_A120_EMULATOR_DATA_ZONE, 0, test_zone,
						   STSAFE_A120_EMULATOR_DATA_ZONE_SIZE));

	zassert_ok(stsafe_a120_read_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE,
					 100, read, sizeof(read), STSAFE_A120_PROTECTION_NONE));

	zassert_mem_equal(read, &test_zone[100], sizeof(read));
}

ZTEST(stsafe_a120_driver, test_long_read_is_split_into_several_commands)
{
	static uint8_t read[STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE];

	for (size_t index = 0; index < sizeof(test_zone); index++) {
		test_zone[index] = (uint8_t)(index ^ (index >> 8));
	}
	test_identify();
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator,
						   STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0,
						   test_zone, sizeof(test_zone)));

	zassert_ok(stsafe_a120_read_zone(stsafe_a120_test_device,
					 STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0, read,
					 sizeof(read), STSAFE_A120_PROTECTION_NONE));

	zassert_mem_equal(read, test_zone, sizeof(read));
	/* 751 bytes, then 249. */
	zassert_equal(test_commands(), 2);
}

ZTEST(stsafe_a120_driver, test_read_zone_errors)
{
	uint8_t read[2];

	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device,
					    STSAFE_A120_EMULATOR_ZONE_COUNT, 0, read, 1,
					    STSAFE_A120_PROTECTION_NONE),
		      -ENOENT);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE,
					    STSAFE_A120_EMULATOR_DATA_ZONE_SIZE - 1U, read,
					    sizeof(read), STSAFE_A120_PROTECTION_NONE),
		      -EINVAL);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE,
					    0, read, 0, STSAFE_A120_PROTECTION_NONE),
		      -EINVAL);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE,
					    UINT16_MAX, read, sizeof(read),
					    STSAFE_A120_PROTECTION_NONE),
		      -EINVAL);

	/* A zone protected by the host session, read without it. */
	zassert_ok(stsafe_a120_emulator_set_zone_access(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_DATA_ZONE,
		STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST));
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE,
					    0, read, 1, STSAFE_A120_PROTECTION_NONE),
		      -EACCES);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_long_write_is_split_into_several_commands)
{
	static uint8_t written[STSAFE_A120_EMULATOR_DATA_ZONE_SIZE];

	for (size_t index = 0; index < sizeof(test_zone); index++) {
		test_zone[index] = (uint8_t)(0x5a ^ index);
	}
	test_identify();
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	zassert_ok(stsafe_a120_update_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE,
					   0, test_zone, sizeof(written),
					   STSAFE_A120_PROTECTION_NONE));

	zassert_ok(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator,
						  STSAFE_A120_EMULATOR_DATA_ZONE, 0, written,
						  sizeof(written)));
	zassert_mem_equal(written, test_zone, sizeof(written));
	/* 747 bytes, then 253: each command one frame. */
	zassert_equal(test_commands(), 2);
}

ZTEST(stsafe_a120_driver, test_update_zone_errors)
{
	const uint8_t content[2] = {0x01, 0x02};

	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device,
					      STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0, content,
					      sizeof(content), STSAFE_A120_PROTECTION_NONE),
		      -EACCES);
	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device,
					      STSAFE_A120_EMULATOR_COUNTER_ZONE, 0, content,
					      sizeof(content), STSAFE_A120_PROTECTION_NONE),
		      -EINVAL);
	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device,
					      STSAFE_A120_EMULATOR_ZONE_COUNT, 0, content,
					      sizeof(content), STSAFE_A120_PROTECTION_NONE),
		      -ENOENT);
	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device,
					      STSAFE_A120_EMULATOR_DATA_ZONE,
					      STSAFE_A120_EMULATOR_DATA_ZONE_SIZE - 1U, content,
					      sizeof(content), STSAFE_A120_PROTECTION_NONE),
		      -EINVAL);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_corrupted_response_is_reported)
{
	const uint8_t message[] = {0x01, 0x02};
	uint8_t echoed_message[sizeof(message)];

	test_identify();
	stsafe_a120_emulator_corrupt_next_response(stsafe_a120_test_emulator);

	zassert_equal(
		stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message, sizeof(message)),
		-EBADMSG);

	/* The next call works. */
	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));
}

ZTEST(stsafe_a120_driver, test_device_that_does_not_answer_is_reported)
{
	const uint8_t message[] = {0x01};
	uint8_t echoed_message[sizeof(message)];

	test_identify();
	/* More refusals than the attempts of a transfer. */
	stsafe_a120_emulator_refuse_next_transfers(stsafe_a120_test_emulator,
						   CONFIG_TESSERA_STSAFE_A120_RETRY_COUNT + 1U);

	zassert_equal(
		stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message, sizeof(message)),
		-EIO);

	stsafe_a120_emulator_refuse_next_transfers(stsafe_a120_test_emulator, 0);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_refused_transfers_are_retried)
{
	const uint8_t message[] = {0x01};
	uint8_t echoed_message[sizeof(message)] = {0};

	test_identify();
	stsafe_a120_emulator_refuse_next_transfers(stsafe_a120_test_emulator, 3);

	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));
	zassert_mem_equal(echoed_message, message, sizeof(message));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_device_in_standby_is_woken_up)
{
	const uint8_t message[] = {0x5a};
	uint8_t echoed_message[sizeof(message)] = {0};
	struct stsafe_a120_emulator_statistics statistics;

	test_identify();
	stsafe_a120_emulator_set_standby(stsafe_a120_test_emulator, true,
					 TEST_IDLE_TIME_TO_STANDBY_MS);

	/* The caller keeps the device powered, so that it can enter standby between calls. */
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));
	k_sleep(K_MSEC(2 * TEST_IDLE_TIME_TO_STANDBY_MS));
	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_mem_equal(echoed_message, message, sizeof(message));
	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.refused_in_standby, 1);
}

ZTEST(stsafe_a120_driver, test_identified_device_gets_only_the_commands_of_the_call)
{
	const uint8_t message[] = {0x11};
	uint8_t echoed_message[sizeof(message)];

	test_identify();
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));

	zassert_equal(test_commands(), 1);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver, test_device_is_powered_only_during_a_call)
{
	const uint8_t message[] = {0x22};
	uint8_t echoed_message[sizeof(message)];
	uint8_t serial_number[STSAFE_A120_SERIAL_NUMBER_SIZE];

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));
	zassert_false(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator));

	zassert_ok(stsafe_a120_read_serial_number(stsafe_a120_test_device, serial_number));
	zassert_false(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator));

	zassert_equal(stsafe_a120_emulator_violations(stsafe_a120_test_emulator), 0);
}

ZTEST(stsafe_a120_driver, test_held_power_reference_keeps_the_device_powered)
{
	const uint8_t message[] = {0x33};
	uint8_t echoed_message[sizeof(message)];

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
	zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				    sizeof(message)));
	zassert_true(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_false(stsafe_a120_emulator_is_powered(stsafe_a120_test_emulator));
}

/**
 * @brief First thread of the concurrency test: reads of the whole certificate zone.
 *
 * Each read is two Read commands of 23 ms. The polls of a response come 2 ms apart, so the
 * response waits up to 2 ms after the end of the processing: a command of another call sent then
 * would replace it.
 *
 * @param unused0 Unused.
 * @param unused1 Unused.
 * @param unused2 Unused.
 */
static void test_reader_thread(void *unused0, void *unused1, void *unused2)
{
	static uint8_t read[STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE];

	ARG_UNUSED(unused0);
	ARG_UNUSED(unused1);
	ARG_UNUSED(unused2);

	for (int call = 0; call < TEST_CONCURRENT_READS; call++) {
		memset(read, 0, sizeof(read));
		if ((stsafe_a120_read_zone(stsafe_a120_test_device,
					   STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0, read,
					   sizeof(read), STSAFE_A120_PROTECTION_NONE) != 0) ||
		    (memcmp(read, test_zone, sizeof(read)) != 0)) {
			test_thread_failures[0]++;
		}
	}
}

/**
 * @brief Second thread of the concurrency test: echo calls, started during the first read.
 *
 * @param unused0 Unused.
 * @param unused1 Unused.
 * @param unused2 Unused.
 */
static void test_echo_thread(void *unused0, void *unused1, void *unused2)
{
	uint8_t message[16];
	uint8_t echoed_message[sizeof(message)];

	ARG_UNUSED(unused0);
	ARG_UNUSED(unused1);
	ARG_UNUSED(unused2);

	memset(message, 0xa5, sizeof(message));

	for (int call = 0; call < TEST_CONCURRENT_ECHOES; call++) {
		memset(echoed_message, 0, sizeof(echoed_message));
		if ((stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
				      sizeof(message)) != 0) ||
		    (memcmp(echoed_message, message, sizeof(message)) != 0)) {
			test_thread_failures[1]++;
		}
	}
}

ZTEST(stsafe_a120_driver, test_concurrent_calls_are_serialised)
{
	for (size_t index = 0; index < sizeof(test_zone); index++) {
		test_zone[index] = (uint8_t)(index * 13U);
	}
	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator,
						   STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, 0,
						   test_zone, sizeof(test_zone)));
	memset(test_thread_failures, 0, sizeof(test_thread_failures));

	/* Powered for the whole test, so that the calls follow each other without power cycles. */
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));

	(void)k_thread_create(&test_first_thread, test_first_thread_stack,
			      K_THREAD_STACK_SIZEOF(test_first_thread_stack), test_reader_thread,
			      NULL, NULL, NULL, K_PRIO_PREEMPT(1), 0, K_NO_WAIT);
	(void)k_thread_create(&test_second_thread, test_second_thread_stack,
			      K_THREAD_STACK_SIZEOF(test_second_thread_stack), test_echo_thread,
			      NULL, NULL, NULL, K_PRIO_PREEMPT(1), 0,
			      K_MSEC(TEST_CONCURRENT_ECHO_START_MS));

	zassert_ok(k_thread_join(&test_first_thread, K_SECONDS(10)));
	zassert_ok(k_thread_join(&test_second_thread, K_SECONDS(10)));
	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));

	zassert_equal(test_thread_failures[0], 0, "%d reads failed", test_thread_failures[0]);
	zassert_equal(test_thread_failures[1], 0, "%d echoes failed", test_thread_failures[1]);
}

/**
 * @brief Echo call of the suite setup, on a new device in the emulator.
 *
 * @return Result of the call.
 */
static int test_first_call(void)
{
	const uint8_t message[] = {0x00};
	uint8_t echoed_message[sizeof(message)];

	return stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message, sizeof(message));
}

/**
 * @brief Suite setup: the first calls after a simulated boot, each one an identification.
 *
 * The driver forgets the device, as after a boot, so its setup makes the first calls: the driver
 * identifies the device on each of them until one succeeds.
 * test_identification_is_tried_again_until_it_succeeds checks the results.
 *
 * @return No fixture.
 */
static void *stsafe_a120_driver_setup(void)
{
	stsafe_a120_forget_device(stsafe_a120_test_device);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	stsafe_a120_emulator_corrupt_next_response(stsafe_a120_test_emulator);
	test_first_calls.corrupted_response = test_first_call();

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	stsafe_a120_emulator_set_mask_number(stsafe_a120_test_emulator, 0x4600U);
	test_first_calls.other_model = test_first_call();

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	stsafe_a120_emulator_set_mask_number(stsafe_a120_test_emulator, 0x1000U);
	test_first_calls.unknown_model = test_first_call();

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	test_first_calls.expected_model = test_first_call();
	test_first_calls.expected_model_commands = test_commands();

	return NULL;
}

/**
 * @brief Suite setup before each test: new device in the emulator.
 *
 * The driver keeps its identification of the device across the tests.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_driver_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
}

/**
 * @brief Suite teardown after each test: release the power references a failed test kept.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_driver_after(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_refuse_next_transfers(stsafe_a120_test_emulator, 0);
	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

ZTEST_SUITE(stsafe_a120_driver, NULL, stsafe_a120_driver_setup, stsafe_a120_driver_before,
	    stsafe_a120_driver_after, NULL);
