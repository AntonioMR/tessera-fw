/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the ST25DV driver: user memory read and write.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

#include "st25dv_test.h"

/* EEPROM row size of the device. */
#define ST25DV_TEST_ROW_SIZE 16

/* Maximum write time of one row (tW), in microseconds. */
#define ST25DV_TEST_WRITE_TIME_US 5000

/* Buffers for whole-memory transfers. */
static uint8_t st25dv_test_written[ST25DV_MEMORY_SIZE_64KC];
static uint8_t st25dv_test_read[ST25DV_MEMORY_SIZE_64KC];

ZTEST(st25dv_memory, test_written_data_reads_back)
{
	const struct {
		uint16_t offset;
		size_t length;
	} cases[] = {
		{0, 1},
		{0, ST25DV_TEST_ROW_SIZE},
		{5, 3},
		{14, 4},
		{100, 300},
		{ST25DV_MEMORY_SIZE_64KC - 1, 1},
		{ST25DV_MEMORY_SIZE_64KC - 600, 600},
	};

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		uint16_t offset = cases[index].offset;
		size_t length = cases[index].length;

		st25dv_test_fill_pattern(st25dv_test_written, length, (uint8_t)index);

		zassert_ok(st25dv_write(st25dv_test_device, offset, st25dv_test_written, length),
			   "case %zu", index);
		zassert_ok(st25dv_read(st25dv_test_device, offset, st25dv_test_read, length),
			   "case %zu", index);
		zassert_mem_equal(st25dv_test_read, st25dv_test_written, length, "case %zu", index);

		zassert_ok(st25dv_emulator_read_memory(st25dv_test_emulator, offset,
						       st25dv_test_read, length));
		zassert_mem_equal(st25dv_test_read, st25dv_test_written, length,
				  "case %zu: device content", index);
	}
}

ZTEST(st25dv_memory, test_write_leaves_the_neighbouring_bytes_unchanged)
{
	uint8_t data[3] = {0xa1, 0xa2, 0xa3};
	uint8_t content[8];

	memset(st25dv_test_written, 0x5a, sizeof(content));
	zassert_ok(st25dv_emulator_write_memory(st25dv_test_emulator, 20, st25dv_test_written,
						sizeof(content)));

	zassert_ok(st25dv_write(st25dv_test_device, 22, data, sizeof(data)));

	zassert_ok(st25dv_emulator_read_memory(st25dv_test_emulator, 20, content, sizeof(content)));
	zassert_mem_equal(content,
			  ((const uint8_t[]){0x5a, 0x5a, 0xa1, 0xa2, 0xa3, 0x5a, 0x5a, 0x5a}),
			  sizeof(content));
}

/** @verifies COM-08 */
ZTEST(st25dv_memory, test_write_programs_one_row_per_transfer)
{
	struct st25dv_emulator_statistics statistics;

	st25dv_test_fill_pattern(st25dv_test_written, 40, 1);

	/* Bytes 8 to 47: the end of row 0, row 1 and row 2. */
	zassert_ok(st25dv_write(st25dv_test_device, 8, st25dv_test_written, 40));

	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.write_transfers, 3);
	zassert_equal(statistics.programmed_rows, 3);
	zassert_equal(statistics.largest_write, ST25DV_TEST_ROW_SIZE);
}

/** @verifies COM-08 */
ZTEST(st25dv_memory, test_write_waits_for_each_write_cycle)
{
	struct st25dv_emulator_statistics statistics;
	int64_t start;

	st25dv_test_fill_pattern(st25dv_test_written, 3 * ST25DV_TEST_ROW_SIZE, 2);

	start = k_uptime_get();
	zassert_ok(
		st25dv_write(st25dv_test_device, 0, st25dv_test_written, 3 * ST25DV_TEST_ROW_SIZE));

	zassert_true(k_uptime_get() - start >= (3 * ST25DV_TEST_WRITE_TIME_US) / 1000,
		     "returned before the end of the three write cycles");

	/* The device did not answer during the write cycles: the driver polled it. */
	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_true(statistics.refused_transfers > 0);
}

ZTEST(st25dv_memory, test_long_read_is_split_for_the_rf_interface)
{
	struct st25dv_emulator_statistics statistics;

	st25dv_test_fill_pattern(st25dv_test_written, sizeof(st25dv_test_written), 3);
	zassert_ok(st25dv_emulator_write_memory(st25dv_test_emulator, 0, st25dv_test_written,
						sizeof(st25dv_test_written)));

	zassert_ok(st25dv_read(st25dv_test_device, 0, st25dv_test_read, sizeof(st25dv_test_read)));

	zassert_mem_equal(st25dv_test_read, st25dv_test_written, sizeof(st25dv_test_read));
	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_true(statistics.largest_read <= 256, "read transfer of %zu bytes",
		     statistics.largest_read);
}

ZTEST(st25dv_memory, test_whole_memory_of_each_variant_round_trips)
{
	const struct {
		enum st25dv_emulator_variant variant;
		uint16_t memory_size;
	} cases[] = {
		{ST25DV_EMULATOR_VARIANT_04KC, ST25DV_MEMORY_SIZE_04KC},
		{ST25DV_EMULATOR_VARIANT_16KC, ST25DV_MEMORY_SIZE_16KC},
		{ST25DV_EMULATOR_VARIANT_64KC, ST25DV_MEMORY_SIZE_64KC},
	};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		size_t memory_size = cases[index].memory_size;

		st25dv_emulator_reset(st25dv_test_emulator, cases[index].variant);
		st25dv_test_fill_pattern(st25dv_test_written, memory_size, (uint8_t)index);

		zassert_ok(st25dv_write(st25dv_test_device, 0, st25dv_test_written, memory_size),
			   "case %zu", index);
		zassert_ok(st25dv_read(st25dv_test_device, 0, st25dv_test_read, memory_size),
			   "case %zu", index);
		zassert_mem_equal(st25dv_test_read, st25dv_test_written, memory_size, "case %zu",
				  index);
	}
}

ZTEST(st25dv_memory, test_access_outside_the_memory_is_refused)
{
	struct st25dv_emulator_statistics statistics;
	uint8_t buffer[4] = {0};

	zassert_equal(st25dv_write(st25dv_test_device, ST25DV_MEMORY_SIZE_64KC - 2, buffer,
				   sizeof(buffer)),
		      -EINVAL);
	zassert_equal(st25dv_write(st25dv_test_device, ST25DV_MEMORY_SIZE_64KC, buffer, 1),
		      -EINVAL);
	zassert_equal(st25dv_read(st25dv_test_device, ST25DV_MEMORY_SIZE_64KC - 2, buffer,
				  sizeof(buffer)),
		      -EINVAL);
	zassert_equal(st25dv_read(st25dv_test_device, 0, buffer, SIZE_MAX), -EINVAL);

	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.write_transfers, 0);
}

ZTEST(st25dv_memory, test_access_outside_a_smaller_variant_is_refused)
{
	uint8_t buffer[4] = {0};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	st25dv_emulator_reset(st25dv_test_emulator, ST25DV_EMULATOR_VARIANT_04KC);

	zassert_equal(st25dv_write(st25dv_test_device, ST25DV_MEMORY_SIZE_04KC - 2, buffer,
				   sizeof(buffer)),
		      -EINVAL);
	zassert_equal(st25dv_read(st25dv_test_device, ST25DV_MEMORY_SIZE_04KC, buffer, 1), -EINVAL);
}

ZTEST(st25dv_memory, test_zero_length_access_does_nothing)
{
	struct st25dv_emulator_statistics statistics;

	zassert_ok(st25dv_write(st25dv_test_device, 0, NULL, 0));
	zassert_ok(st25dv_read(st25dv_test_device, 0, NULL, 0));

	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.write_transfers, 0);
	zassert_equal(statistics.read_transfers, 0);
}

ZTEST(st25dv_memory, test_busy_device_is_reported)
{
	uint8_t data[4] = {1, 2, 3, 4};
	uint8_t content[4];

	st25dv_emulator_set_rf_busy(st25dv_test_emulator, true);

	zassert_equal(st25dv_write(st25dv_test_device, 0, data, sizeof(data)), -EBUSY);
	zassert_equal(st25dv_read(st25dv_test_device, 0, content, sizeof(content)), -EBUSY);

	st25dv_emulator_set_rf_busy(st25dv_test_emulator, false);
	zassert_ok(st25dv_emulator_read_memory(st25dv_test_emulator, 0, content, sizeof(content)));
	zassert_mem_equal(content, ((const uint8_t[]){0, 0, 0, 0}), sizeof(content),
			  "written while busy");
}

ZTEST(st25dv_memory, test_transfer_refused_once_is_repeated)
{
	uint8_t data[4] = {5, 6, 7, 8};
	uint8_t content[4];

	/*
	 * The refusal hits the first transfer of each call: the identification after a power-up,
	 * or the access itself.
	 */
	st25dv_emulator_refuse_next_transfers(st25dv_test_emulator, 1);
	zassert_ok(st25dv_write(st25dv_test_device, 0, data, sizeof(data)));

	st25dv_emulator_refuse_next_transfers(st25dv_test_emulator, 1);
	zassert_ok(st25dv_read(st25dv_test_device, 0, content, sizeof(content)));
	zassert_mem_equal(content, data, sizeof(data));
}

ZTEST(st25dv_memory, test_device_silent_after_a_write_is_busy)
{
	uint8_t data[4] = {9, 10, 11, 12};
	uint8_t content[sizeof(data)];

	/* As an RF request that takes the device at the end of the write cycle. */
	st25dv_emulator_set_write_time(st25dv_test_emulator, 50000);

	zassert_equal(st25dv_write(st25dv_test_device, 0, data, sizeof(data)), -EBUSY);

	/* The device had acknowledged the data: once it answers again, the data is there. */
	k_sleep(K_MSEC(50));
	zassert_ok(st25dv_read(st25dv_test_device, 0, content, sizeof(content)));
	zassert_mem_equal(content, data, sizeof(data));
}

ZTEST_SUITE(st25dv_memory, NULL, NULL, st25dv_test_reset, NULL, NULL);
