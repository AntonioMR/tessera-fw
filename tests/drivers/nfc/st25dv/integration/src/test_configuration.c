/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the ST25DV driver: static registers, memory areas and their I2C
 * protection.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

#include "st25dv_test.h"

/* Area end register value of the last byte of the ST25DV64KC. */
#define ST25DV_TEST_LAST_END_64KC ST25DV_AREA_END(ST25DV_MEMORY_SIZE_64KC - 1)

/* Area end register value of the last byte of the ST25DV04KC. */
#define ST25DV_TEST_LAST_END_04KC ST25DV_AREA_END(ST25DV_MEMORY_SIZE_04KC - 1)

/* Areas used by the protection tests: area 1 = bytes 0 to 63, area 2 = the rest. */
#define ST25DV_TEST_AREA2_START 64

/* Maximum write time of one row (tW), in milliseconds. */
#define ST25DV_TEST_WRITE_TIME_MS 5

/**
 * @brief Read the three area end registers.
 *
 * @param[out] area_ends ENDA1, ENDA2 and ENDA3.
 */
static void st25dv_test_read_area_ends(uint8_t *area_ends)
{
	zassert_ok(st25dv_read_configuration(st25dv_test_device, ST25DV_REGISTER_ENDA1,
					     &area_ends[0]));
	zassert_ok(st25dv_read_configuration(st25dv_test_device, ST25DV_REGISTER_ENDA2,
					     &area_ends[1]));
	zassert_ok(st25dv_read_configuration(st25dv_test_device, ST25DV_REGISTER_ENDA3,
					     &area_ends[2]));
}

/**
 * @brief Split the memory into area 1 (bytes 0 to 63) and area 2, set the I2C protection of
 * area 2, and close the session.
 *
 * @param area2_protection ST25DV_I2C_PROTECTION_* value of area 2.
 */
static void st25dv_test_protect_area2(uint8_t area2_protection)
{
	const uint8_t area_ends[ST25DV_AREA_END_COUNT] = {
		ST25DV_AREA_END(ST25DV_TEST_AREA2_START - 1),
		ST25DV_TEST_LAST_END_64KC,
		ST25DV_TEST_LAST_END_64KC,
	};

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_ok(st25dv_set_area_ends(st25dv_test_device, area_ends));
	zassert_ok(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_I2CSS,
					      area2_protection << ST25DV_I2CSS_SHIFT(2)));
	zassert_ok(st25dv_close_session(st25dv_test_device));
}

ZTEST(st25dv_configuration, test_static_registers_read_their_factory_values)
{
	const struct {
		uint16_t address;
		uint8_t value;
	} cases[] = {
		{ST25DV_REGISTER_GPO1, 0x11},
		{ST25DV_REGISTER_GPO2, 0x0c},
		{ST25DV_REGISTER_EH_MODE, 0x01},
		{ST25DV_REGISTER_RF_MNGT, 0x00},
		{ST25DV_REGISTER_I2CSS, 0x00},
		{ST25DV_REGISTER_I2C_CFG, 0x1a},
		{ST25DV_REGISTER_LOCK_CFG, 0x00},
		{ST25DV_REGISTER_ENDA1, ST25DV_TEST_LAST_END_64KC},
	};

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		uint8_t value;

		zassert_ok(
			st25dv_read_configuration(st25dv_test_device, cases[index].address, &value),
			"case %zu", index);
		zassert_equal(value, cases[index].value, "register 0x%04x", cases[index].address);
	}
}

ZTEST(st25dv_configuration, test_address_outside_the_writable_registers_is_refused)
{
	uint8_t value;

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	zassert_equal(st25dv_read_configuration(st25dv_test_device, 0x0024, &value), -EINVAL);
	zassert_equal(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_IC_REF, 0x51),
		      -EINVAL);
	zassert_equal(st25dv_write_configuration(st25dv_test_device, 0x0024, 0), -EINVAL);
}

ZTEST(st25dv_configuration, test_closed_session_refuses_register_writes)
{
	uint8_t value;

	zassert_equal(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_GPO2, 0x08),
		      -EACCES);

	zassert_ok(st25dv_read_configuration(st25dv_test_device, ST25DV_REGISTER_GPO2, &value));
	zassert_equal(value, 0x0c);
}

ZTEST(st25dv_configuration, test_register_write_persists_after_the_session)
{
	struct st25dv_emulator_statistics statistics;
	uint8_t value;
	int64_t start;

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	start = k_uptime_get();
	zassert_ok(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_GPO2, 0x08));
	zassert_true(k_uptime_get() - start >= ST25DV_TEST_WRITE_TIME_MS,
		     "returned before the end of the write cycle");
	zassert_ok(st25dv_close_session(st25dv_test_device));

	zassert_ok(st25dv_read_configuration(st25dv_test_device, ST25DV_REGISTER_GPO2, &value));
	zassert_equal(value, 0x08);
	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.programmed_rows, 1);
}

ZTEST(st25dv_configuration, test_device_address_change_is_refused)
{
	uint8_t value;

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	/* Another E0, then another device code. */
	zassert_equal(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_I2C_CFG, 0x0a),
		      -EINVAL);
	zassert_equal(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_I2C_CFG, 0x1b),
		      -EINVAL);

	/* The other bits can change. */
	zassert_ok(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_I2C_CFG,
					      0x1a | ST25DV_I2C_CFG_RF_SWITCHOFF_ENABLE));
	zassert_ok(st25dv_read_configuration(st25dv_test_device, ST25DV_REGISTER_I2C_CFG, &value));
	zassert_equal(value, 0x1a | ST25DV_I2C_CFG_RF_SWITCHOFF_ENABLE);
}

ZTEST(st25dv_configuration, test_memory_is_split_and_merged_as_in_the_datasheet_example)
{
	/* Datasheet example (ST25DV64KC): two areas, then four, then two equal ones. */
	const uint8_t steps[][ST25DV_AREA_END_COUNT] = {
		{0x10, 0xff, 0xff},
		{0x3f, 0x5f, 0xbf},
		{0x7f, 0xff, 0xff},
	};

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	for (size_t index = 0; index < ARRAY_SIZE(steps); index++) {
		uint8_t area_ends[ST25DV_AREA_END_COUNT];

		zassert_ok(st25dv_set_area_ends(st25dv_test_device, steps[index]), "step %zu",
			   index);

		st25dv_test_read_area_ends(area_ends);
		zassert_mem_equal(area_ends, steps[index], sizeof(area_ends), "step %zu", index);
	}
}

ZTEST(st25dv_configuration, test_invalid_area_ends_are_refused)
{
	const uint8_t cases[][ST25DV_AREA_END_COUNT] = {
		{0x05, 0x05, 0xff}, /* two equal ends before the end of memory */
		{0x06, 0x05, 0xff}, /* ends in the wrong order */
		{0xff, 0x05, 0xff}, /* an end after the last one */
		{0x05, 0x06, 0x06}, /* the same, for ENDA3 */
	};

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(st25dv_set_area_ends(st25dv_test_device, cases[index]), -EINVAL,
			      "case %zu", index);
	}
}

ZTEST(st25dv_configuration, test_area_ends_beyond_a_smaller_memory_are_refused)
{
	const uint8_t beyond[ST25DV_AREA_END_COUNT] = {0x01, 0x02, ST25DV_TEST_LAST_END_04KC + 1};
	const uint8_t within[ST25DV_AREA_END_COUNT] = {0x01, 0x02, ST25DV_TEST_LAST_END_04KC};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	st25dv_emulator_reset(st25dv_test_emulator, ST25DV_EMULATOR_VARIANT_04KC);
	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	zassert_equal(st25dv_set_area_ends(st25dv_test_device, beyond), -EINVAL);
	zassert_ok(st25dv_set_area_ends(st25dv_test_device, within));
}

ZTEST(st25dv_configuration, test_unchanged_area_ends_are_not_written)
{
	const uint8_t factory[ST25DV_AREA_END_COUNT] = {
		ST25DV_TEST_LAST_END_64KC,
		ST25DV_TEST_LAST_END_64KC,
		ST25DV_TEST_LAST_END_64KC,
	};
	struct st25dv_emulator_statistics statistics;

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	zassert_ok(st25dv_set_area_ends(st25dv_test_device, factory));

	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.programmed_rows, 0);
}

ZTEST(st25dv_configuration, test_area_ends_need_the_session)
{
	const uint8_t area_ends[ST25DV_AREA_END_COUNT] = {0x10, 0xff, 0xff};

	zassert_equal(st25dv_set_area_ends(st25dv_test_device, area_ends), -EACCES);
}

ZTEST(st25dv_configuration, test_write_protected_area_needs_the_session)
{
	uint8_t data[4] = {1, 2, 3, 4};

	st25dv_test_protect_area2(ST25DV_I2C_PROTECTION_WRITE);

	zassert_equal(st25dv_write(st25dv_test_device, ST25DV_TEST_AREA2_START, data, sizeof(data)),
		      -EACCES);
	zassert_ok(st25dv_write(st25dv_test_device, 0, data, sizeof(data)), "area 1 is free");

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_ok(st25dv_write(st25dv_test_device, ST25DV_TEST_AREA2_START, data, sizeof(data)));
}

ZTEST(st25dv_configuration, test_read_protected_area_reads_as_unreadable)
{
	uint8_t secret[8];
	uint8_t content[8];

	memset(secret, 0x11, sizeof(secret));
	zassert_ok(st25dv_emulator_write_memory(st25dv_test_emulator, ST25DV_TEST_AREA2_START,
						secret, sizeof(secret)));
	st25dv_test_protect_area2(ST25DV_I2C_PROTECTION_READ_WRITE);

	/* Four bytes of area 1, then four bytes of area 2. */
	zassert_ok(st25dv_read(st25dv_test_device, ST25DV_TEST_AREA2_START - 4, content,
			       sizeof(content)));
	zassert_mem_equal(content, ((const uint8_t[]){0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}),
			  sizeof(content));

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_ok(
		st25dv_read(st25dv_test_device, ST25DV_TEST_AREA2_START, content, sizeof(content)));
	zassert_mem_equal(content, secret, sizeof(content));
}

ZTEST(st25dv_configuration, test_write_stops_at_the_first_refused_row)
{
	const uint8_t untouched[32] = {0};
	uint8_t written[64];
	uint8_t content[64];

	st25dv_test_protect_area2(ST25DV_I2C_PROTECTION_WRITE);
	st25dv_test_fill_pattern(written, sizeof(written), 4);

	/* Bytes 32 to 95: two rows in area 1, then two rows in the protected area 2. */
	zassert_equal(st25dv_write(st25dv_test_device, 32, written, sizeof(written)), -EACCES);

	zassert_ok(st25dv_emulator_read_memory(st25dv_test_emulator, 32, content, sizeof(content)));
	zassert_mem_equal(content, written, 32, "rows of area 1 not written");
	zassert_mem_equal(&content[32], untouched, sizeof(untouched), "area 2 written");
}

ZTEST(st25dv_configuration, test_locked_first_blocks_refuse_writes)
{
	uint8_t data[4] = {1, 2, 3, 4};

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_ok(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_LOCK_CCFILE,
					      ST25DV_LOCK_CCFILE_BLOCK0));

	/* The lock applies even with the session open. */
	zassert_equal(st25dv_write(st25dv_test_device, 0, data, sizeof(data)), -EACCES);
	zassert_ok(st25dv_write(st25dv_test_device, 4, data, sizeof(data)));
}

ZTEST_SUITE(st25dv_configuration, NULL, NULL, st25dv_test_reset, st25dv_test_close_session, NULL);
