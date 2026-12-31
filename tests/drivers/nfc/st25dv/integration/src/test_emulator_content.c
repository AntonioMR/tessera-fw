/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the ST25DV emulator: its content across a restart, seen by the driver.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

#include "st25dv_test.h"

/* Address of the static register RF_MNGT, and its RF_DISABLE bit. */
#define ST25DV_TEST_REGISTER_RF_MNGT 0x0003U
#define ST25DV_TEST_RF_DISABLE       0x01U

/* Address of the dynamic register RF_MNGT_Dyn. */
#define ST25DV_TEST_DYNAMIC_REGISTER_RF_MNGT 0x2003U

/* Offset of the test data in the user memory. */
#define ST25DV_TEST_DATA_OFFSET 200U

/* Memory size of no variant. */
#define ST25DV_TEST_UNKNOWN_MEMORY_SIZE 1000U

/* Content of the emulator: too large for the stack. */
static struct st25dv_emulator_content st25dv_test_content;
static struct st25dv_emulator_content st25dv_test_restored_content;

ZTEST(st25dv_emulator_content, test_content_survives_a_restart)
{
	uint8_t written[32];
	uint8_t read[sizeof(written)];
	uint8_t static_register = 0;

	st25dv_test_fill_pattern(written, sizeof(written), 3);
	zassert_ok(st25dv_emulator_write_memory(st25dv_test_emulator, ST25DV_TEST_DATA_OFFSET,
						written, sizeof(written)));
	zassert_ok(st25dv_emulator_set_static_register(
		st25dv_test_emulator, ST25DV_TEST_REGISTER_RF_MNGT, ST25DV_TEST_RF_DISABLE));
	st25dv_emulator_set_password(st25dv_test_emulator, st25dv_test_unit_password);
	st25dv_emulator_get_content(st25dv_test_emulator, &st25dv_test_content);

	st25dv_emulator_reset(st25dv_test_emulator, ST25DV_EMULATOR_VARIANT_64KC);
	zassert_ok(st25dv_read(st25dv_test_device, ST25DV_TEST_DATA_OFFSET, read, sizeof(read)));
	zassert_true(memcmp(read, written, sizeof(read)) != 0, "a new device has no data");

	zassert_ok(st25dv_emulator_set_content(st25dv_test_emulator, &st25dv_test_content));

	zassert_ok(st25dv_read(st25dv_test_device, ST25DV_TEST_DATA_OFFSET, read, sizeof(read)));
	zassert_mem_equal(read, written, sizeof(read));
	zassert_ok(st25dv_read_configuration(st25dv_test_device, ST25DV_TEST_REGISTER_RF_MNGT,
					     &static_register));
	zassert_equal(static_register, ST25DV_TEST_RF_DISABLE);
	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_unit_password));
	zassert_ok(st25dv_close_session(st25dv_test_device));
}

/* The open session keeps the device powered: the driver does not boot it again. */
ZTEST(st25dv_emulator_content, test_restart_loses_the_volatile_state)
{
	uint8_t dynamic_register = 0;

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_true(st25dv_emulator_is_session_open(st25dv_test_emulator));
	zassert_ok(st25dv_emulator_set_static_register(
		st25dv_test_emulator, ST25DV_TEST_REGISTER_RF_MNGT, ST25DV_TEST_RF_DISABLE));

	st25dv_emulator_get_content(st25dv_test_emulator, &st25dv_test_content);
	zassert_ok(st25dv_emulator_set_content(st25dv_test_emulator, &st25dv_test_content));

	zassert_false(st25dv_emulator_is_session_open(st25dv_test_emulator));
	zassert_ok(st25dv_read_dynamic_register(
		st25dv_test_device, ST25DV_TEST_DYNAMIC_REGISTER_RF_MNGT, &dynamic_register));
	zassert_equal(dynamic_register, ST25DV_TEST_RF_DISABLE,
		      "the dynamic registers are loaded from the static ones");
}

ZTEST(st25dv_emulator_content, test_restart_keeps_the_variant)
{
	static const enum st25dv_emulator_variant variants[] = {
		ST25DV_EMULATOR_VARIANT_04KC,
		ST25DV_EMULATOR_VARIANT_16KC,
		ST25DV_EMULATOR_VARIANT_64KC,
	};

	for (size_t index = 0; index < ARRAY_SIZE(variants); index++) {
		st25dv_emulator_reset(st25dv_test_emulator, variants[index]);
		st25dv_emulator_get_content(st25dv_test_emulator, &st25dv_test_content);
		st25dv_emulator_reset(st25dv_test_emulator,
				      variants[(index + 1U) % ARRAY_SIZE(variants)]);

		zassert_ok(st25dv_emulator_set_content(st25dv_test_emulator, &st25dv_test_content));

		st25dv_emulator_get_content(st25dv_test_emulator, &st25dv_test_restored_content);
		zassert_mem_equal(&st25dv_test_restored_content, &st25dv_test_content,
				  sizeof(st25dv_test_content), "variant %zu", index);
	}
}

ZTEST(st25dv_emulator_content, test_unknown_memory_size_is_refused)
{
	static const uint8_t data[] = {0x5a, 0xa5};
	uint8_t read[sizeof(data)];

	st25dv_emulator_get_content(st25dv_test_emulator, &st25dv_test_content);
	st25dv_test_content.memory_size = ST25DV_TEST_UNKNOWN_MEMORY_SIZE;
	zassert_ok(st25dv_emulator_write_memory(st25dv_test_emulator, 0, data, sizeof(data)));

	zassert_equal(st25dv_emulator_set_content(st25dv_test_emulator, &st25dv_test_content),
		      -EINVAL);

	zassert_ok(st25dv_emulator_read_memory(st25dv_test_emulator, 0, read, sizeof(read)));
	zassert_mem_equal(read, data, sizeof(data), "the device is unchanged");
}

ZTEST_SUITE(st25dv_emulator_content, NULL, NULL, st25dv_test_reset, st25dv_test_close_session,
	    NULL);
