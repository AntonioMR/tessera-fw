/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the ST25DV driver: identification of the device and of its variant.
 *
 * Tests that change the emulated device need the identification to be read again, which the
 * driver does after each power-up: they run with runtime power management only.
 */

#include <errno.h>

#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

#include "st25dv_test.h"

/* IC reference of a device of another family. */
#define ST25DV_TEST_FOREIGN_IC_REFERENCE 0x24

ZTEST(st25dv_identification, test_bill_of_materials_variant_is_identified)
{
	struct st25dv_information information;

	zassert_ok(st25dv_get_information(st25dv_test_device, &information));

	zassert_equal(information.memory_size, ST25DV_MEMORY_SIZE_64KC);
	zassert_equal(information.ic_reference, ST25DV_IC_REFERENCE_16KC_64KC);
	zassert_equal(information.uid[7], 0xe0, "ISO/IEC 15693 allocation class");
	zassert_equal(information.uid[6], 0x02, "IC manufacturer code of ST");
}

ZTEST(st25dv_identification, test_each_variant_is_identified)
{
	const struct {
		enum st25dv_emulator_variant variant;
		uint16_t memory_size;
		uint8_t ic_reference;
	} cases[] = {
		{ST25DV_EMULATOR_VARIANT_04KC, ST25DV_MEMORY_SIZE_04KC, ST25DV_IC_REFERENCE_04KC},
		{ST25DV_EMULATOR_VARIANT_16KC, ST25DV_MEMORY_SIZE_16KC,
		 ST25DV_IC_REFERENCE_16KC_64KC},
		{ST25DV_EMULATOR_VARIANT_64KC, ST25DV_MEMORY_SIZE_64KC,
		 ST25DV_IC_REFERENCE_16KC_64KC},
	};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		struct st25dv_information information;

		st25dv_emulator_reset(st25dv_test_emulator, cases[index].variant);

		zassert_ok(st25dv_get_information(st25dv_test_device, &information));
		zassert_equal(information.memory_size, cases[index].memory_size, "case %zu", index);
		zassert_equal(information.ic_reference, cases[index].ic_reference, "case %zu",
			      index);
	}
}

ZTEST(st25dv_identification, test_device_of_another_family_is_refused)
{
	struct st25dv_information information;
	uint8_t byte;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(st25dv_emulator_set_static_register(st25dv_test_emulator, ST25DV_REGISTER_IC_REF,
						       ST25DV_TEST_FOREIGN_IC_REFERENCE));

	zassert_equal(st25dv_get_information(st25dv_test_device, &information), -ENODEV);
	zassert_equal(st25dv_read(st25dv_test_device, 0, &byte, sizeof(byte)), -ENODEV);
	zassert_equal(st25dv_write(st25dv_test_device, 0, &byte, sizeof(byte)), -ENODEV);
}

ZTEST(st25dv_identification, test_memory_size_that_does_not_match_the_reference_is_refused)
{
	struct st25dv_information information;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	/* IC reference of the ST25DV04KC on a device with 8192 bytes. */
	zassert_ok(st25dv_emulator_set_static_register(st25dv_test_emulator, ST25DV_REGISTER_IC_REF,
						       ST25DV_IC_REFERENCE_04KC));

	zassert_equal(st25dv_get_information(st25dv_test_device, &information), -ENODEV);
}

ZTEST(st25dv_identification, test_identification_waits_for_the_rf_interface)
{
	struct st25dv_information information;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	st25dv_emulator_set_rf_busy(st25dv_test_emulator, true);
	zassert_equal(st25dv_get_information(st25dv_test_device, &information), -EBUSY);

	st25dv_emulator_set_rf_busy(st25dv_test_emulator, false);
	zassert_ok(st25dv_get_information(st25dv_test_device, &information));
}

ZTEST_SUITE(st25dv_identification, NULL, NULL, st25dv_test_reset, NULL, NULL);
