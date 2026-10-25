/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests of the ST25DV driver on the prototype: identification and user memory access on the
 * real device, through the public driver API only.
 *
 * The memory test writes to the end of the user memory and restores its content afterwards. It
 * needs a device whose last area is not write-protected over I2C, as in the factory state.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>

/* Bytes written by the memory test: the end of one EEPROM row and two whole rows. */
#define ST25DV_PROTOTYPE_TEST_LENGTH 40

static const struct device *const st25dv_prototype_device = DEVICE_DT_GET(DT_NODELABEL(st25dv));

/** @verifies COM-08 */
ZTEST(st25dv_prototype, test_bill_of_materials_variant_is_identified)
{
	struct st25dv_information information;

	zassert_true(device_is_ready(st25dv_prototype_device));
	zassert_ok(st25dv_get_information(st25dv_prototype_device, &information));

	zassert_equal(information.memory_size, ST25DV_MEMORY_SIZE_64KC);
	zassert_equal(information.ic_reference, ST25DV_IC_REFERENCE_16KC_64KC);
	zassert_equal(information.uid[7], 0xe0, "ISO/IEC 15693 allocation class");
	zassert_equal(information.uid[6], 0x02, "IC manufacturer code of ST");
	TC_PRINT("IC revision 0x%02x\n", information.ic_revision);
}

/** @verifies COM-08 */
ZTEST(st25dv_prototype, test_written_data_reads_back)
{
	struct st25dv_information information;
	uint8_t original[ST25DV_PROTOTYPE_TEST_LENGTH];
	uint8_t written[ST25DV_PROTOTYPE_TEST_LENGTH];
	uint8_t read[ST25DV_PROTOTYPE_TEST_LENGTH];
	uint16_t offset;

	zassert_ok(st25dv_get_information(st25dv_prototype_device, &information));
	offset = information.memory_size - ST25DV_PROTOTYPE_TEST_LENGTH;

	zassert_ok(st25dv_read(st25dv_prototype_device, offset, original, sizeof(original)));
	for (size_t index = 0; index < sizeof(written); index++) {
		written[index] = (uint8_t)~original[index];
	}

	zassert_ok(st25dv_write(st25dv_prototype_device, offset, written, sizeof(written)));
	zassert_ok(st25dv_read(st25dv_prototype_device, offset, read, sizeof(read)));
	zassert_mem_equal(read, written, sizeof(read));

	zassert_ok(st25dv_write(st25dv_prototype_device, offset, original, sizeof(original)));
	zassert_ok(st25dv_read(st25dv_prototype_device, offset, read, sizeof(read)));
	zassert_mem_equal(read, original, sizeof(read), "content not restored");
}

ZTEST_SUITE(st25dv_prototype, NULL, NULL, NULL, NULL, NULL);
