/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the emulated provisioning data.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>

/** Provisioning data of the test devicetree. */
static const struct device *const provisioning_data_test_device =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/** ST25DV passwords: the one of a provisioned unit, and a replacement. */
static const uint8_t provisioning_data_test_passwords[][PROVISIONING_DATA_ST25DV_PASSWORD_SIZE] = {
	{0x3c, 0x9a, 0x51, 0xe7, 0x08, 0xd4, 0x6b, 0x22},
	{0x91, 0x0e, 0xc5, 0x37, 0xfa, 0x62, 0x1b, 0x84},
};

/** STSAFE-A120 host keys of a provisioned unit: host MAC key, then host cipher key. */
static const uint8_t provisioning_data_test_host_keys[] = {
	0x5e, 0x13, 0xa8, 0x47, 0xd0, 0x2b, 0x96, 0x7c, 0xe1, 0x34, 0x8f,
	0x0a, 0xb5, 0x69, 0xc2, 0x1d, 0x72, 0xfb, 0x06, 0x9d, 0x4a, 0xe3,
	0x18, 0xc7, 0x5b, 0x80, 0x2e, 0xd9, 0x67, 0x11, 0xac, 0x35,
};
BUILD_ASSERT(sizeof(provisioning_data_test_host_keys) ==
	     PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE);

/**
 * @brief Suite setup before each test: a unit before production, without provisioning data.
 *
 * @param fixture Unused.
 */
static void provisioning_data_test_erase(void *fixture)
{
	ARG_UNUSED(fixture);

	provisioning_data_emulated_erase(provisioning_data_test_device);
}

ZTEST_SUITE(provisioning_data_emulated, NULL, NULL, provisioning_data_test_erase, NULL, NULL);

ZTEST(provisioning_data_emulated, test_device_is_ready)
{
	zassert_true(device_is_ready(provisioning_data_test_device));
}

ZTEST(provisioning_data_emulated, test_item_sizes_are_known)
{
	zassert_equal(provisioning_data_item_size(PROVISIONING_DATA_ITEM_ST25DV_PASSWORD),
		      PROVISIONING_DATA_ST25DV_PASSWORD_SIZE);
	zassert_equal(provisioning_data_item_size(PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS),
		      PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE);
	zassert_equal(PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE, 32);
	zassert_equal(provisioning_data_item_size(PROVISIONING_DATA_ITEM_PRODUCT_SERIAL_NUMBER),
		      PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_SIZE);
	zassert_equal(PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_SIZE, 4);
	zassert_equal(provisioning_data_item_size(PROVISIONING_DATA_ITEM_COUNT), 0);
}

ZTEST(provisioning_data_emulated, test_items_are_independent)
{
	uint8_t password[PROVISIONING_DATA_ST25DV_PASSWORD_SIZE] = {0};
	uint8_t host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {0};

	zassert_ok(provisioning_data_emulated_write(
		provisioning_data_test_device, PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS,
		provisioning_data_test_host_keys, sizeof(provisioning_data_test_host_keys)));

	zassert_equal(provisioning_data_read(provisioning_data_test_device,
					     PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, password,
					     sizeof(password)),
		      -ENOENT);

	zassert_ok(provisioning_data_emulated_write(
		provisioning_data_test_device, PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
		provisioning_data_test_passwords[0], sizeof(provisioning_data_test_passwords[0])));

	zassert_ok(provisioning_data_read(provisioning_data_test_device,
					  PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS, host_keys,
					  sizeof(host_keys)));
	zassert_mem_equal(host_keys, provisioning_data_test_host_keys, sizeof(host_keys));
	zassert_ok(provisioning_data_read(provisioning_data_test_device,
					  PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, password,
					  sizeof(password)));
	zassert_mem_equal(password, provisioning_data_test_passwords[0], sizeof(password));
}

ZTEST(provisioning_data_emulated, test_unwritten_item_is_not_provisioned)
{
	uint8_t buffer[PROVISIONING_DATA_ST25DV_PASSWORD_SIZE];
	const uint8_t unchanged[sizeof(buffer)] = {0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa};

	(void)memcpy(buffer, unchanged, sizeof(buffer));

	zassert_equal(provisioning_data_read(provisioning_data_test_device,
					     PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, buffer,
					     sizeof(buffer)),
		      -ENOENT);
	zassert_mem_equal(buffer, unchanged, sizeof(buffer));
}

ZTEST(provisioning_data_emulated, test_written_item_reads_back)
{
	uint8_t buffer[PROVISIONING_DATA_ST25DV_PASSWORD_SIZE] = {0};

	zassert_ok(provisioning_data_emulated_write(
		provisioning_data_test_device, PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
		provisioning_data_test_passwords[0], sizeof(provisioning_data_test_passwords[0])));

	zassert_ok(provisioning_data_read(provisioning_data_test_device,
					  PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, buffer,
					  sizeof(buffer)));
	zassert_mem_equal(buffer, provisioning_data_test_passwords[0], sizeof(buffer));
}

ZTEST(provisioning_data_emulated, test_new_write_replaces_the_value)
{
	uint8_t buffer[PROVISIONING_DATA_ST25DV_PASSWORD_SIZE] = {0};

	zassert_ok(provisioning_data_emulated_write(
		provisioning_data_test_device, PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
		provisioning_data_test_passwords[0], sizeof(provisioning_data_test_passwords[0])));
	zassert_ok(provisioning_data_emulated_write(
		provisioning_data_test_device, PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
		provisioning_data_test_passwords[1], sizeof(provisioning_data_test_passwords[1])));

	zassert_ok(provisioning_data_read(provisioning_data_test_device,
					  PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, buffer,
					  sizeof(buffer)));
	zassert_mem_equal(buffer, provisioning_data_test_passwords[1], sizeof(buffer));
}

ZTEST(provisioning_data_emulated, test_erase_removes_every_item)
{
	uint8_t buffer[PROVISIONING_DATA_ST25DV_PASSWORD_SIZE];

	zassert_ok(provisioning_data_emulated_write(
		provisioning_data_test_device, PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
		provisioning_data_test_passwords[0], sizeof(provisioning_data_test_passwords[0])));

	provisioning_data_emulated_erase(provisioning_data_test_device);

	zassert_equal(provisioning_data_read(provisioning_data_test_device,
					     PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, buffer,
					     sizeof(buffer)),
		      -ENOENT);
}

ZTEST(provisioning_data_emulated, test_wrong_size_is_rejected)
{
	uint8_t buffer[PROVISIONING_DATA_ST25DV_PASSWORD_SIZE + 1U] = {0};
	const size_t sizes[] = {0, PROVISIONING_DATA_ST25DV_PASSWORD_SIZE - 1U,
				PROVISIONING_DATA_ST25DV_PASSWORD_SIZE + 1U};

	zassert_ok(provisioning_data_emulated_write(
		provisioning_data_test_device, PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
		provisioning_data_test_passwords[0], sizeof(provisioning_data_test_passwords[0])));

	for (size_t index = 0; index < ARRAY_SIZE(sizes); index++) {
		zassert_equal(provisioning_data_read(provisioning_data_test_device,
						     PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, buffer,
						     sizes[index]),
			      -EINVAL, "size %zu", sizes[index]);
		zassert_equal(provisioning_data_emulated_write(
				      provisioning_data_test_device,
				      PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, buffer, sizes[index]),
			      -EINVAL, "size %zu", sizes[index]);
	}
}

ZTEST(provisioning_data_emulated, test_unknown_item_is_rejected)
{
	uint8_t buffer[PROVISIONING_DATA_ITEM_SIZE_MAX] = {0};

	zassert_equal(provisioning_data_read(provisioning_data_test_device,
					     PROVISIONING_DATA_ITEM_COUNT, buffer, sizeof(buffer)),
		      -EINVAL);
	zassert_equal(provisioning_data_emulated_write(provisioning_data_test_device,
						       PROVISIONING_DATA_ITEM_COUNT, buffer,
						       sizeof(buffer)),
		      -EINVAL);
}
