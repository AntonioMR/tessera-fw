/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * The content of the device emulators survives a reboot (emulator_storage.h). At the first start
 * (power-on reset) the test erases the saved content, which an earlier run may have left, writes
 * data in both emulators, saves it and reboots: native_sim starts the process again on the same
 * flash file. At the second start (software reset) the emulators are new devices, until the
 * content is restored; a damaged content is then refused. The console harness checks the two lines
 * in order.
 *
 * The public key of the device key is written in a data zone at the first start, so that the
 * second one tells whether its private key is still the same.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/drivers/hwinfo.h>
#include <zephyr/kernel.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>

#include <posix_board_if.h>

#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/test/emulator_storage.h>

/** Offset of the test data in the user memory of the tag. */
#define TEST_TAG_OFFSET 100U

/** Offset in the partition of a byte of the content, which the test damages. */
#define TEST_DAMAGED_OFFSET 1000U

/** Size of a page of the simulated flash. */
#define TEST_PAGE_SIZE DT_PROP(DT_NODELABEL(flash0), erase_block_size)

/** Size of the public key of the device key: an uncompressed P-256 point. */
#define TEST_PUBLIC_KEY_SIZE 65U

/** Emulator of the NFC tag. */
static const struct emul *const test_tag = EMUL_DT_GET(DT_NODELABEL(st25dv));

/** Emulator of the secure element. */
static const struct emul *const test_secure_element = EMUL_DT_GET(DT_NODELABEL(stsafe));

/** First page of the partition. */
static uint8_t test_page[TEST_PAGE_SIZE];

/** Data in the user memory of the tag. */
static const uint8_t test_tag_data[] = {0xde, 0xad, 0xbe, 0xef};

/**
 * @brief Stop the test with a message when a step fails.
 *
 * @param message What failed.
 * @param passed The step passed.
 */
static void test_require(const char *message, bool passed)
{
	if (!passed) {
		printk("Failed: %s\n", message);
		posix_exit(1);
	}
}

/**
 * @brief Read the public key of the device key.
 *
 * @param[out] public_key Public key, TEST_PUBLIC_KEY_SIZE bytes.
 */
static void test_device_public_key(uint8_t *public_key)
{
	size_t length = 0U;
	const int result = stsafe_a120_emulator_get_public_key(
		test_secure_element, STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, public_key,
		TEST_PUBLIC_KEY_SIZE, &length);

	test_require("public key of the device key",
		     (result == 0) && (length == TEST_PUBLIC_KEY_SIZE));
}

/**
 * @brief Tell whether both emulators hold the content of the first start.
 *
 * @retval true  They do.
 * @retval false They do not.
 */
static bool test_content_is_present(void)
{
	uint8_t tag_data[sizeof(test_tag_data)];
	uint8_t stored_key[TEST_PUBLIC_KEY_SIZE];
	uint8_t public_key[TEST_PUBLIC_KEY_SIZE];

	test_require("read of the tag",
		     st25dv_emulator_read_memory(test_tag, TEST_TAG_OFFSET, tag_data,
						 sizeof(tag_data)) == 0);
	test_require("read of the secure element",
		     stsafe_a120_emulator_read_zone(test_secure_element,
						    STSAFE_A120_EMULATOR_DATA_ZONE, 0U, stored_key,
						    sizeof(stored_key)) == 0);
	test_device_public_key(public_key);

	return (memcmp(tag_data, test_tag_data, sizeof(tag_data)) == 0) &&
	       (memcmp(stored_key, public_key, sizeof(stored_key)) == 0);
}

/**
 * @brief First start: write both emulators, save their content and reboot.
 */
static void test_save_and_reboot(void)
{
	uint8_t public_key[TEST_PUBLIC_KEY_SIZE];

	test_require("erase", emulator_storage_erase() == 0);
	test_require("nothing saved", emulator_storage_restore() == -ENOENT);

	test_require("write of the tag",
		     st25dv_emulator_write_memory(test_tag, TEST_TAG_OFFSET, test_tag_data,
						  sizeof(test_tag_data)) == 0);
	test_device_public_key(public_key);
	test_require("write of the secure element",
		     stsafe_a120_emulator_write_zone(test_secure_element,
						     STSAFE_A120_EMULATOR_DATA_ZONE, 0U, public_key,
						     sizeof(public_key)) == 0);
	test_require("save", emulator_storage_save() == 0);

	printk("Content saved: rebooting\n");
	sys_reboot(SYS_REBOOT_COLD);
}

/**
 * @brief Change one byte of the saved content, as a damaged flash file would.
 */
static void test_damage_saved_content(void)
{
	const struct flash_area *area;

	test_require("open of the partition",
		     flash_area_open(PARTITION_ID(emulator_partition), &area) == 0);
	test_require("read of the first page",
		     flash_area_read(area, 0, test_page, sizeof(test_page)) == 0);
	test_page[TEST_DAMAGED_OFFSET] ^= 1U;
	test_require("erase of the first page", flash_area_erase(area, 0, sizeof(test_page)) == 0);
	test_require("write of the first page",
		     flash_area_write(area, 0, test_page, sizeof(test_page)) == 0);
	flash_area_close(area);
}

/**
 * @brief Run the test.
 *
 * @return Does not return: the process reboots or exits.
 */
int main(void)
{
	uint32_t reset_cause = 0U;

	(void)hwinfo_get_reset_cause(&reset_cause);

	if ((reset_cause & RESET_SOFTWARE) == 0U) {
		test_save_and_reboot();
	}

	test_require("new devices after the reboot", !test_content_is_present());
	test_require("restore", emulator_storage_restore() == 0);
	test_require("content of the first start", test_content_is_present());

	test_damage_saved_content();
	test_require("damaged content refused", emulator_storage_restore() == -EBADMSG);
	test_require("content unchanged", test_content_is_present());

	printk("Content after the reboot: restored\n");
	posix_exit(0);

	return 0;
}
