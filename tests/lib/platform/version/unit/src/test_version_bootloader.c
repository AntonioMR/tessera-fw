/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the version module: version information of the bootloader, read through the fake
 * bootloader slots driver.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/shell/shell.h>
#include <zephyr/shell/shell_dummy.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/bootloader_slots.h>
#include <tessera/test/fake_bootloader_slots.h>
#include <tessera/version.h>

/** Firmware version of the MCUboot of the tests, and of its update. */
#define TEST_FIRMWARE_VERSION        1U
#define TEST_UPDATE_FIRMWARE_VERSION 2U

/** Commit of the MCUboot of the tests. */
#define TEST_COMMIT 0x1dc48002U

/** A wrong magic of a version information. */
#define TEST_WRONG_MAGIC 0x12345678U

/** Size of a buffer too small for any description of the slots. */
#define TEST_SHORT_BUFFER_SIZE 8U

/** Longest wait for the shell to be ready, and the time between two checks. */
#define TEST_SHELL_READY_US 1000000U
#define TEST_SHELL_POLL_MS  1

/** State of the slots that the fake driver reports. */
static struct bootloader_slots_state test_state;

/** Version information in the code of the bootloader that the fake driver reports. */
static struct version_info test_code;

/**
 * @brief Read of the fake driver: report test_state.
 *
 * @param dev Bootloader slots device.
 * @param[out] state State of the slots.
 *
 * @retval 0 Always.
 */
static int report_state(const struct device *dev, struct bootloader_slots_state *state)
{
	ARG_UNUSED(dev);

	*state = test_state;

	return 0;
}

/**
 * @brief Code read of the fake driver: test_code at the offset of the version information.
 *
 * @param dev Bootloader slots device.
 * @param slot Slot.
 * @param offset Offset from the start of the code.
 * @param[out] buffer Bytes read.
 * @param size Number of bytes.
 *
 * @retval 0 Always.
 */
static int report_code(const struct device *dev, int slot, uint32_t offset, void *buffer,
		       size_t size)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(slot);

	zassert_equal(offset, VERSION_INFO_OFFSET);
	zassert_equal(size, sizeof(test_code));
	(void)memcpy(buffer, &test_code, size);

	return 0;
}

/**
 * @brief Report MCUboot of S0 and S1, valid, with the versions given, and the version information
 * of an MCUboot of the image given in the code.
 *
 * @param active Slot that runs.
 * @param s1_version Firmware version of S1; S0 has TEST_FIRMWARE_VERSION.
 * @param image Image of the version information in the code.
 */
static void report_slots(int active, uint32_t s1_version, uint8_t image)
{
	test_state = (struct bootloader_slots_state){
		.slots = {{.present = true,
			   .valid = true,
			   .firmware_version = TEST_FIRMWARE_VERSION},
			  {.present = true, .valid = true, .firmware_version = s1_version}},
		.active = active,
	};
	test_code = (struct version_info){
		.magic = VERSION_INFO_MAGIC,
		.layout = VERSION_INFO_LAYOUT,
		.image = image,
		.counter = (active == BOOTLOADER_SLOTS_S1) ? s1_version : TEST_FIRMWARE_VERSION,
		.commit = TEST_COMMIT,
	};
	fake_bootloader_slots_read_fake.custom_fake = report_state;
	fake_bootloader_slots_read_code_fake.custom_fake = report_code;
}

/** @verifies MU-04 */
ZTEST(version_bootloader, test_running_s0_is_reported_with_its_version_information)
{
	struct version_bootloader bootloader;

	report_slots(BOOTLOADER_SLOTS_S0, TEST_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);

	zassert_ok(version_bootloader_read(&bootloader));

	zassert_equal(bootloader.active_slot, 0U);
	zassert_true(bootloader.valid[0] && bootloader.valid[1]);
	zassert_equal(bootloader.firmware_versions[0], TEST_FIRMWARE_VERSION);
	zassert_equal(bootloader.firmware_versions[1], TEST_FIRMWARE_VERSION);
	zassert_true(bootloader.info_known);
	zassert_equal(bootloader.info.image, VERSION_IMAGE_MCUBOOT_S0);
	zassert_equal(bootloader.info.commit, TEST_COMMIT);
	zassert_equal(fake_bootloader_slots_read_code_fake.arg1_val, BOOTLOADER_SLOTS_S0);
}

/** @verifies MU-04 */
ZTEST(version_bootloader, test_running_s1_after_an_update_is_reported)
{
	struct version_bootloader bootloader;

	report_slots(BOOTLOADER_SLOTS_S1, TEST_UPDATE_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S1);

	zassert_ok(version_bootloader_read(&bootloader));

	zassert_equal(bootloader.active_slot, 1U);
	zassert_equal(bootloader.firmware_versions[1], TEST_UPDATE_FIRMWARE_VERSION);
	zassert_true(bootloader.info_known);
	zassert_equal(bootloader.info.counter, TEST_UPDATE_FIRMWARE_VERSION);
	zassert_equal(fake_bootloader_slots_read_code_fake.arg1_val, BOOTLOADER_SLOTS_S1);
}

ZTEST(version_bootloader, test_information_of_the_other_slot_is_not_known)
{
	struct version_bootloader bootloader;

	report_slots(BOOTLOADER_SLOTS_S1, TEST_UPDATE_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);

	zassert_ok(version_bootloader_read(&bootloader));

	zassert_equal(bootloader.active_slot, 1U);
	zassert_false(bootloader.info_known);
	zassert_equal(bootloader.info.magic, 0U, "an unknown information is cleared");
}

ZTEST(version_bootloader, test_information_with_a_wrong_magic_is_not_known)
{
	struct version_bootloader bootloader;

	report_slots(BOOTLOADER_SLOTS_S0, TEST_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);
	test_code.magic = TEST_WRONG_MAGIC;

	zassert_ok(version_bootloader_read(&bootloader));

	zassert_false(bootloader.info_known);
}

ZTEST(version_bootloader, test_invalidated_slot_is_reported)
{
	struct version_bootloader bootloader;

	report_slots(BOOTLOADER_SLOTS_S0, TEST_UPDATE_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);
	test_state.slots[1].valid = false;

	zassert_ok(version_bootloader_read(&bootloader));

	zassert_true(bootloader.valid[0]);
	zassert_false(bootloader.valid[1]);
	zassert_equal(bootloader.firmware_versions[1], TEST_UPDATE_FIRMWARE_VERSION);
}

ZTEST(version_bootloader, test_no_valid_bootloader_reports_no_slot)
{
	struct version_bootloader bootloader;

	report_slots(BOOTLOADER_SLOTS_NONE, TEST_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);
	test_state.slots[0].valid = false;
	test_state.slots[1].valid = false;

	zassert_ok(version_bootloader_read(&bootloader));

	zassert_equal(bootloader.active_slot, VERSION_BOOTLOADER_SLOT_NONE);
	zassert_false(bootloader.info_known);
	zassert_equal(fake_bootloader_slots_read_code_fake.call_count, 0);
}

ZTEST(version_bootloader, test_error_of_the_driver_is_returned)
{
	struct version_bootloader bootloader;

	fake_bootloader_slots_read_fake.return_val = -EIO;

	zassert_equal(version_bootloader_read(&bootloader), -EIO);
	zassert_equal(bootloader.active_slot, VERSION_BOOTLOADER_SLOT_NONE);
	zassert_false(bootloader.info_known);
}

ZTEST(version_bootloader, test_code_that_cannot_be_read_leaves_the_information_unknown)
{
	struct version_bootloader bootloader;

	report_slots(BOOTLOADER_SLOTS_S0, TEST_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);
	fake_bootloader_slots_read_code_fake.custom_fake = NULL;
	fake_bootloader_slots_read_code_fake.return_val = -ENOENT;

	zassert_ok(version_bootloader_read(&bootloader));

	zassert_equal(bootloader.active_slot, 0U);
	zassert_false(bootloader.info_known);
}

/**
 * @brief Read the version information of the bootloader that the fake driver reports, and
 * describe its slots.
 *
 * @param[out] text Buffer of VERSION_SLOTS_DESCRIPTION_SIZE bytes.
 */
static void describe_reported_slots(char *text)
{
	struct version_bootloader bootloader;

	zassert_ok(version_bootloader_read(&bootloader));
	zassert_true(version_describe_slots(&bootloader, text, VERSION_SLOTS_DESCRIPTION_SIZE) > 0);
}

/**
 * @brief Run the shell command "version" on the dummy shell backend.
 *
 * @return The output of the command.
 */
static const char *run_version_command(void)
{
	const struct shell *shell = shell_backend_dummy_get_ptr();
	size_t size;

	zassert_true(
		WAIT_FOR(shell_ready(shell), TEST_SHELL_READY_US, k_msleep(TEST_SHELL_POLL_MS)));
	shell_backend_dummy_clear_output(shell);
	zassert_ok(shell_execute_cmd(shell, "version"));

	return shell_backend_dummy_get_output(shell, &size);
}

ZTEST(version_bootloader, test_slots_with_s0_running_are_described)
{
	char text[VERSION_SLOTS_DESCRIPTION_SIZE];

	report_slots(BOOTLOADER_SLOTS_S0, TEST_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);

	describe_reported_slots(text);

	zassert_str_equal(text, "S0 version 1, S1 version 1; S0 runs");
}

/** @verifies MU-04 */
ZTEST(version_bootloader, test_slots_after_an_update_are_described)
{
	char text[VERSION_SLOTS_DESCRIPTION_SIZE];

	report_slots(BOOTLOADER_SLOTS_S1, TEST_UPDATE_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S1);

	describe_reported_slots(text);

	zassert_str_equal(text, "S0 version 1, S1 version 2; S1 runs");
}

ZTEST(version_bootloader, test_slots_without_a_valid_bootloader_are_described)
{
	char text[VERSION_SLOTS_DESCRIPTION_SIZE];

	report_slots(BOOTLOADER_SLOTS_NONE, TEST_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);
	test_state.slots[0].valid = false;
	test_state.slots[1] = (struct bootloader_slot_state){0};

	describe_reported_slots(text);

	zassert_str_equal(text, "S0 version 1, invalidated, S1 empty; none runs");
}

ZTEST(version_bootloader, test_slots_in_a_short_buffer_are_cut)
{
	struct version_bootloader bootloader;
	char text[TEST_SHORT_BUFFER_SIZE];

	report_slots(BOOTLOADER_SLOTS_S0, TEST_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S0);
	zassert_ok(version_bootloader_read(&bootloader));

	zassert_equal(version_describe_slots(&bootloader, text, sizeof(text)), -ENOSPC);
	zassert_str_equal(text, "S0 vers");
}

ZTEST(version_bootloader, test_log_reads_the_bootloader_of_each_case)
{
	report_slots(BOOTLOADER_SLOTS_S1, TEST_UPDATE_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S1);
	version_log();
	zassert_equal(fake_bootloader_slots_read_code_fake.call_count, 1);

	test_code.magic = TEST_WRONG_MAGIC;
	version_log();
	zassert_equal(fake_bootloader_slots_read_code_fake.call_count, 2);

	fake_bootloader_slots_read_fake.custom_fake = NULL;
	fake_bootloader_slots_read_fake.return_val = -EIO;
	version_log();
	zassert_equal(fake_bootloader_slots_read_fake.call_count, 3);
	zassert_equal(fake_bootloader_slots_read_code_fake.call_count, 2);
}

/** @verifies MU-04 */
ZTEST(version_bootloader, test_shell_command_gives_the_bootloader_that_runs)
{
	const char *output;

	report_slots(BOOTLOADER_SLOTS_S1, TEST_UPDATE_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S1);

	output = run_version_command();

	zassert_not_null(strstr(output, "Bootloader slots: S0 version 1, S1 version 2; S1 runs"),
			 "%s", output);
	zassert_not_null(strstr(output, "Bootloader: MCUboot S1 version 2, built with "), "%s",
			 output);
}

ZTEST(version_bootloader, test_shell_command_without_version_information_of_the_bootloader)
{
	const char *output;

	report_slots(BOOTLOADER_SLOTS_S1, TEST_UPDATE_FIRMWARE_VERSION, VERSION_IMAGE_MCUBOOT_S1);
	test_code.magic = TEST_WRONG_MAGIC;

	output = run_version_command();

	zassert_not_null(strstr(output, "Bootloader: no version information in S1"), "%s", output);
}

ZTEST(version_bootloader, test_shell_command_tells_an_error_of_the_driver)
{
	const char *output;

	fake_bootloader_slots_read_fake.return_val = -EIO;

	output = run_version_command();

	zassert_not_null(strstr(output, "Bootloader: not read (-5)"), "%s", output);
}

ZTEST_SUITE(version_bootloader, NULL, NULL, NULL, NULL, NULL);
