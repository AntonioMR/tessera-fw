/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the version module: version information of the firmware.
 *
 * The test image is built without sysbuild, in debug: its version information has no signing keys
 * and no release flag. The descriptions are checked on version information built by the tests.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/shell/shell.h>
#include <zephyr/shell/shell_dummy.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/version.h>

/** Commit of the version information of the tests. */
#define TEST_COMMIT 0x1dc48002U

/** Committer date of TEST_COMMIT: 2026-12-19 19:03:44 UTC. */
#define TEST_COMMIT_DATE 1797707024U

/** Leap day: 2024-02-29 23:59:59 UTC. */
#define TEST_LEAP_DAY_LAST_SECOND 1709251199U

/** 2100-02-28 00:00:00 UTC: 2100 is not a leap year. */
#define TEST_2100_FEBRUARY_28 4107456000U

/** 2100-03-01 00:00:00 UTC. */
#define TEST_2100_MARCH_1 4107542400U

/** 2000-03-01 00:00:00 UTC, after the leap day of a year divisible by 400. */
#define TEST_2000_MARCH_1 951868800U

/** Last second of a 32-bit date: 2106-02-07 06:28:15 UTC. */
#define TEST_LAST_DATE 4294967295U

/** Maximum fields of a version, which VERSION_TEXT_SIZE fits. */
#define TEST_VERSION_MAXIMUM   255U
#define TEST_REVISION_MAXIMUM  65535U
#define TEST_SHORT_BUFFER_SIZE 4U
#define TEST_FIRMWARE_VERSION  3U
#define TEST_HARDWARE_REVISION 7U
#define TEST_WRONG_MAGIC       0x12345678U
#define TEST_SHELL_READY_US    1000000U
#define TEST_SHELL_POLL_MS     1

/** Version information of an application, from a clean checkout, signed with development keys. */
static const struct version_info test_application = {
	.magic = VERSION_INFO_MAGIC,
	.layout = VERSION_INFO_LAYOUT,
	.image = VERSION_IMAGE_APPLICATION,
	.version = 1U,
	.subversion = 2U,
	.revision = 3U,
	.counter = 0x01020003U,
	.commit_date = TEST_COMMIT_DATE,
	.commit = TEST_COMMIT,
	.signing_keys = VERSION_SIGNING_KEYS_DEVELOPMENT,
	.branch = "master",
};

/**
 * @brief Describe a version information into a buffer of the documented size, checking the
 * result.
 *
 * @param info Version information.
 * @param[out] text Buffer of VERSION_DESCRIPTION_SIZE bytes.
 */
static void describe(const struct version_info *info, char *text)
{
	int length = version_describe(info, text, VERSION_DESCRIPTION_SIZE);

	zassert_true(length > 0, "description failed (%d)", length);
	zassert_equal((size_t)length, strlen(text));
}

ZTEST(version_info, test_image_carries_its_version_information)
{
	const struct version_info *info = version_firmware();

	zassert_true(version_info_is_valid(info));
	zassert_equal(info->image, VERSION_IMAGE_APPLICATION);
	zassert_equal(info->counter,
		      ((uint32_t)info->version << 24) | ((uint32_t)info->subversion << 16) |
			      info->revision,
		      "the counter of an application is its security counter");
	zassert_equal(info->flags & VERSION_INFO_FLAG_RELEASE, 0U,
		      "the test image is a debug build");
	zassert_equal(info->signing_keys, VERSION_SIGNING_KEYS_NONE, "no sysbuild, no key check");
	zassert_equal(info->hardware_revision, CONFIG_TESSERA_HARDWARE_REVISION);
	zassert_not_null(memchr(info->branch, '\0', sizeof(info->branch)), "branch terminated");
	zassert_equal(info->reserved[0] | info->reserved[1], 0U);
}

ZTEST(version_info, test_commit_is_known_unless_flagged)
{
	const struct version_info *info = version_firmware();

	if ((info->flags & VERSION_INFO_FLAG_NO_COMMIT) != 0U) {
		zassert_equal(info->commit, 0U);
		zassert_equal(info->commit_date, 0U);
		zassert_equal(info->branch[0], '\0');
	} else {
		zassert_not_equal(info->commit_date, 0U);
	}
}

ZTEST(version_info, test_wrong_magic_or_layout_is_not_valid)
{
	struct version_info info = test_application;

	zassert_true(version_info_is_valid(&info));
	info.magic = TEST_WRONG_MAGIC;
	zassert_false(version_info_is_valid(&info));
	info = test_application;
	info.layout = VERSION_INFO_LAYOUT + 1U;
	zassert_false(version_info_is_valid(&info));
}

ZTEST(version_info, test_version_is_formatted)
{
	char text[VERSION_TEXT_SIZE];

	zassert_equal(version_format(&test_application, text, sizeof(text)), 5);
	zassert_str_equal(text, "1.2.3");
}

ZTEST(version_info, test_largest_version_fits_its_text_size)
{
	struct version_info info = test_application;
	char text[VERSION_TEXT_SIZE];

	info.version = TEST_VERSION_MAXIMUM;
	info.subversion = TEST_VERSION_MAXIMUM;
	info.revision = TEST_REVISION_MAXIMUM;

	zassert_equal(version_format(&info, text, sizeof(text)), VERSION_TEXT_SIZE - 1);
	zassert_str_equal(text, "255.255.65535");
}

ZTEST(version_info, test_version_in_a_short_buffer_is_cut)
{
	char text[TEST_SHORT_BUFFER_SIZE];

	zassert_equal(version_format(&test_application, text, sizeof(text)), -ENOSPC);
	zassert_str_equal(text, "1.2");
}

ZTEST(version_info, test_device_release_is_binary_coded_decimal)
{
	struct version_info info = test_application;

	zassert_equal(version_device_release(&info), 0x0102U);
	info.version = 0U;
	info.subversion = 1U;
	zassert_equal(version_device_release(&info), 0x0001U);
	info.version = 12U;
	info.subversion = 34U;
	zassert_equal(version_device_release(&info), 0x1234U);
	info.version = 99U;
	info.subversion = 99U;
	zassert_equal(version_device_release(&info), 0x9999U);
}

ZTEST(version_info, test_application_is_described)
{
	char text[VERSION_DESCRIPTION_SIZE];

	describe(&test_application, text);

	zassert_str_equal(text, "application 1.2.3, commit 1dc48002 of 2026-12-19, branch master, "
				"debug, no changes, development keys, hardware revision 0");
}

ZTEST(version_info, test_mcuboot_is_described_with_its_firmware_version)
{
	struct version_info info = test_application;
	char text[VERSION_DESCRIPTION_SIZE];

	info.image = VERSION_IMAGE_MCUBOOT_S1;
	info.counter = TEST_FIRMWARE_VERSION;
	info.flags = VERSION_INFO_FLAG_RELEASE | VERSION_INFO_FLAG_DIRTY;
	info.signing_keys = VERSION_SIGNING_KEYS_PRODUCTION;
	info.hardware_revision = TEST_HARDWARE_REVISION;
	info.branch[0] = '\0';

	describe(&info, text);

	zassert_str_equal(text, "MCUboot S1 version 3, built with 1.2.3, commit 1dc48002 of "
				"2026-12-19, branch none, release, changes not committed, "
				"production keys, hardware revision 7");
}

ZTEST(version_info, test_build_without_a_commit_is_described)
{
	struct version_info info = test_application;
	char text[VERSION_DESCRIPTION_SIZE];

	info.image = VERSION_IMAGE_MCUBOOT_S0;
	info.counter = 1U;
	info.flags = VERSION_INFO_FLAG_NO_COMMIT;
	info.commit = 0U;
	info.commit_date = 0U;
	info.signing_keys = VERSION_SIGNING_KEYS_NONE;
	info.branch[0] = '\0';

	describe(&info, text);

	zassert_str_equal(text, "MCUboot S0 version 1, built with 1.2.3, no commit, branch none, "
				"debug, no changes, not signed by the build, hardware revision 0");
}

ZTEST(version_info, test_unknown_signing_keys_are_described)
{
	struct version_info info = test_application;
	char text[VERSION_DESCRIPTION_SIZE];

	info.signing_keys = VERSION_SIGNING_KEYS_PRODUCTION + 1U;

	describe(&info, text);

	zassert_not_null(strstr(text, ", unknown keys,"));
}

ZTEST(version_info, test_branch_without_terminator_is_cut)
{
	struct version_info info = test_application;
	char text[VERSION_DESCRIPTION_SIZE];

	(void)memset(info.branch, 'b', sizeof(info.branch));

	describe(&info, text);

	zassert_not_null(strstr(text, "branch bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb, debug"),
			 "31 characters of the branch: %s", text);
}

ZTEST(version_info, test_description_in_a_short_buffer_is_cut)
{
	char text[TEST_SHORT_BUFFER_SIZE];

	zassert_equal(version_describe(&test_application, text, sizeof(text)), -ENOSPC);
	zassert_str_equal(text, "app");
}

/**
 * @brief Check the date of a description, from the commit date of a version information.
 *
 * @param commit_date Committer date, in seconds since 1970.
 * @param expected Expected text, "commit 1dc48002 of YYYY-MM-DD".
 */
static void check_date(uint32_t commit_date, const char *expected)
{
	struct version_info info = test_application;
	char text[VERSION_DESCRIPTION_SIZE];

	info.commit_date = commit_date;

	describe(&info, text);

	zassert_not_null(strstr(text, expected), "%s not in: %s", expected, text);
}

ZTEST(version_info, test_dates_of_the_civil_calendar)
{
	check_date(0U, "commit 1dc48002 of 1970-01-01");
	check_date(TEST_LEAP_DAY_LAST_SECOND, "commit 1dc48002 of 2024-02-29");
	check_date(TEST_2000_MARCH_1, "commit 1dc48002 of 2000-03-01");
	check_date(TEST_2100_FEBRUARY_28, "commit 1dc48002 of 2100-02-28");
	check_date(TEST_2100_MARCH_1, "commit 1dc48002 of 2100-03-01");
	check_date(TEST_LAST_DATE, "commit 1dc48002 of 2106-02-07");
}

ZTEST(version_info, test_shell_command_prints_the_version_information)
{
	const struct shell *shell = shell_backend_dummy_get_ptr();
	size_t size;
	const char *output;

	zassert_true(
		WAIT_FOR(shell_ready(shell), TEST_SHELL_READY_US, k_msleep(TEST_SHELL_POLL_MS)));
	shell_backend_dummy_clear_output(shell);

	zassert_ok(shell_execute_cmd(shell, "version"));

	output = shell_backend_dummy_get_output(shell, &size);
	zassert_not_null(strstr(output, "Firmware: application "), "%s", output);
	zassert_not_null(strstr(output, "Hardware revision: "), "%s", output);
	zassert_not_null(strstr(output, "Bootloader slots: "), "%s", output);
}

ZTEST_SUITE(version_info, NULL, NULL, NULL, NULL, NULL);
