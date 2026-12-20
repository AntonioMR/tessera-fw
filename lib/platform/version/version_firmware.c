/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup version
 * @brief Version module: version information of the firmware, in the application and in MCUboot.
 *
 * See <tessera/version.h>.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>
#include <zephyr/toolchain.h>

#include <tessera/version.h>

#include "version_image_info.h"

BUILD_ASSERT(sizeof(struct version_info) == 60U, "the layout of the version information is fixed");

/** Seconds in a day. */
#define VERSION_SECONDS_PER_DAY 86400U

/**
 * Days from 0000-03-01 to 1970-01-01 in the proleptic Gregorian calendar, which starts the years in
 * March so that the leap day ends them.
 */
#define VERSION_DAYS_FROM_MARCH_EPOCH 719468U

/** Days in an era of 400 years. */
#define VERSION_DAYS_PER_ERA 146097U

/** Years in an era. */
#define VERSION_YEARS_PER_ERA 400U

/** Days in four common years: the correction of a leap year. */
#define VERSION_DAYS_PER_4_YEARS 1460U

/** Days in a century: the correction of a century that is not a leap year. */
#define VERSION_DAYS_PER_CENTURY 36524U

/** Days in an era minus one: the correction of the last day of an era. */
#define VERSION_DAYS_PER_ERA_LAST 146096U

/** Days in a common year. */
#define VERSION_DAYS_PER_YEAR 365U

/** Years between two leap years. */
#define VERSION_YEARS_PER_LEAP_CYCLE 4U

/** Years in a century. */
#define VERSION_YEARS_PER_CENTURY 100U

/** Months of the pattern of the month lengths: March to July. */
#define VERSION_MONTH_PATTERN_MONTHS 5U

/** Days of the pattern of the month lengths: March to July. */
#define VERSION_MONTH_PATTERN_DAYS 153U

/** Rounding of the pattern of the month lengths. */
#define VERSION_MONTH_PATTERN_ROUNDING 2U

/** Months from March to December, counted from 0. */
#define VERSION_MONTHS_FROM_MARCH 10U

/** Number of March: the first month of the years of the algorithm. */
#define VERSION_MARCH 3U

/** Months in a year. */
#define VERSION_MONTHS_IN_YEAR 12U

/** Number of February: January and February belong to the next civil year. */
#define VERSION_FEBRUARY 2U

/**
 * Size of the commit text of a description, "commit 01234567 of 2026-12-19", terminator included,
 * for any value of the fields of the date (ten digits each), as the compiler checks it: the text
 * itself never exceeds 29 characters.
 */
#define VERSION_COMMIT_TEXT_SIZE 52U

/** Base of the decimal digits of the device release. */
#define VERSION_DECIMAL_BASE 10U

/** Bits of one decimal digit in binary-coded decimal. */
#define VERSION_DIGIT_BITS 4U

/** Position of the version in the device release, above the subversion. */
#define VERSION_DEVICE_RELEASE_VERSION_SHIFT 8U

/** A date of the civil calendar (UTC). */
struct version_date {
	/** Year. */
	uint32_t year;
	/** Month, 1 to 12. */
	uint32_t month;
	/** Day of the month, 1 to 31. */
	uint32_t day;
};

/**
 * @brief Get the version information of the running image.
 *
 * @return The version information, never NULL.
 */
const struct version_info *version_firmware(void)
{
	return &version_image_info;
}

/**
 * @brief Check that a version information has the magic and the layout of this firmware.
 *
 * @param info Version information, read from an image.
 *
 * @retval true  The magic and the layout are the expected ones.
 * @retval false Not a version information of this layout.
 */
bool version_info_is_valid(const struct version_info *info)
{
	__ASSERT_NO_MSG(info != NULL);

	return (info->magic == VERSION_INFO_MAGIC) && (info->layout == VERSION_INFO_LAYOUT);
}

/**
 * @brief Convert seconds since 1970 into a date of the civil calendar (UTC).
 *
 * The algorithm of H. Hinnant ("chrono-compatible low-level date algorithms", civil_from_days):
 * the days are counted from 0000-03-01, in eras of 400 years, whose years start in March.
 *
 * @param seconds Seconds since 1970-01-01 00:00:00 UTC.
 * @param[out] date The date.
 */
static void version_civil_date(uint32_t seconds, struct version_date *date)
{
	const uint32_t days = (seconds / VERSION_SECONDS_PER_DAY) + VERSION_DAYS_FROM_MARCH_EPOCH;
	const uint32_t era = days / VERSION_DAYS_PER_ERA;
	const uint32_t day_of_era = days - (era * VERSION_DAYS_PER_ERA);
	const uint32_t year_of_era = (day_of_era - (day_of_era / VERSION_DAYS_PER_4_YEARS) +
				      (day_of_era / VERSION_DAYS_PER_CENTURY) -
				      (day_of_era / VERSION_DAYS_PER_ERA_LAST)) /
				     VERSION_DAYS_PER_YEAR;
	const uint32_t day_of_year = day_of_era - ((VERSION_DAYS_PER_YEAR * year_of_era) +
						   (year_of_era / VERSION_YEARS_PER_LEAP_CYCLE) -
						   (year_of_era / VERSION_YEARS_PER_CENTURY));
	const uint32_t month_from_march =
		((VERSION_MONTH_PATTERN_MONTHS * day_of_year) + VERSION_MONTH_PATTERN_ROUNDING) /
		VERSION_MONTH_PATTERN_DAYS;

	date->day = day_of_year -
		    (((VERSION_MONTH_PATTERN_DAYS * month_from_march) +
		      VERSION_MONTH_PATTERN_ROUNDING) /
		     VERSION_MONTH_PATTERN_MONTHS) +
		    1U;
	date->month = (month_from_march < VERSION_MONTHS_FROM_MARCH)
			      ? (month_from_march + VERSION_MARCH)
			      : (month_from_march + VERSION_MARCH - VERSION_MONTHS_IN_YEAR);
	date->year = year_of_era + (era * VERSION_YEARS_PER_ERA) +
		     ((date->month <= VERSION_FEBRUARY) ? 1U : 0U);
}

/**
 * @brief Two decimal digits in binary-coded decimal: one digit in each four bits.
 *
 * @param value Value, 0 to 99.
 *
 * @return The value in binary-coded decimal.
 */
static uint8_t version_binary_coded_decimal(uint8_t value)
{
	return (uint8_t)(((value / VERSION_DECIMAL_BASE) << VERSION_DIGIT_BITS) |
			 (value % VERSION_DECIMAL_BASE));
}

/**
 * @brief Result of a formatting function from the result of snprintk().
 *
 * @param length Result of snprintk().
 * @param size Size of the buffer.
 *
 * @retval >=0     Length of the text.
 * @retval -ENOSPC The text was cut.
 */
static int version_text_result(int length, size_t size)
{
	if ((length < 0) || ((size_t)length >= size)) {
		return -ENOSPC;
	}

	return length;
}

/**
 * @brief Format the version of a version information: "version.subversion.revision".
 *
 * @param info Version information.
 * @param[out] text Buffer for the text, terminated.
 * @param size Size of the buffer: VERSION_TEXT_SIZE is always enough.
 *
 * @retval >=0     Length of the text, terminator excluded.
 * @retval -ENOSPC The buffer is too small: the text is cut.
 */
int version_format(const struct version_info *info, char *text, size_t size)
{
	__ASSERT_NO_MSG((info != NULL) && (text != NULL) && (size > 0U));

	return version_text_result(snprintk(text, size, "%u.%u.%u", (unsigned int)info->version,
					    (unsigned int)info->subversion,
					    (unsigned int)info->revision),
				   size);
}

/**
 * @brief Get the USB device release of a version information (bcdDevice): the version and the
 * subversion in binary-coded decimal, 0xVVSS.
 *
 * The build keeps the version and the subversion within 99 (scripts/firmware_version.py).
 *
 * @param info Version information.
 *
 * @return The device release.
 */
uint16_t version_device_release(const struct version_info *info)
{
	__ASSERT_NO_MSG(info != NULL);

	return (uint16_t)((version_binary_coded_decimal(info->version)
			   << VERSION_DEVICE_RELEASE_VERSION_SHIFT) |
			  version_binary_coded_decimal(info->subversion));
}

/**
 * @brief Name of the class of signing keys of a version information.
 *
 * @param signing_keys An enum version_signing_keys value.
 *
 * @return The name, "unknown keys" for another value.
 */
static const char *version_signing_keys_name(uint8_t signing_keys)
{
	switch (signing_keys) {
	case VERSION_SIGNING_KEYS_NONE:
		return "not signed by the build";
	case VERSION_SIGNING_KEYS_DEVELOPMENT:
		return "development keys";
	case VERSION_SIGNING_KEYS_PRODUCTION:
		return "production keys";
	default:
		return "unknown keys";
	}
}

/**
 * @brief Describe a version information in one line, for the log and the shell.
 *
 * For example "application 0.1.0, commit 1dc48002 of 2026-12-19, branch master, debug, no
 * changes, development keys, hardware revision 0". For MCUboot the line starts with
 * "MCUboot S0 version 1, built with 0.1.0".
 *
 * @param info Version information.
 * @param[out] text Buffer for the text, terminated.
 * @param size Size of the buffer: VERSION_DESCRIPTION_SIZE is always enough.
 *
 * @retval >=0     Length of the text, terminator excluded.
 * @retval -ENOSPC The buffer is too small: the text is cut.
 */
int version_describe(const struct version_info *info, char *text, size_t size)
{
	char version[VERSION_TEXT_SIZE];
	char branch[VERSION_INFO_BRANCH_SIZE];
	char commit[VERSION_COMMIT_TEXT_SIZE];
	struct version_date date;
	int length;

	__ASSERT_NO_MSG((info != NULL) && (text != NULL) && (size > 0U));

	(void)version_format(info, version, sizeof(version));

	/* The branch of an image file may lack its terminator: never read past it. */
	(void)memcpy(branch, info->branch, sizeof(branch));
	branch[sizeof(branch) - 1U] = '\0';

	if ((info->flags & VERSION_INFO_FLAG_NO_COMMIT) != 0U) {
		(void)snprintk(commit, sizeof(commit), "no commit");
	} else {
		version_civil_date(info->commit_date, &date);
		(void)snprintk(commit, sizeof(commit), "commit %08x of %04u-%02u-%02u",
			       (unsigned int)info->commit, (unsigned int)date.year,
			       (unsigned int)date.month, (unsigned int)date.day);
	}

	if (info->image == VERSION_IMAGE_APPLICATION) {
		length = snprintk(text, size, "application %s", version);
	} else {
		length = snprintk(text, size, "MCUboot %s version %u, built with %s",
				  (info->image == VERSION_IMAGE_MCUBOOT_S1) ? "S1" : "S0",
				  (unsigned int)info->counter, version);
	}
	if ((length < 0) || ((size_t)length >= size)) {
		return -ENOSPC;
	}

	return version_text_result(
		length + snprintk(&text[length], size - (size_t)length,
				  ", %s, branch %s, %s, %s, %s, hardware revision %u", commit,
				  (branch[0] != '\0') ? branch : "none",
				  ((info->flags & VERSION_INFO_FLAG_RELEASE) != 0U) ? "release"
										    : "debug",
				  ((info->flags & VERSION_INFO_FLAG_DIRTY) != 0U)
					  ? "changes not committed"
					  : "no changes",
				  version_signing_keys_name(info->signing_keys),
				  (unsigned int)info->hardware_revision),
		size);
}
