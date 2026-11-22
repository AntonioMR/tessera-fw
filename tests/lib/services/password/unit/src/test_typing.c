/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the password keyboard service: the keyboard reports that type a text.
 *
 * Expected reports as (modifiers, usage), with the numbers of the HID Usage Tables 1.5: Left Shift
 * 0x02, Right Alt 0x40; a 0x04, b 0x05, n 0x11, u 0x18, Enter 0x28, Space 0x2c, the dead key of `
 * 0x2f, the key of ñ 0x33, the dead key of ´ 0x34, the key of ç 0x32 and the key left of 1 0x35.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/password.h>

#include "password_typing.h"

/* Most reports of a vector. */
#define PASSWORD_TEST_REPORTS_MAX 32U

/* A report that releases every key. */
#define PASSWORD_TEST_RELEASE {0x00, 0x00}

/** Modifiers and key of a report. */
struct password_test_report {
	/** Modifier bits, byte 0. */
	uint8_t modifiers;
	/** Key usage, byte 2. */
	uint8_t usage;
};

/** A text and the reports that type it. */
struct password_test_vector {
	/** Keyboard layout. */
	enum password_layout layout;
	/** Text, a C string in UTF-8. */
	const char *text;
	/** Press Enter after the text. */
	bool enter;
	/** Caps Lock on at the host. */
	bool caps_lock;
	/** Reports expected. */
	struct password_test_report reports[PASSWORD_TEST_REPORTS_MAX];
	/** Number of reports expected. */
	size_t count;
};

/**
 * @brief Type a vector and compare every report with the expected one.
 *
 * @param vector Vector.
 * @param index Index of the vector, for the messages.
 */
static void password_test_check_vector(const struct password_test_vector *vector, size_t index)
{
	struct password_typing typing;
	uint8_t report[PASSWORD_TYPING_REPORT_SIZE];
	size_t count = 0U;
	int result;

	zassert_ok(password_typing_start(&typing, vector->layout, (const uint8_t *)vector->text,
					 strlen(vector->text), vector->enter),
		   "vector %zu", index);

	while ((result = password_typing_next(&typing, vector->caps_lock, report)) == 0) {
		zassert_true(count < vector->count, "vector %zu: more reports than expected",
			     index);
		zassert_equal(report[0], vector->reports[count].modifiers,
			      "vector %zu, report %zu: modifiers", index, count);
		zassert_equal(report[1], 0U, "vector %zu, report %zu: reserved byte", index, count);
		zassert_equal(report[2], vector->reports[count].usage,
			      "vector %zu, report %zu: key", index, count);
		for (size_t byte = 3U; byte < sizeof(report); byte++) {
			zassert_equal(report[byte], 0U, "vector %zu, report %zu: byte %zu", index,
				      count, byte);
		}
		count++;
	}

	zassert_equal(result, -ENODATA, "vector %zu", index);
	zassert_equal(count, vector->count, "vector %zu: number of reports", index);

	/* The end stays the end. */
	zassert_equal(password_typing_next(&typing, vector->caps_lock, report), -ENODATA,
		      "vector %zu", index);
}

ZTEST_SUITE(password_typing, NULL, NULL, NULL, NULL, NULL);

/** @verifies FR-15 */
ZTEST(password_typing, test_each_key_is_pressed_then_released)
{
	static const struct password_test_vector vectors[] = {
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "aB",
		 false,
		 false,
		 {{0x00, 0x04}, PASSWORD_TEST_RELEASE, {0x02, 0x05}, PASSWORD_TEST_RELEASE},
		 4},
		/* Twice the same key: the release between the two lets the host see two presses. */
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "nn",
		 false,
		 false,
		 {{0x00, 0x11}, PASSWORD_TEST_RELEASE, {0x00, 0x11}, PASSWORD_TEST_RELEASE},
		 4},
		/* AltGr and Shift on the keys of Spanish (Spain). */
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "\\}ñÑ",
		 false,
		 false,
		 {{0x40, 0x35},
		  PASSWORD_TEST_RELEASE,
		  {0x40, 0x32},
		  PASSWORD_TEST_RELEASE,
		  {0x00, 0x33},
		  PASSWORD_TEST_RELEASE,
		  {0x02, 0x33},
		  PASSWORD_TEST_RELEASE},
		 8},
		/* The same character on another layout: \ on its own key of English (US). */
		{PASSWORD_LAYOUT_ENGLISH_UNITED_STATES,
		 "\\~",
		 false,
		 false,
		 {{0x00, 0x31}, PASSWORD_TEST_RELEASE, {0x02, 0x35}, PASSWORD_TEST_RELEASE},
		 4},
	};

	ARRAY_FOR_EACH(vectors, index) {
		password_test_check_vector(&vectors[index], index);
	}
}

/** @verifies FR-15 */
ZTEST(password_typing, test_a_dead_key_and_its_second_key_are_two_presses)
{
	static const struct password_test_vector vectors[] = {
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "áÜ`",
		 false,
		 false,
		 {{0x00, 0x34},
		  PASSWORD_TEST_RELEASE,
		  {0x00, 0x04},
		  PASSWORD_TEST_RELEASE,
		  {0x02, 0x34},
		  PASSWORD_TEST_RELEASE,
		  {0x02, 0x18},
		  PASSWORD_TEST_RELEASE,
		  {0x00, 0x2f},
		  PASSWORD_TEST_RELEASE,
		  {0x00, 0x2c},
		  PASSWORD_TEST_RELEASE},
		 12},
	};

	ARRAY_FOR_EACH(vectors, index) {
		password_test_check_vector(&vectors[index], index);
	}
}

/** @verifies FR-15 */
ZTEST(password_typing, test_caps_lock_inverts_shift_on_the_letters_only)
{
	static const struct password_test_vector vectors[] = {
		/*
		 * a B ñ Ç: Shift inverted. 1, } and the dead key of á: unchanged. The a of á:
		 * inverted.
		 */
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "aBñÇ1}á",
		 false,
		 true,
		 {{0x02, 0x04},
		  PASSWORD_TEST_RELEASE,
		  {0x00, 0x05},
		  PASSWORD_TEST_RELEASE,
		  {0x02, 0x33},
		  PASSWORD_TEST_RELEASE,
		  {0x00, 0x32},
		  PASSWORD_TEST_RELEASE,
		  {0x00, 0x1e},
		  PASSWORD_TEST_RELEASE,
		  {0x40, 0x32},
		  PASSWORD_TEST_RELEASE,
		  {0x00, 0x34},
		  PASSWORD_TEST_RELEASE,
		  {0x02, 0x04},
		  PASSWORD_TEST_RELEASE},
		 16},
		/* The key of ñ types ; in English (US): Caps Lock does not change it. */
		{PASSWORD_LAYOUT_ENGLISH_UNITED_STATES,
		 ";a",
		 false,
		 true,
		 {{0x00, 0x33}, PASSWORD_TEST_RELEASE, {0x02, 0x04}, PASSWORD_TEST_RELEASE},
		 4},
	};

	ARRAY_FOR_EACH(vectors, index) {
		password_test_check_vector(&vectors[index], index);
	}
}

/** @verifies FR-15 */
ZTEST(password_typing, test_enter_follows_the_text_when_set)
{
	static const struct password_test_vector vectors[] = {
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "a",
		 true,
		 true,
		 {{0x02, 0x04}, PASSWORD_TEST_RELEASE, {0x00, 0x28}, PASSWORD_TEST_RELEASE},
		 4},
		/* Enter alone, and nothing at all. */
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "",
		 true,
		 false,
		 {{0x00, 0x28}, PASSWORD_TEST_RELEASE},
		 2},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "", false, false, {{0}}, 0},
	};

	ARRAY_FOR_EACH(vectors, index) {
		password_test_check_vector(&vectors[index], index);
	}
}

/** @verifies FR-15 */
ZTEST(password_typing, test_a_whole_password_takes_two_reports_per_key)
{
	struct password_typing typing;
	uint8_t report[PASSWORD_TYPING_REPORT_SIZE];
	size_t count = 0U;

	/* 12 characters of one key each, then Enter. */
	zassert_ok(password_typing_start(&typing, PASSWORD_LAYOUT_SPANISH_SPAIN,
					 (const uint8_t *)"Contraseña-1", strlen("Contraseña-1"),
					 true));
	while (password_typing_next(&typing, false, report) == 0) {
		count++;
	}
	zassert_equal(count, 26U);
}

ZTEST(password_typing, test_an_unchecked_text_stops_with_every_key_released)
{
	struct password_typing typing;
	uint8_t report[PASSWORD_TYPING_REPORT_SIZE];

	/* ~ is not typed by Spanish (Spain): a, its release, then the end, without Enter. */
	zassert_ok(password_typing_start(&typing, PASSWORD_LAYOUT_SPANISH_SPAIN,
					 (const uint8_t *)"a~b", 3U, true));
	zassert_ok(password_typing_next(&typing, false, report));
	zassert_equal(report[2], 0x04);
	zassert_ok(password_typing_next(&typing, false, report));
	zassert_equal(report[2], 0x00);
	memset(report, 0xa5, sizeof(report));
	zassert_equal(password_typing_next(&typing, false, report), -EBADMSG);
	zassert_equal(report[0], 0xa5, "report written");
	zassert_equal(password_typing_next(&typing, false, report), -ENODATA);

	/* A sequence cut short. */
	zassert_ok(password_typing_start(&typing, PASSWORD_LAYOUT_SPANISH_SPAIN,
					 (const uint8_t *)"\xc3", 1U, false));
	zassert_equal(password_typing_next(&typing, false, report), -EBADMSG);
}

ZTEST(password_typing, test_erase_and_invalid_arguments)
{
	static const uint8_t zeros[sizeof(struct password_typing)] = {0};
	struct password_typing typing;
	uint8_t report[PASSWORD_TYPING_REPORT_SIZE];

	zassert_ok(password_typing_start(&typing, PASSWORD_LAYOUT_SPANISH_SPAIN,
					 (const uint8_t *)"ñ", 2U, true));
	zassert_ok(password_typing_next(&typing, false, report));
	password_typing_erase(&typing);
	zassert_mem_equal(&typing, zeros, sizeof(typing));
	password_typing_erase(NULL);

	zassert_equal(password_typing_start(NULL, PASSWORD_LAYOUT_SPANISH_SPAIN, NULL, 0U, false),
		      -EINVAL);
	zassert_equal(password_typing_start(&typing, PASSWORD_LAYOUT_COUNT, NULL, 0U, false),
		      -EINVAL);
	zassert_equal(
		password_typing_start(&typing, PASSWORD_LAYOUT_SPANISH_SPAIN, NULL, 1U, false),
		-EINVAL);
	/* No text: Enter alone. */
	zassert_ok(password_typing_start(&typing, PASSWORD_LAYOUT_SPANISH_SPAIN, NULL, 0U, true));
	zassert_ok(password_typing_next(&typing, false, report));
	zassert_equal(report[2], 0x28);
	zassert_equal(password_typing_next(NULL, false, report), -EINVAL);
	zassert_equal(password_typing_next(&typing, false, NULL), -EINVAL);
}
