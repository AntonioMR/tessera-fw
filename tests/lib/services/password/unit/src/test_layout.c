/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the password keyboard service: keyboard layout tables and UTF-8 decoding.
 *
 * The keys expected for each character come from a description of each keyboard written apart
 * from the tables: the character that each key types alone, with Shift and with AltGr, and the
 * characters that each dead key composes. The description of Spanish (Spain) follows the three
 * keymaps it must match: KBDSP of Windows, "es" of xkb and "es" of the Linux console (kbd). HID
 * usages are the numbers of the HID Usage Tables 1.5, Keyboard/Keypad page (0x07), not the names
 * that the tables use.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/password.h>

#include "password_layout.h"

/* HID modifier bits. */
#define PASSWORD_TEST_NONE  0x00U
#define PASSWORD_TEST_SHIFT 0x02U
#define PASSWORD_TEST_ALTGR 0x40U

/* HID usage of the A key. Letters follow in alphabetical order, on both layouts (QWERTY). */
#define PASSWORD_TEST_USAGE_A 0x04U

/* Highest HID usage of a boot keyboard. */
#define PASSWORD_TEST_BOOT_USAGE_MAX 0x65U

/* Highest code point that the tables can hold: they stop at Latin-1. */
#define PASSWORD_TEST_TABLE_CODE_POINT_MAX 0xffU

/* Most characters of a layout description. */
#define PASSWORD_TEST_EXPECTED_MAX 128U

/* Number of characters of each layout, as listed in <tessera/password.h>. */
#define PASSWORD_TEST_SPANISH_SPAIN_COUNT         116U
#define PASSWORD_TEST_ENGLISH_UNITED_STATES_COUNT 95U

/** Level of a key: the modifier pressed with it. */
enum password_test_level {
	PASSWORD_TEST_LEVEL_BASE,
	PASSWORD_TEST_LEVEL_SHIFT,
	PASSWORD_TEST_LEVEL_ALTGR,
	PASSWORD_TEST_LEVEL_COUNT,
};

/** Modifier bits of each level. */
static const uint8_t password_test_level_modifiers[PASSWORD_TEST_LEVEL_COUNT] = {
	PASSWORD_TEST_NONE,
	PASSWORD_TEST_SHIFT,
	PASSWORD_TEST_ALTGR,
};

/** A key: the character it types at each level, 0 for none, a dead key or a left-out one. */
struct password_test_keycap {
	/** HID usage. */
	uint8_t usage;
	/** Code point typed at each level. */
	uint32_t characters[PASSWORD_TEST_LEVEL_COUNT];
};

/** A character composed by a dead key and the character typed after it. */
struct password_test_composition {
	/** HID usage of the dead key. */
	uint8_t dead_usage;
	/** Level of the dead key. */
	enum password_test_level dead_level;
	/** Character typed after the dead key. */
	uint32_t second_character;
	/** Character composed. */
	uint32_t character;
};

/** Spanish (Spain), every key but the letters. */
static const struct password_test_keycap password_test_spanish_spain_keycaps[] = {
	{0x35, {0xba /* º */, 0xaa /* ª */, '\\'}},
	{0x1e, {'1', '!', '|'}},
	{0x1f, {'2', '"', '@'}},
	{0x20, {'3', 0xb7 /* · */, '#'}},
	{0x21, {'4', '$', 0}}, /* AltGr: ~, dead on Windows only, left out. */
	{0x22, {'5', '%', 0}}, /* AltGr: €, absent from the console, left out. */
	{0x23, {'6', '&', 0xac /* ¬ */}},
	{0x24, {'7', '/', 0}}, /* AltGr 7 to 0: { [ ] } on xkb and the console, not on Windows. */
	{0x25, {'8', '(', 0}},
	{0x26, {'9', ')', 0}},
	{0x27, {'0', '=', 0}},
	{0x2d, {'\'', '?', 0}},
	{0x2e, {0xa1 /* ¡ */, 0xbf /* ¿ */, 0}},
	{0x2f, {0, 0, '['}}, /* Dead ` and dead ^. */
	{0x30, {'+', '*', ']'}},
	{0x33, {0xf1 /* ñ */, 0xd1 /* Ñ */, 0}},
	{0x34, {0, 0, '{'}}, /* Dead ´ and dead ¨. */
	{0x32, {0xe7 /* ç */, 0xc7 /* Ç */, '}'}},
	{0x64, {'<', '>', 0}},
	{0x36, {',', ';', 0}},
	{0x37, {'.', ':', 0}},
	{0x38, {'-', '_', 0}},
	{0x2c, {' ', 0, 0}},
};

/** Spanish (Spain), dead keys. A dead key followed by Space types its accent. */
static const struct password_test_composition password_test_spanish_spain_compositions[] = {
	{0x2f, PASSWORD_TEST_LEVEL_BASE, ' ', '`'},
	{0x2f, PASSWORD_TEST_LEVEL_SHIFT, ' ', '^'},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'a', 0xe1 /* á */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'e', 0xe9 /* é */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'i', 0xed /* í */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'o', 0xf3 /* ó */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'u', 0xfa /* ú */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'A', 0xc1 /* Á */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'E', 0xc9 /* É */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'I', 0xcd /* Í */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'O', 0xd3 /* Ó */},
	{0x34, PASSWORD_TEST_LEVEL_BASE, 'U', 0xda /* Ú */},
	{0x34, PASSWORD_TEST_LEVEL_SHIFT, 'u', 0xfc /* ü */},
	{0x34, PASSWORD_TEST_LEVEL_SHIFT, 'U', 0xdc /* Ü */},
};

/** English (United States), every key but the letters. */
static const struct password_test_keycap password_test_english_united_states_keycaps[] = {
	{0x35, {'`', '~', 0}},  {0x1e, {'1', '!', 0}}, {0x1f, {'2', '@', 0}},
	{0x20, {'3', '#', 0}},  {0x21, {'4', '$', 0}}, {0x22, {'5', '%', 0}},
	{0x23, {'6', '^', 0}},  {0x24, {'7', '&', 0}}, {0x25, {'8', '*', 0}},
	{0x26, {'9', '(', 0}},  {0x27, {'0', ')', 0}}, {0x2d, {'-', '_', 0}},
	{0x2e, {'=', '+', 0}},  {0x2f, {'[', '{', 0}}, {0x30, {']', '}', 0}},
	{0x31, {'\\', '|', 0}}, {0x33, {';', ':', 0}}, {0x34, {'\'', '"', 0}},
	{0x36, {',', '<', 0}},  {0x37, {'.', '>', 0}}, {0x38, {'/', '?', 0}},
	{0x2c, {' ', 0, 0}},
};

/** A character of a layout description and the keys expected for it. */
struct password_test_expected {
	/** Code point. */
	uint32_t code_point;
	/** Keys. */
	struct password_layout_character character;
};

/* Description of the layout under test. */
static struct password_test_expected password_test_expected[PASSWORD_TEST_EXPECTED_MAX];
static size_t password_test_expected_count;

/**
 * @brief Find a character in the description.
 *
 * @param code_point Code point.
 *
 * @return Entry of the character, or NULL.
 */
static const struct password_test_expected *password_test_find_expected(uint32_t code_point)
{
	for (size_t index = 0U; index < password_test_expected_count; index++) {
		if (password_test_expected[index].code_point == code_point) {
			return &password_test_expected[index];
		}
	}

	return NULL;
}

/**
 * @brief Add a character to the description, once.
 *
 * @param code_point Code point.
 * @param character Keys expected.
 */
static void password_test_expect(uint32_t code_point, struct password_layout_character character)
{
	zassert_is_null(password_test_find_expected(code_point), "U+%04X described twice",
			code_point);
	zassert_true(password_test_expected_count < ARRAY_SIZE(password_test_expected));

	password_test_expected[password_test_expected_count] = (struct password_test_expected){
		.code_point = code_point,
		.character = character,
	};
	password_test_expected_count++;
}

/**
 * @brief Build the description of a layout: the letters, the keys and the dead keys.
 *
 * @param keycaps Keys other than the letters.
 * @param keycap_count Number of keys.
 * @param compositions Dead keys.
 * @param composition_count Number of dead key compositions.
 */
static void password_test_describe(const struct password_test_keycap *keycaps, size_t keycap_count,
				   const struct password_test_composition *compositions,
				   size_t composition_count)
{
	password_test_expected_count = 0U;

	for (uint8_t letter = 0U; letter < 26U; letter++) {
		uint8_t usage = PASSWORD_TEST_USAGE_A + letter;

		password_test_expect('a' + letter, (struct password_layout_character){
							   .keys = {{PASSWORD_TEST_NONE, usage}},
						   });
		password_test_expect('A' + letter, (struct password_layout_character){
							   .keys = {{PASSWORD_TEST_SHIFT, usage}},
						   });
	}

	for (size_t index = 0U; index < keycap_count; index++) {
		for (size_t level = 0U; level < PASSWORD_TEST_LEVEL_COUNT; level++) {
			if (keycaps[index].characters[level] == 0U) {
				continue;
			}
			password_test_expect(keycaps[index].characters[level],
					     (struct password_layout_character){
						     .keys = {{password_test_level_modifiers[level],
							       keycaps[index].usage}},
					     });
		}
	}

	for (size_t index = 0U; index < composition_count; index++) {
		const struct password_test_composition *composition = &compositions[index];
		const struct password_test_expected *second =
			password_test_find_expected(composition->second_character);

		zassert_not_null(second, "U+%04X composed from an undescribed character",
				 composition->character);
		password_test_expect(
			composition->character,
			(struct password_layout_character){
				.keys = {{password_test_level_modifiers[composition->dead_level],
					  composition->dead_usage},
					 second->character.keys[0]},
			});
	}
}

/** @brief Describe Spanish (Spain). */
static void password_test_describe_spanish_spain(void)
{
	password_test_describe(password_test_spanish_spain_keycaps,
			       ARRAY_SIZE(password_test_spanish_spain_keycaps),
			       password_test_spanish_spain_compositions,
			       ARRAY_SIZE(password_test_spanish_spain_compositions));
	zassert_equal(password_test_expected_count, PASSWORD_TEST_SPANISH_SPAIN_COUNT);
}

/** @brief Describe English (United States). */
static void password_test_describe_english_united_states(void)
{
	password_test_describe(password_test_english_united_states_keycaps,
			       ARRAY_SIZE(password_test_english_united_states_keycaps), NULL, 0U);
	zassert_equal(password_test_expected_count, PASSWORD_TEST_ENGLISH_UNITED_STATES_COUNT);
}

/**
 * @brief Check that a layout types every character of its description with the keys expected.
 *
 * @param layout Layout under test, described in password_test_expected.
 */
static void password_test_check_every_character(enum password_layout layout)
{
	for (size_t index = 0U; index < password_test_expected_count; index++) {
		const struct password_test_expected *expected = &password_test_expected[index];
		struct password_layout_character character;

		zassert_ok(password_layout_find(layout, expected->code_point, &character),
			   "U+%04X not typed", expected->code_point);

		for (size_t key = 0U; key < PASSWORD_LAYOUT_KEYS_MAX; key++) {
			zassert_equal(character.keys[key].modifiers,
				      expected->character.keys[key].modifiers,
				      "U+%04X: modifiers of key %zu", expected->code_point, key);
			zassert_equal(character.keys[key].usage,
				      expected->character.keys[key].usage,
				      "U+%04X: usage of key %zu", expected->code_point, key);
			zassert_true(character.keys[key].usage <= PASSWORD_TEST_BOOT_USAGE_MAX,
				     "U+%04X: usage outside the boot keyboard",
				     expected->code_point);
		}
	}
}

/**
 * @brief Check that a layout types the characters of its description and no other.
 *
 * @param layout Layout under test, described in password_test_expected.
 */
static void password_test_check_character_set(enum password_layout layout)
{
	for (uint32_t code_point = 0U; code_point <= 0x10ffffU; code_point++) {
		struct password_layout_character character;
		bool described = (code_point <= PASSWORD_TEST_TABLE_CODE_POINT_MAX) &&
				 (password_test_find_expected(code_point) != NULL);
		int result = password_layout_find(layout, code_point, &character);

		if (described) {
			zassert_ok(result, "U+%04X not typed", code_point);
		} else {
			zassert_equal(result, -ENOTSUP, "U+%04X typed but not described",
				      code_point);
		}
	}
}

/**
 * @brief Get the keys of a character.
 *
 * @param layout Layout.
 * @param code_point Code point of a character of the layout.
 *
 * @return Keys of the character.
 */
static struct password_layout_character password_test_keys(enum password_layout layout,
							   uint32_t code_point)
{
	struct password_layout_character character;

	zassert_ok(password_layout_find(layout, code_point, &character), "U+%04X not typed",
		   code_point);
	return character;
}

ZTEST_SUITE(password_layout, NULL, NULL, NULL, NULL, NULL);

/** @verifies FR-15 */
ZTEST(password_layout, test_spanish_spain_types_every_character_with_its_keys)
{
	password_test_describe_spanish_spain();
	password_test_check_every_character(PASSWORD_LAYOUT_SPANISH_SPAIN);
}

/** @verifies FR-15 */
ZTEST(password_layout, test_spanish_spain_types_no_other_character)
{
	password_test_describe_spanish_spain();
	password_test_check_character_set(PASSWORD_LAYOUT_SPANISH_SPAIN);
}

/** @verifies FR-15 */
ZTEST(password_layout, test_english_united_states_types_every_character_with_its_keys)
{
	password_test_describe_english_united_states();
	password_test_check_every_character(PASSWORD_LAYOUT_ENGLISH_UNITED_STATES);
}

/** @verifies FR-15 */
ZTEST(password_layout, test_english_united_states_types_no_other_character)
{
	password_test_describe_english_united_states();
	password_test_check_character_set(PASSWORD_LAYOUT_ENGLISH_UNITED_STATES);
}

ZTEST(password_layout, test_left_out_characters_are_refused)
{
	/* No common sequence (~), absent from the console (€), wrong on the console (´ ¨), not
	 * in the character set (à ä â, no-break space), control characters.
	 */
	static const uint32_t spanish_spain_left_out[] = {
		'~', 0x20ac, 0xb4, 0xa8, 0xe0, 0xe4, 0xe2, 0xa0, '\t', '\n', '\r', 0x7f, 0x00,
	};
	static const uint32_t english_united_states_left_out[] = {
		0xf1, 0xe1, 0x20ac, 0xa0, '\t', '\n', '\r', 0x7f, 0x00,
	};
	struct password_layout_character character;

	ARRAY_FOR_EACH(spanish_spain_left_out, index) {
		zassert_equal(password_layout_find(PASSWORD_LAYOUT_SPANISH_SPAIN,
						   spanish_spain_left_out[index], &character),
			      -ENOTSUP, "U+%04X", spanish_spain_left_out[index]);
	}
	ARRAY_FOR_EACH(english_united_states_left_out, index) {
		zassert_equal(password_layout_find(PASSWORD_LAYOUT_ENGLISH_UNITED_STATES,
						   english_united_states_left_out[index],
						   &character),
			      -ENOTSUP, "U+%04X", english_united_states_left_out[index]);
	}
}

ZTEST(password_layout, test_find_refuses_invalid_arguments)
{
	const int negative_layout = -1;
	struct password_layout_character character;

	zassert_equal(password_layout_find(PASSWORD_LAYOUT_COUNT, 'a', &character), -EINVAL);
	zassert_equal(password_layout_find((enum password_layout)negative_layout, 'a', &character),
		      -EINVAL);
	zassert_equal(password_layout_find(PASSWORD_LAYOUT_SPANISH_SPAIN, 'a', NULL), -EINVAL);
}

/** @verifies FR-15 */
ZTEST(password_layout, test_caps_lock_inverts_the_letter_keys)
{
	const enum password_layout spanish = PASSWORD_LAYOUT_SPANISH_SPAIN;
	const enum password_layout english = PASSWORD_LAYOUT_ENGLISH_UNITED_STATES;
	static const uint32_t spanish_letters[] = {'a', 'z', 'A', 'Z', 0xf1, 0xd1, 0xe7, 0xc7};
	static const uint32_t spanish_others[] = {'1', '!', '|', '+', ';', ' ', 0xba, '{', '}'};
	struct password_layout_character character;

	ARRAY_FOR_EACH(spanish_letters, index) {
		character = password_test_keys(spanish, spanish_letters[index]);
		zassert_true(password_layout_caps_lock_inverts(spanish, character.keys[0]),
			     "U+%04X", spanish_letters[index]);
	}
	/* } is AltGr on the key of ç: Caps Lock does not change it. */
	ARRAY_FOR_EACH(spanish_others, index) {
		character = password_test_keys(spanish, spanish_others[index]);
		zassert_false(password_layout_caps_lock_inverts(spanish, character.keys[0]),
			      "U+%04X", spanish_others[index]);
	}

	/* Dead key then vowel: only the vowel. Dead key then Space: neither. */
	character = password_test_keys(spanish, 0xe1);
	zassert_false(password_layout_caps_lock_inverts(spanish, character.keys[0]));
	zassert_true(password_layout_caps_lock_inverts(spanish, character.keys[1]));
	character = password_test_keys(spanish, 0xdc);
	zassert_false(password_layout_caps_lock_inverts(spanish, character.keys[0]));
	zassert_true(password_layout_caps_lock_inverts(spanish, character.keys[1]));
	character = password_test_keys(spanish, '`');
	zassert_false(password_layout_caps_lock_inverts(spanish, character.keys[0]));
	zassert_false(password_layout_caps_lock_inverts(spanish, character.keys[1]));

	/* The key of ñ types ; in English (United States). */
	character = password_test_keys(english, 'q');
	zassert_true(password_layout_caps_lock_inverts(english, character.keys[0]));
	character = password_test_keys(english, ';');
	zassert_false(password_layout_caps_lock_inverts(english, character.keys[0]));
	character = password_test_keys(english, '"');
	zassert_false(password_layout_caps_lock_inverts(english, character.keys[0]));

	/* No key, an error usage below A (0x01 to 0x03), no layout. */
	zassert_false(password_layout_caps_lock_inverts(
		spanish, (struct password_layout_key){PASSWORD_TEST_NONE, 0U}));
	zassert_false(password_layout_caps_lock_inverts(
		spanish, (struct password_layout_key){PASSWORD_TEST_NONE, 0x03U}));
	zassert_false(password_layout_caps_lock_inverts(
		PASSWORD_LAYOUT_COUNT,
		(struct password_layout_key){PASSWORD_TEST_NONE, PASSWORD_TEST_USAGE_A}));
}

/** A UTF-8 decoding vector. */
struct password_test_decoding {
	/** Text. */
	uint8_t text[PASSWORD_LAYOUT_CHARACTER_SIZE_MAX + 1U];
	/** Length of the text. */
	size_t length;
	/** Result expected: the size of the character, or a negative error. */
	int result;
	/** Code point expected on success. */
	uint32_t code_point;
};

ZTEST(password_layout, test_decode_well_formed_characters)
{
	static const struct password_test_decoding vectors[] = {
		{{0x00}, 1, 1, 0x00},
		{{0x41}, 1, 1, 0x41},
		{{0x7f}, 1, 1, 0x7f},
		{{0xc2, 0x80}, 2, 2, 0x80},
		{{0xc3, 0xb1}, 2, 2, 0xf1},
		{{0xdf, 0xbf}, 2, 2, 0x7ff},
		{{0xe0, 0xa0, 0x80}, 3, 3, 0x800},
		{{0xe2, 0x82, 0xac}, 3, 3, 0x20ac},
		{{0xed, 0x9f, 0xbf}, 3, 3, 0xd7ff},
		{{0xee, 0x80, 0x80}, 3, 3, 0xe000},
		{{0xef, 0xbf, 0xbf}, 3, 3, 0xffff},
		{{0xf0, 0x90, 0x80, 0x80}, 4, 4, 0x10000},
		{{0xf0, 0x9f, 0x94, 0x91}, 4, 4, 0x1f511},
		{{0xf4, 0x8f, 0xbf, 0xbf}, 4, 4, 0x10ffff},
		/* Only the first character is decoded. */
		{{0x61, 0xc3, 0xb1}, 3, 1, 0x61},
		{{0xc3, 0xb1, 0x61}, 3, 2, 0xf1},
	};

	ARRAY_FOR_EACH(vectors, index) {
		uint32_t code_point = UINT32_MAX;

		zassert_equal(password_layout_decode_character(vectors[index].text,
							       vectors[index].length, &code_point),
			      vectors[index].result, "vector %zu", index);
		zassert_equal(code_point, vectors[index].code_point, "vector %zu", index);
	}
}

ZTEST(password_layout, test_decode_refuses_malformed_characters)
{
	/* The code point is left as it was: UINT32_MAX. */
	static const struct password_test_decoding vectors[] = {
		/* Continuation bytes and invalid bytes. */
		{{0x80}, 1, -EILSEQ, UINT32_MAX},
		{{0xbf}, 1, -EILSEQ, UINT32_MAX},
		{{0xf8, 0x88, 0x80, 0x80, 0x80}, 5, -EILSEQ, UINT32_MAX},
		{{0xfe}, 1, -EILSEQ, UINT32_MAX},
		{{0xff}, 1, -EILSEQ, UINT32_MAX},
		/* Overlong forms. */
		{{0xc0, 0x80}, 2, -EILSEQ, UINT32_MAX},
		{{0xc1, 0xbf}, 2, -EILSEQ, UINT32_MAX},
		{{0xe0, 0x80, 0x80}, 3, -EILSEQ, UINT32_MAX},
		{{0xe0, 0x9f, 0xbf}, 3, -EILSEQ, UINT32_MAX},
		{{0xf0, 0x80, 0x80, 0x80}, 4, -EILSEQ, UINT32_MAX},
		{{0xf0, 0x8f, 0xbf, 0xbf}, 4, -EILSEQ, UINT32_MAX},
		/* Surrogates, and code points above U+10FFFF. */
		{{0xed, 0xa0, 0x80}, 3, -EILSEQ, UINT32_MAX},
		{{0xed, 0xbf, 0xbf}, 3, -EILSEQ, UINT32_MAX},
		{{0xf4, 0x90, 0x80, 0x80}, 4, -EILSEQ, UINT32_MAX},
		{{0xf5, 0x80, 0x80, 0x80}, 4, -EILSEQ, UINT32_MAX},
		/* Cut short by the end of the text. */
		{{0xc3}, 1, -EILSEQ, UINT32_MAX},
		{{0xe2, 0x82}, 2, -EILSEQ, UINT32_MAX},
		{{0xf0, 0x9f, 0x94}, 3, -EILSEQ, UINT32_MAX},
		/* A byte other than a continuation byte inside the sequence. */
		{{0xc3, 0x41}, 2, -EILSEQ, UINT32_MAX},
		{{0xe2, 0x41, 0xac}, 3, -EILSEQ, UINT32_MAX},
		{{0xe2, 0xc3, 0xb1}, 3, -EILSEQ, UINT32_MAX},
		{{0xf0, 0x9f, 0x94, 0x41}, 4, -EILSEQ, UINT32_MAX},
	};

	ARRAY_FOR_EACH(vectors, index) {
		uint32_t code_point = UINT32_MAX;

		zassert_equal(password_layout_decode_character(vectors[index].text,
							       vectors[index].length, &code_point),
			      vectors[index].result, "vector %zu", index);
		zassert_equal(code_point, vectors[index].code_point, "vector %zu", index);
	}
}

ZTEST(password_layout, test_decode_refuses_invalid_arguments)
{
	static const uint8_t text[] = {0x41};
	uint32_t code_point;

	zassert_equal(password_layout_decode_character(NULL, 1U, &code_point), -EINVAL);
	zassert_equal(password_layout_decode_character(text, 0U, &code_point), -EINVAL);
	zassert_equal(password_layout_decode_character(text, 1U, NULL), -EINVAL);
}

/** A text checking vector. */
struct password_test_check {
	/** Layout. */
	enum password_layout layout;
	/** Text, a C string in UTF-8. */
	const char *text;
	/** Result expected. */
	int result;
	/** Number of characters, or position of the character that fails. */
	size_t character_count;
};

/** @verifies FR-15 */
ZTEST(password_layout, test_check_counts_the_characters_or_finds_the_first_refused)
{
	static const struct password_test_check vectors[] = {
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "Contraseña-1", 0, 12},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "¿Acénto?", 0, 8},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "", 0, 0},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "Pa~ss", -ENOTSUP, 2},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "a€", -ENOTSUP, 1},
		/* A sequence cut short: the first byte of ñ alone. */
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "ab\xc3", -EILSEQ, 2},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "áéí", 0, 3},
		{PASSWORD_LAYOUT_ENGLISH_UNITED_STATES, "Pa~ss", 0, 5},
		{PASSWORD_LAYOUT_ENGLISH_UNITED_STATES, "Contraseña", -ENOTSUP, 8},
		{PASSWORD_LAYOUT_ENGLISH_UNITED_STATES, "áéí", -ENOTSUP, 0},
		{PASSWORD_LAYOUT_ENGLISH_UNITED_STATES, "tab\there", -ENOTSUP, 3},
	};

	ARRAY_FOR_EACH(vectors, index) {
		size_t character_count = SIZE_MAX;

		zassert_equal(password_layout_check(vectors[index].layout,
						    (const uint8_t *)vectors[index].text,
						    strlen(vectors[index].text), &character_count),
			      vectors[index].result, "vector %zu", index);
		zassert_equal(character_count, vectors[index].character_count, "vector %zu", index);
	}
}

ZTEST(password_layout, test_check_refuses_invalid_arguments)
{
	static const uint8_t text[] = {0x41};
	size_t character_count;

	zassert_equal(password_layout_check(PASSWORD_LAYOUT_COUNT, text, 1U, &character_count),
		      -EINVAL);
	zassert_equal(
		password_layout_check(PASSWORD_LAYOUT_SPANISH_SPAIN, NULL, 1U, &character_count),
		-EINVAL);
	zassert_equal(password_layout_check(PASSWORD_LAYOUT_SPANISH_SPAIN, text, 1U, NULL),
		      -EINVAL);
	zassert_ok(
		password_layout_check(PASSWORD_LAYOUT_SPANISH_SPAIN, NULL, 0U, &character_count));
	zassert_equal(character_count, 0U);
}
