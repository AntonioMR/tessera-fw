/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service: keyboard layout tables and UTF-8 decoding.
 *
 * See password_layout.h.
 *
 * References: HID Usage Tables 1.5, Keyboard/Keypad page (0x07); RFC 3629 (UTF-8); the Spanish
 * layouts KBDSP of Windows, "es" of xkb (symbols/es) and "es" of the Linux console (kbd, es.map).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>
#include <zephyr/usb/class/hid.h>

#include <tessera/password.h>

#include "password_layout.h"

/** First code point of the tables: Space. Control characters are never typed. */
#define PASSWORD_LAYOUT_FIRST_CODE_POINT 0x20U

/** HID usage of the key right of left Shift on ISO keyboards: Keyboard Non-US \ and |. */
#define PASSWORD_LAYOUT_USAGE_NON_US_BACKSLASH 0x64U

/** Most keys of a layout, other than A to Z, that type a letter: ñ and ç in Spanish (Spain). */
#define PASSWORD_LAYOUT_OTHER_LETTER_KEYS_MAX 2U

/** Largest code point of Unicode. */
#define PASSWORD_LAYOUT_CODE_POINT_MAX 0x10ffffU

/** First code point of the surrogates, which UTF-8 never encodes. */
#define PASSWORD_LAYOUT_SURROGATE_FIRST 0xd800U

/** Last code point of the surrogates. */
#define PASSWORD_LAYOUT_SURROGATE_LAST 0xdfffU

/**
 * @brief Index of a character in a table.
 *
 * @param code_point Code point of the character, from PASSWORD_LAYOUT_FIRST_CODE_POINT.
 */
#define PASSWORD_LAYOUT_INDEX(code_point) ((code_point) - PASSWORD_LAYOUT_FIRST_CODE_POINT)

/*
 * The tables of the layouts and the macros that build their entries are not formatted by
 * clang-format, which reads LISTIFY() as a statement, breaks the entries over several lines and
 * puts each opening brace of the table of tables on a line of its own.
 */
/* clang-format off */

/**
 * @brief Table entry of a character typed by one key.
 *
 * @param modifiers HID modifier bits pressed with the key.
 * @param usage HID usage of the key.
 */
#define PASSWORD_LAYOUT_ONE_KEY(modifiers, usage) {.keys = {{(modifiers), (usage)}}}

/**
 * @brief Table entry of a character typed by one key alone.
 *
 * @param usage HID usage of the key.
 */
#define PASSWORD_LAYOUT_PLAIN(usage) PASSWORD_LAYOUT_ONE_KEY(HID_KBD_MODIFIER_NONE, usage)

/**
 * @brief Table entry of a character typed by one key with Shift.
 *
 * @param usage HID usage of the key.
 */
#define PASSWORD_LAYOUT_SHIFT(usage) PASSWORD_LAYOUT_ONE_KEY(HID_KBD_MODIFIER_LEFT_SHIFT, usage)

/**
 * @brief Table entry of a character typed by one key with AltGr (Right Alt).
 *
 * @param usage HID usage of the key.
 */
#define PASSWORD_LAYOUT_ALTGR(usage) PASSWORD_LAYOUT_ONE_KEY(HID_KBD_MODIFIER_RIGHT_ALT, usage)

/**
 * @brief Table entry of a character typed by a dead key followed by a second key.
 *
 * @param dead_modifiers HID modifier bits pressed with the dead key.
 * @param dead_usage HID usage of the dead key.
 * @param modifiers HID modifier bits pressed with the second key.
 * @param usage HID usage of the second key.
 */
#define PASSWORD_LAYOUT_DEAD_KEY(dead_modifiers, dead_usage, modifiers, usage)                     \
	{.keys = {{(dead_modifiers), (dead_usage)}, {(modifiers), (usage)}}}

/**
 * @brief Table entry of a lowercase vowel with an acute accent in Spanish (Spain): the dead key
 * right of Ñ, then the vowel.
 *
 * @param usage HID usage of the vowel.
 */
#define PASSWORD_LAYOUT_ACUTE(usage)                                                               \
	PASSWORD_LAYOUT_DEAD_KEY(HID_KBD_MODIFIER_NONE, HID_KEY_APOSTROPHE,                        \
				 HID_KBD_MODIFIER_NONE, (usage))

/**
 * @brief Table entry of an uppercase vowel with an acute accent in Spanish (Spain): the dead key
 * right of Ñ, then the vowel with Shift.
 *
 * @param usage HID usage of the vowel.
 */
#define PASSWORD_LAYOUT_ACUTE_UPPERCASE(usage)                                                     \
	PASSWORD_LAYOUT_DEAD_KEY(HID_KBD_MODIFIER_NONE, HID_KEY_APOSTROPHE,                        \
				 HID_KBD_MODIFIER_LEFT_SHIFT, (usage))

/**
 * @brief Table entry of a lowercase vowel with a diaeresis in Spanish (Spain): the dead key right
 * of Ñ with Shift, then the vowel.
 *
 * @param usage HID usage of the vowel.
 */
#define PASSWORD_LAYOUT_DIAERESIS(usage)                                                           \
	PASSWORD_LAYOUT_DEAD_KEY(HID_KBD_MODIFIER_LEFT_SHIFT, HID_KEY_APOSTROPHE,                  \
				 HID_KBD_MODIFIER_NONE, (usage))

/**
 * @brief Table entry of an uppercase vowel with a diaeresis in Spanish (Spain): the dead key right
 * of Ñ with Shift, then the vowel with Shift.
 *
 * @param usage HID usage of the vowel.
 */
#define PASSWORD_LAYOUT_DIAERESIS_UPPERCASE(usage)                                                 \
	PASSWORD_LAYOUT_DEAD_KEY(HID_KBD_MODIFIER_LEFT_SHIFT, HID_KEY_APOSTROPHE,                  \
				 HID_KBD_MODIFIER_LEFT_SHIFT, (usage))

/**
 * @brief Table entries of a letter and its uppercase, on the letter keys of a QWERTY keyboard.
 *
 * @param index Index of the letter in the alphabet, 0 for a.
 * @param ... Nothing: LISTIFY() passes no further arguments.
 */
#define PASSWORD_LAYOUT_LETTER(index, ...)                                                         \
	[PASSWORD_LAYOUT_INDEX('a' + (index))] = PASSWORD_LAYOUT_PLAIN(HID_KEY_A + (index)),       \
	[PASSWORD_LAYOUT_INDEX('A' + (index))] = PASSWORD_LAYOUT_SHIFT(HID_KEY_A + (index))

/**
 * @brief Table entry of a digit from 1 to 9, on the number row.
 *
 * @param index Index of the digit, 0 for 1.
 * @param ... Nothing: LISTIFY() passes no further arguments.
 */
#define PASSWORD_LAYOUT_DIGIT(index, ...)                                                          \
	[PASSWORD_LAYOUT_INDEX('1' + (index))] = PASSWORD_LAYOUT_PLAIN(HID_KEY_1 + (index))

/** Table of a layout. */
struct password_layout_table {
	/** Characters, indexed by PASSWORD_LAYOUT_INDEX(). An entry without keys is not typed. */
	const struct password_layout_character *characters;
	/** Number of entries of characters. */
	size_t count;
	/** HID usages of the keys other than A to Z that type a letter. 0 for no key. */
	uint8_t other_letter_usages[PASSWORD_LAYOUT_OTHER_LETTER_KEYS_MAX];
};

/** Spanish (Spain): the characters of password_layout.h, on Windows, xkb and the console. */
static const struct password_layout_character password_layout_spanish_spain[] = {
	LISTIFY(26, PASSWORD_LAYOUT_LETTER, (,)),
	LISTIFY(9, PASSWORD_LAYOUT_DIGIT, (,)),
	[PASSWORD_LAYOUT_INDEX('0')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_0),
	[PASSWORD_LAYOUT_INDEX(' ')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_SPACE),

	/* Number row, with Shift and with AltGr. */
	[PASSWORD_LAYOUT_INDEX('!')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_1),
	[PASSWORD_LAYOUT_INDEX('"')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_2),
	[PASSWORD_LAYOUT_INDEX(0xb7U)] = PASSWORD_LAYOUT_SHIFT(HID_KEY_3), /* · */
	[PASSWORD_LAYOUT_INDEX('$')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_4),
	[PASSWORD_LAYOUT_INDEX('%')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_5),
	[PASSWORD_LAYOUT_INDEX('&')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_6),
	[PASSWORD_LAYOUT_INDEX('/')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_7),
	[PASSWORD_LAYOUT_INDEX('(')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_8),
	[PASSWORD_LAYOUT_INDEX(')')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_9),
	[PASSWORD_LAYOUT_INDEX('=')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_0),
	[PASSWORD_LAYOUT_INDEX('|')] = PASSWORD_LAYOUT_ALTGR(HID_KEY_1),
	[PASSWORD_LAYOUT_INDEX('@')] = PASSWORD_LAYOUT_ALTGR(HID_KEY_2),
	[PASSWORD_LAYOUT_INDEX('#')] = PASSWORD_LAYOUT_ALTGR(HID_KEY_3),
	[PASSWORD_LAYOUT_INDEX(0xacU)] = PASSWORD_LAYOUT_ALTGR(HID_KEY_6), /* ¬ */

	/* Key left of 1, and the two keys right of 0. */
	[PASSWORD_LAYOUT_INDEX(0xbaU)] = PASSWORD_LAYOUT_PLAIN(HID_KEY_GRAVE), /* º */
	[PASSWORD_LAYOUT_INDEX(0xaaU)] = PASSWORD_LAYOUT_SHIFT(HID_KEY_GRAVE), /* ª */
	[PASSWORD_LAYOUT_INDEX('\\')] = PASSWORD_LAYOUT_ALTGR(HID_KEY_GRAVE),
	[PASSWORD_LAYOUT_INDEX('\'')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_MINUS),
	[PASSWORD_LAYOUT_INDEX('?')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_MINUS),
	[PASSWORD_LAYOUT_INDEX(0xa1U)] = PASSWORD_LAYOUT_PLAIN(HID_KEY_EQUAL), /* ¡ */
	[PASSWORD_LAYOUT_INDEX(0xbfU)] = PASSWORD_LAYOUT_SHIFT(HID_KEY_EQUAL), /* ¿ */

	/* Top row, right of P: the dead key of ` and ^, then + * ]. */
	[PASSWORD_LAYOUT_INDEX('`')] = PASSWORD_LAYOUT_DEAD_KEY(
		HID_KBD_MODIFIER_NONE, HID_KEY_LEFTBRACE,
		HID_KBD_MODIFIER_NONE, HID_KEY_SPACE),
	[PASSWORD_LAYOUT_INDEX('^')] = PASSWORD_LAYOUT_DEAD_KEY(
		HID_KBD_MODIFIER_LEFT_SHIFT, HID_KEY_LEFTBRACE,
		HID_KBD_MODIFIER_NONE, HID_KEY_SPACE),
	[PASSWORD_LAYOUT_INDEX('[')] = PASSWORD_LAYOUT_ALTGR(HID_KEY_LEFTBRACE),
	[PASSWORD_LAYOUT_INDEX('+')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_RIGHTBRACE),
	[PASSWORD_LAYOUT_INDEX('*')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_RIGHTBRACE),
	[PASSWORD_LAYOUT_INDEX(']')] = PASSWORD_LAYOUT_ALTGR(HID_KEY_RIGHTBRACE),

	/* Home row, right of L: ñ, the dead key of ´ and ¨, and ç on the ISO key. */
	[PASSWORD_LAYOUT_INDEX(0xf1U)] = PASSWORD_LAYOUT_PLAIN(HID_KEY_SEMICOLON), /* ñ */
	[PASSWORD_LAYOUT_INDEX(0xd1U)] = PASSWORD_LAYOUT_SHIFT(HID_KEY_SEMICOLON), /* Ñ */
	[PASSWORD_LAYOUT_INDEX('{')] = PASSWORD_LAYOUT_ALTGR(HID_KEY_APOSTROPHE),
	[PASSWORD_LAYOUT_INDEX(0xe7U)] = PASSWORD_LAYOUT_PLAIN(HID_KEY_HASH), /* ç */
	[PASSWORD_LAYOUT_INDEX(0xc7U)] = PASSWORD_LAYOUT_SHIFT(HID_KEY_HASH), /* Ç */
	[PASSWORD_LAYOUT_INDEX('}')] = PASSWORD_LAYOUT_ALTGR(HID_KEY_HASH),

	/* Acute accent: the dead key right of Ñ, then the vowel, alone or with Shift. */
	[PASSWORD_LAYOUT_INDEX(0xe1U)] = PASSWORD_LAYOUT_ACUTE(HID_KEY_A), /* á */
	[PASSWORD_LAYOUT_INDEX(0xe9U)] = PASSWORD_LAYOUT_ACUTE(HID_KEY_E), /* é */
	[PASSWORD_LAYOUT_INDEX(0xedU)] = PASSWORD_LAYOUT_ACUTE(HID_KEY_I), /* í */
	[PASSWORD_LAYOUT_INDEX(0xf3U)] = PASSWORD_LAYOUT_ACUTE(HID_KEY_O), /* ó */
	[PASSWORD_LAYOUT_INDEX(0xfaU)] = PASSWORD_LAYOUT_ACUTE(HID_KEY_U), /* ú */
	[PASSWORD_LAYOUT_INDEX(0xc1U)] = PASSWORD_LAYOUT_ACUTE_UPPERCASE(HID_KEY_A), /* Á */
	[PASSWORD_LAYOUT_INDEX(0xc9U)] = PASSWORD_LAYOUT_ACUTE_UPPERCASE(HID_KEY_E), /* É */
	[PASSWORD_LAYOUT_INDEX(0xcdU)] = PASSWORD_LAYOUT_ACUTE_UPPERCASE(HID_KEY_I), /* Í */
	[PASSWORD_LAYOUT_INDEX(0xd3U)] = PASSWORD_LAYOUT_ACUTE_UPPERCASE(HID_KEY_O), /* Ó */
	[PASSWORD_LAYOUT_INDEX(0xdaU)] = PASSWORD_LAYOUT_ACUTE_UPPERCASE(HID_KEY_U), /* Ú */

	/* Diaeresis: Shift and the dead key right of Ñ, then U, alone or with Shift. */
	[PASSWORD_LAYOUT_INDEX(0xfcU)] = PASSWORD_LAYOUT_DIAERESIS(HID_KEY_U), /* ü */
	[PASSWORD_LAYOUT_INDEX(0xdcU)] = PASSWORD_LAYOUT_DIAERESIS_UPPERCASE(HID_KEY_U), /* Ü */

	/* Bottom row: < and > on the ISO key, then the three keys left of right Shift. */
	[PASSWORD_LAYOUT_INDEX('<')] =
		PASSWORD_LAYOUT_PLAIN(PASSWORD_LAYOUT_USAGE_NON_US_BACKSLASH),
	[PASSWORD_LAYOUT_INDEX('>')] =
		PASSWORD_LAYOUT_SHIFT(PASSWORD_LAYOUT_USAGE_NON_US_BACKSLASH),
	[PASSWORD_LAYOUT_INDEX(',')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_COMMA),
	[PASSWORD_LAYOUT_INDEX(';')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_COMMA),
	[PASSWORD_LAYOUT_INDEX('.')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_DOT),
	[PASSWORD_LAYOUT_INDEX(':')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_DOT),
	[PASSWORD_LAYOUT_INDEX('-')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_SLASH),
	[PASSWORD_LAYOUT_INDEX('_')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_SLASH),
};

/** English (United States): printable ASCII. */
static const struct password_layout_character password_layout_english_united_states[] = {
	LISTIFY(26, PASSWORD_LAYOUT_LETTER, (,)),
	LISTIFY(9, PASSWORD_LAYOUT_DIGIT, (,)),
	[PASSWORD_LAYOUT_INDEX('0')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_0),
	[PASSWORD_LAYOUT_INDEX(' ')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_SPACE),

	/* Number row, with Shift. */
	[PASSWORD_LAYOUT_INDEX('!')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_1),
	[PASSWORD_LAYOUT_INDEX('@')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_2),
	[PASSWORD_LAYOUT_INDEX('#')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_3),
	[PASSWORD_LAYOUT_INDEX('$')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_4),
	[PASSWORD_LAYOUT_INDEX('%')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_5),
	[PASSWORD_LAYOUT_INDEX('^')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_6),
	[PASSWORD_LAYOUT_INDEX('&')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_7),
	[PASSWORD_LAYOUT_INDEX('*')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_8),
	[PASSWORD_LAYOUT_INDEX('(')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_9),
	[PASSWORD_LAYOUT_INDEX(')')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_0),

	/* Punctuation keys, alone and with Shift. */
	[PASSWORD_LAYOUT_INDEX('`')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_GRAVE),
	[PASSWORD_LAYOUT_INDEX('~')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_GRAVE),
	[PASSWORD_LAYOUT_INDEX('-')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_MINUS),
	[PASSWORD_LAYOUT_INDEX('_')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_MINUS),
	[PASSWORD_LAYOUT_INDEX('=')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_EQUAL),
	[PASSWORD_LAYOUT_INDEX('+')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_EQUAL),
	[PASSWORD_LAYOUT_INDEX('[')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_LEFTBRACE),
	[PASSWORD_LAYOUT_INDEX('{')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_LEFTBRACE),
	[PASSWORD_LAYOUT_INDEX(']')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_RIGHTBRACE),
	[PASSWORD_LAYOUT_INDEX('}')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_RIGHTBRACE),
	[PASSWORD_LAYOUT_INDEX('\\')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_BACKSLASH),
	[PASSWORD_LAYOUT_INDEX('|')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_BACKSLASH),
	[PASSWORD_LAYOUT_INDEX(';')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_SEMICOLON),
	[PASSWORD_LAYOUT_INDEX(':')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_SEMICOLON),
	[PASSWORD_LAYOUT_INDEX('\'')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_APOSTROPHE),
	[PASSWORD_LAYOUT_INDEX('"')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_APOSTROPHE),
	[PASSWORD_LAYOUT_INDEX(',')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_COMMA),
	[PASSWORD_LAYOUT_INDEX('<')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_COMMA),
	[PASSWORD_LAYOUT_INDEX('.')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_DOT),
	[PASSWORD_LAYOUT_INDEX('>')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_DOT),
	[PASSWORD_LAYOUT_INDEX('/')] = PASSWORD_LAYOUT_PLAIN(HID_KEY_SLASH),
	[PASSWORD_LAYOUT_INDEX('?')] = PASSWORD_LAYOUT_SHIFT(HID_KEY_SLASH),
};

/** Tables of the layouts, indexed by enum password_layout. */
static const struct password_layout_table password_layout_tables[] = {
	[PASSWORD_LAYOUT_SPANISH_SPAIN] = {
		.characters = password_layout_spanish_spain,
		.count = ARRAY_SIZE(password_layout_spanish_spain),
		.other_letter_usages = {HID_KEY_SEMICOLON, HID_KEY_HASH},
	},
	[PASSWORD_LAYOUT_ENGLISH_UNITED_STATES] = {
		.characters = password_layout_english_united_states,
		.count = ARRAY_SIZE(password_layout_english_united_states),
	},
};

/* clang-format on */

BUILD_ASSERT(ARRAY_SIZE(password_layout_tables) == PASSWORD_LAYOUT_COUNT,
	     "Every layout of enum password_layout needs a table");

/**
 * @brief Get the table of a layout.
 *
 * @param layout Keyboard layout.
 *
 * @return Table of the layout, or NULL for no such layout.
 */
static const struct password_layout_table *password_layout_table_get(enum password_layout layout)
{
	if ((size_t)layout >= ARRAY_SIZE(password_layout_tables)) {
		return NULL;
	}

	return &password_layout_tables[layout];
}

/**
 * @brief Find a character in the table of a layout.
 *
 * @param table Table of the layout.
 * @param code_point Code point of the character.
 *
 * @return Entry of the character, or NULL if the layout does not type it.
 */
static const struct password_layout_character *
password_layout_table_find(const struct password_layout_table *table, uint32_t code_point)
{
	if ((code_point < PASSWORD_LAYOUT_FIRST_CODE_POINT) ||
	    (PASSWORD_LAYOUT_INDEX(code_point) >= table->count)) {
		return NULL;
	}

	const struct password_layout_character *character =
		&table->characters[PASSWORD_LAYOUT_INDEX(code_point)];

	if (character->keys[0].usage == 0U) {
		return NULL;
	}

	return character;
}

/**
 * @brief Decode the first character of a UTF-8 text.
 *
 * @param text Text.
 * @param length Length of the text in bytes, at least 1.
 * @param[out] code_point Code point of the character.
 *
 * @return Size of the character in bytes, 1 to PASSWORD_LAYOUT_CHARACTER_SIZE_MAX, on success.
 * @retval -EINVAL No text, or a length of 0.
 * @retval -EILSEQ The text does not start with a well-formed UTF-8 character: a continuation
 *                 byte, an invalid byte, a sequence cut short by the end of the text, an overlong
 *                 form, a surrogate or a code point above U+10FFFF.
 */
int password_layout_decode_character(const uint8_t *text, size_t length, uint32_t *code_point)
{
	size_t size;
	uint32_t value;
	uint32_t minimum;

	if ((text == NULL) || (length == 0U) || (code_point == NULL)) {
		return -EINVAL;
	}

	if (text[0] < 0x80U) {
		*code_point = text[0];
		return 1;
	}

	if ((text[0] & 0xe0U) == 0xc0U) {
		size = 2U;
		value = text[0] & 0x1fU;
		minimum = 0x80U;
	} else if ((text[0] & 0xf0U) == 0xe0U) {
		size = 3U;
		value = text[0] & 0x0fU;
		minimum = 0x800U;
	} else if ((text[0] & 0xf8U) == 0xf0U) {
		size = 4U;
		value = text[0] & 0x07U;
		minimum = 0x10000U;
	} else {
		/* A continuation byte (10xxxxxx), or F8 to FF. */
		return -EILSEQ;
	}

	if (length < size) {
		return -EILSEQ;
	}

	for (size_t index = 1U; index < size; index++) {
		if ((text[index] & 0xc0U) != 0x80U) {
			return -EILSEQ;
		}
		value = (value << 6) | (text[index] & 0x3fU);
	}

	if ((value < minimum) || (value > PASSWORD_LAYOUT_CODE_POINT_MAX) ||
	    ((value >= PASSWORD_LAYOUT_SURROGATE_FIRST) &&
	     (value <= PASSWORD_LAYOUT_SURROGATE_LAST))) {
		return -EILSEQ;
	}

	*code_point = value;
	return (int)size;
}

/**
 * @brief Find the keys that type a character with a layout.
 *
 * @param layout Keyboard layout.
 * @param code_point Code point of the character.
 * @param[out] character Keys that type the character.
 *
 * @retval 0        Success.
 * @retval -EINVAL  No such layout, or no output.
 * @retval -ENOTSUP The layout does not type this character.
 */
int password_layout_find(enum password_layout layout, uint32_t code_point,
			 struct password_layout_character *character)
{
	const struct password_layout_table *table = password_layout_table_get(layout);

	if ((table == NULL) || (character == NULL)) {
		return -EINVAL;
	}

	const struct password_layout_character *entry =
		password_layout_table_find(table, code_point);

	if (entry == NULL) {
		return -ENOTSUP;
	}

	*character = *entry;
	return 0;
}

/**
 * @brief Check that a layout types every character of a UTF-8 text.
 *
 * @param layout Keyboard layout.
 * @param text Text. May be NULL if length is 0.
 * @param length Length of the text in bytes. 0 for an empty text.
 * @param[out] character_count On success, the number of characters of the text. On -EILSEQ or
 *                             -ENOTSUP, the position of the character that fails, from 0.
 *
 * @retval 0        Success.
 * @retval -EINVAL  No such layout, no text with a length other than 0, or no output.
 * @retval -EILSEQ  The text is not well-formed UTF-8.
 * @retval -ENOTSUP The layout does not type one of the characters.
 */
int password_layout_check(enum password_layout layout, const uint8_t *text, size_t length,
			  size_t *character_count)
{
	const struct password_layout_table *table = password_layout_table_get(layout);
	size_t offset = 0U;
	size_t count = 0U;

	if ((table == NULL) || ((text == NULL) && (length != 0U)) || (character_count == NULL)) {
		return -EINVAL;
	}

	while (offset < length) {
		uint32_t code_point;
		int size = password_layout_decode_character(&text[offset], length - offset,
							    &code_point);

		if (size < 0) {
			*character_count = count;
			return size;
		}
		if (password_layout_table_find(table, code_point) == NULL) {
			*character_count = count;
			return -ENOTSUP;
		}
		offset += (size_t)size;
		count++;
	}

	*character_count = count;
	return 0;
}

/**
 * @brief Tell whether Caps Lock inverts the case of the character that a key types.
 *
 * @param layout Keyboard layout.
 * @param key Key, as found by password_layout_find().
 *
 * @retval true  The key types a letter, without AltGr: with Caps Lock on, the caller inverts
 *               Shift to type the character of the table.
 * @retval false Caps Lock does not change the character of the key, or no such layout.
 */
bool password_layout_caps_lock_inverts(enum password_layout layout, struct password_layout_key key)
{
	const struct password_layout_table *table = password_layout_table_get(layout);

	if ((table == NULL) || (key.usage == 0U) ||
	    ((key.modifiers & HID_KBD_MODIFIER_RIGHT_ALT) != 0U)) {
		return false;
	}

	if ((key.usage >= HID_KEY_A) && (key.usage <= HID_KEY_Z)) {
		return true;
	}

	for (size_t index = 0U; index < ARRAY_SIZE(table->other_letter_usages); index++) {
		if (key.usage == table->other_letter_usages[index]) {
			return true;
		}
	}

	return false;
}
