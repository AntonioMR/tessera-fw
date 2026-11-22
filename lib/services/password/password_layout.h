/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service, internal: keyboard layout tables and UTF-8 decoding.
 *
 * For every character that a layout accepts, its table gives the keys that type the character on
 * a host with that layout: one key, pressed alone, with Shift or with AltGr, or a dead key
 * followed by a second key. A key is a usage of the Keyboard/Keypad page (0x07) of the HID Usage
 * Tables, inside the range of a boot keyboard (0x00 to 0x65), with the modifiers pressed with it.
 *
 * Passwords are UTF-8 text. password_layout_decode_character() decodes one character and rejects
 * malformed text (RFC 3629): overlong forms, surrogates, code points above U+10FFFF, truncated
 * sequences.
 *
 * Spanish (Spain): the same keys on Windows (KBDSP), xkb ("es") and the Linux console ("es"):
 *
 * | Characters           | Keys                                                  |
 * |----------------------|-------------------------------------------------------|
 * | a-z, A-Z, 0-9, Space | Same keys as English (United States)                  |
 * | ! " · $ % & / ( ) =  | Shift + 1 to 0                                        |
 * | \| @ # ¬             | AltGr + 1, 2, 3, 6                                    |
 * | º ª \\               | Key left of 1: alone, with Shift, with AltGr          |
 * | ' ? ¡ ¿              | Two keys right of 0: alone and with Shift             |
 * | + * ]                | Top row, left of Enter: alone, with Shift, with AltGr |
 * | ñ Ñ                  | Key right of L: alone and with Shift                  |
 * | ç Ç }                | Home row, left of Enter (ISO): alone, Shift, AltGr    |
 * | < >                  | Key right of left Shift (ISO): alone and with Shift   |
 * | , ; . : - _          | Three keys left of right Shift: alone and with Shift  |
 * | [ {                  | AltGr + the dead keys                                 |
 * | Grave accent, ^      | Dead key right of P, alone or with Shift, then Space  |
 * | á é í ó ú Á É Í Ó Ú  | Dead key right of Ñ, then the vowel or Shift + vowel  |
 * | ü Ü                  | Shift + dead key right of Ñ, then U or Shift + U      |
 *
 * Characters that Spanish (Spain) leaves out:
 * - ~: AltGr + 4 is a dead key on Windows and types ~ at once on xkb and on the console. No
 *   sequence types ~ on the three.
 * - €: the console keymap has no €.
 * - ´ and ¨: their dead key followed by Space types ' and " on the console.
 * - [ ] { } on AltGr + 7 to 0: the console and xkb have them, Windows does not. The table uses
 *   the keys that the three share.
 *
 * English (United States): printable ASCII on the keys of a US keyboard, with Shift where needed.
 *
 * Caps Lock inverts the case of the letters that a key types without AltGr: a-z on both layouts,
 * and ñ and ç on Spanish (Spain). password_layout_caps_lock_inverts() tells which keys, so that
 * the caller inverts Shift on them while Caps Lock is on.
 */

#ifndef TESSERA_PASSWORD_LAYOUT_H_
#define TESSERA_PASSWORD_LAYOUT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/password.h>

/** Most keys that type one character: a dead key and the key that follows it. */
#define PASSWORD_LAYOUT_KEYS_MAX 2U

/** Largest UTF-8 encoding of one character, in bytes. */
#define PASSWORD_LAYOUT_CHARACTER_SIZE_MAX 4U

/** A key and the modifiers pressed with it. */
struct password_layout_key {
	/** HID modifier bits pressed with the key: none, Left Shift or Right Alt (AltGr). */
	uint8_t modifiers;
	/** HID usage of the key, Keyboard/Keypad page. 0 for no key. */
	uint8_t usage;
};

/** The keys that type one character, pressed and released in order. */
struct password_layout_character {
	/** Keys, in order. The usage of the second one is 0 when one key types the character. */
	struct password_layout_key keys[PASSWORD_LAYOUT_KEYS_MAX];
};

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
int password_layout_decode_character(const uint8_t *text, size_t length, uint32_t *code_point);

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
			 struct password_layout_character *character);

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
			  size_t *character_count);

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
bool password_layout_caps_lock_inverts(enum password_layout layout, struct password_layout_key key);

#endif /* TESSERA_PASSWORD_LAYOUT_H_ */
