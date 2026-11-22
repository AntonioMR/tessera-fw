/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service, internal: the keyboard reports that type a text.
 *
 * A pure sequencer: it starts no timer and sends nothing. Each call gives the next input report of
 * a boot keyboard, for the caller to send once the previous one is sent:
 *
 * | Byte | Content                                                                    |
 * |------|----------------------------------------------------------------------------|
 * | 0    | Modifier keys: Left Shift (bit 1), Right Alt, AltGr on most layouts (bit 6) |
 * | 1    | Reserved, 0                                                                |
 * | 2    | HID usage of the pressed key, 0 in a report that releases every key        |
 * | 3-7  | Other pressed keys: always 0, the sequencer presses one key at a time      |
 *
 * Each key of a character is pressed in one report, with its modifiers, and released in the next
 * one, which holds no key: a dead key and its second key are two presses. Enter, when set, follows
 * the last character. With Caps Lock on at the host, the sequencer inverts Shift on the keys whose
 * letter Caps Lock inverts (password_layout_caps_lock_inverts()), so that the host receives the
 * characters of the text. The caller reads the Caps Lock LED that the host sets before each report.
 *
 * The state holds the keys of the character being typed, which come from the password: the caller
 * erases it with password_typing_erase() when the typing ends.
 */

#ifndef TESSERA_PASSWORD_TYPING_H_
#define TESSERA_PASSWORD_TYPING_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/password.h>

#include "password_layout.h"

/** Size of an input report of a boot keyboard. */
#define PASSWORD_TYPING_REPORT_SIZE 8U

/** Offset of the modifier keys in a report. */
#define PASSWORD_TYPING_REPORT_MODIFIERS 0U

/** Offset of the first key usage in a report. */
#define PASSWORD_TYPING_REPORT_FIRST_KEY 2U

/** Typing of a text, between two reports. */
struct password_typing {
	/** Text, well-formed UTF-8 that the layout types. */
	const uint8_t *text;
	/** Size of the text in bytes. */
	size_t size;
	/** Offset of the next character of the text. */
	size_t offset;
	/** Keyboard layout of the host. */
	enum password_layout layout;
	/** Enter is still to type after the text. */
	bool enter;
	/** Keys of the character being typed. */
	struct password_layout_character character;
	/** Number of keys of the character, 0 before the first character and after Enter. */
	uint8_t key_count;
	/** Next key of the character to press. */
	uint8_t next_key;
	/** The last report pressed a key: the next one releases it. */
	bool pressed;
};

/**
 * @brief Start the typing of a text.
 *
 * @param[out] typing State of the typing.
 * @param layout Keyboard layout of the host.
 * @param text Text, well-formed UTF-8 that the layout types. May be NULL if size is 0.
 * @param size Size of the text in bytes.
 * @param enter Press Enter after the text.
 *
 * @retval 0       Success.
 * @retval -EINVAL No state, no such layout, or no text with a size other than 0.
 */
int password_typing_start(struct password_typing *typing, enum password_layout layout,
			  const uint8_t *text, size_t size, bool enter);

/**
 * @brief Give the next report.
 *
 * @param typing State of the typing.
 * @param caps_lock Caps Lock is on at the host.
 * @param[out] report Report, PASSWORD_TYPING_REPORT_SIZE bytes.
 *
 * @retval 0        A report to send.
 * @retval -ENODATA Nothing more to type: the last report released every key. The report is not
 *                  written.
 * @retval -EBADMSG The next character is malformed UTF-8 or not typed by the layout: the text was
 *                  not checked. The last report released every key, and the report is not written.
 * @retval -EINVAL  No state or no report.
 */
int password_typing_next(struct password_typing *typing, bool caps_lock, uint8_t *report);

/**
 * @brief Erase the state of a typing, which holds keys of the password.
 *
 * @param typing State of the typing.
 */
void password_typing_erase(struct password_typing *typing);

#endif /* TESSERA_PASSWORD_TYPING_H_ */
