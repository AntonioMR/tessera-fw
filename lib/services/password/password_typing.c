/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service: the keyboard reports that type a text.
 *
 * See password_typing.h.
 *
 * Reference: Device Class Definition for HID 1.11, appendix B.1 (boot keyboard input report).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/usb/class/hid.h>

#include <tessera/password.h>

#include "password_layout.h"
#include "password_typing.h"

/**
 * @brief Write a report that presses one key with its modifiers.
 *
 * @param[out] report Report, PASSWORD_TYPING_REPORT_SIZE bytes.
 * @param modifiers HID modifier bits.
 * @param usage HID usage of the key.
 */
static void password_typing_press(uint8_t *report, uint8_t modifiers, uint8_t usage)
{
	memset(report, 0, PASSWORD_TYPING_REPORT_SIZE);
	report[PASSWORD_TYPING_REPORT_MODIFIERS] = modifiers;
	report[PASSWORD_TYPING_REPORT_FIRST_KEY] = usage;
}

/**
 * @brief Load the keys of the next character of the text, or of Enter after the text.
 *
 * @param typing State of the typing.
 *
 * @retval 0        The keys are loaded.
 * @retval -ENODATA Nothing more to type.
 * @retval -EBADMSG The next character is malformed UTF-8 or not typed by the layout. The typing
 *                  ends: the next calls give -ENODATA.
 */
static int password_typing_load_next(struct password_typing *typing)
{
	if (typing->offset < typing->size) {
		uint32_t code_point = 0U;
		int size = password_layout_decode_character(
			&typing->text[typing->offset], typing->size - typing->offset, &code_point);

		if ((size < 0) ||
		    (password_layout_find(typing->layout, code_point, &typing->character) != 0)) {
			typing->offset = typing->size;
			typing->enter = false;
			typing->key_count = 0U;
			typing->next_key = 0U;
			return -EBADMSG;
		}

		typing->offset += (size_t)size;
		typing->key_count = (typing->character.keys[1].usage == 0U) ? 1U : 2U;
		typing->next_key = 0U;
		return 0;
	}

	if (typing->enter) {
		typing->enter = false;
		typing->character = (struct password_layout_character){
			.keys = {{HID_KBD_MODIFIER_NONE, HID_KEY_ENTER}},
		};
		typing->key_count = 1U;
		typing->next_key = 0U;
		return 0;
	}

	return -ENODATA;
}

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
			  const uint8_t *text, size_t size, bool enter)
{
	if ((typing == NULL) || ((size_t)layout >= PASSWORD_LAYOUT_COUNT) ||
	    ((text == NULL) && (size != 0U))) {
		return -EINVAL;
	}

	*typing = (struct password_typing){
		.text = text,
		.size = size,
		.layout = layout,
		.enter = enter,
	};
	return 0;
}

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
int password_typing_next(struct password_typing *typing, bool caps_lock, uint8_t *report)
{
	struct password_layout_key key;
	uint8_t modifiers;

	if ((typing == NULL) || (report == NULL)) {
		return -EINVAL;
	}

	if (typing->pressed) {
		memset(report, 0, PASSWORD_TYPING_REPORT_SIZE);
		typing->pressed = false;
		return 0;
	}

	if (typing->next_key >= typing->key_count) {
		int result = password_typing_load_next(typing);

		if (result != 0) {
			return result;
		}
	}

	key = typing->character.keys[typing->next_key];
	modifiers = key.modifiers;
	if (caps_lock && password_layout_caps_lock_inverts(typing->layout, key)) {
		modifiers ^= HID_KBD_MODIFIER_LEFT_SHIFT;
	}

	password_typing_press(report, modifiers, key.usage);
	typing->next_key++;
	typing->pressed = true;
	return 0;
}

/**
 * @brief Erase the state of a typing, which holds keys of the password.
 *
 * @param typing State of the typing.
 *
 * @internal
 * Volatile accesses: the compiler cannot drop the stores to a state that is not used again.
 * @endinternal
 */
void password_typing_erase(struct password_typing *typing)
{
	volatile uint8_t *byte = (volatile uint8_t *)typing;

	if (typing == NULL) {
		return;
	}

	for (size_t index = 0U; index < sizeof(*typing); index++) {
		byte[index] = 0U;
	}
}
