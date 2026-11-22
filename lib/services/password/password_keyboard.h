/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service, internal: the keyboard interface that the service types on.
 *
 * The module calls these functions and receives the callbacks below. The image implements them
 * with the USB HID boot keyboard of the devicetree (password_keyboard.c); the integration tests
 * of the service implement them with a fake keyboard.
 */

#ifndef TESSERA_PASSWORD_KEYBOARD_H_
#define TESSERA_PASSWORD_KEYBOARD_H_

#include <stdbool.h>
#include <stdint.h>

/**
 * Callbacks of the keyboard. They may run in the context of the USB device stack: they record what
 * happened and queue work, nothing more.
 */
struct password_keyboard_callbacks {
	/**
	 * The host configured the keyboard interface (true), or the interface is no longer part of
	 * an active configuration (false): reset, detach or a new configuration.
	 */
	void (*ready)(bool ready);
	/**
	 * A report given to password_keyboard_send() left the device, or its transfer was
	 * cancelled. Called once for each report that password_keyboard_send() accepted.
	 */
	void (*report_done)(void);
	/** The host set the keyboard LEDs: HID_KBD_LED_* bits, Caps Lock among them. */
	void (*leds)(uint8_t leds);
};

/**
 * @brief Register the keyboard with the USB device stack.
 *
 * Called by the init function of the module, before the USB transport initialises the USB device.
 *
 * @param callbacks Callbacks, kept by the keyboard.
 *
 * @retval 0       Success.
 * @retval -ENODEV The keyboard device is not ready.
 * @retval <0      Other error of the USB device stack.
 */
int password_keyboard_register(const struct password_keyboard_callbacks *callbacks);

/**
 * @brief Send an input report of a boot keyboard.
 *
 * The keyboard keeps a reference to the report: it must stay valid and unchanged until the
 * report_done callback.
 *
 * @param report Report, PASSWORD_TYPING_REPORT_SIZE bytes, aligned on a pointer.
 *
 * @retval 0       The report is queued: report_done follows.
 * @retval -EACCES The interface is not configured.
 * @retval <0      Other error: the report is not queued and report_done does not follow.
 */
int password_keyboard_send(const uint8_t *report);

#endif /* TESSERA_PASSWORD_KEYBOARD_H_ */
