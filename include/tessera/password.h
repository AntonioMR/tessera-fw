/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service: public interface.
 */

#ifndef TESSERA_PASSWORD_H_
#define TESSERA_PASSWORD_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup password Password keyboard service
 * @ingroup services_layer
 * @brief Stored passwords, typed as the reports of a USB HID boot keyboard.
 *
 * A USB keyboard sends the position of each key, not the character printed on it: the host turns
 * positions into characters with its own keyboard layout. The service therefore types a password
 * for the layout of the host, chosen among the layouts of enum password_layout, and accepts only
 * the characters that this layout types with the same keys on Windows, on Linux desktops (xkb)
 * and on the Linux console, where a disk encryption passphrase is typed early in the boot.
 *
 * Each user button has a password slot. A slot holds a password of at most
 * PASSWORD_CHARACTERS_MAX characters, which is never read back, and the settings written with it
 * (struct password_slot_settings): the number of characters left out at its end, and whether
 * Enter follows it. The badge types the complete password, followed by Enter if set, only while
 * the trusted phone is connected over BLE. Otherwise it types the password without its last
 * characters, which the user types by hand, and never Enter. A slot that leaves out no
 * character is typed only while the trusted phone is connected.
 * @{
 */

/**
 * Keyboard layout of the host. The values are stored with the passwords: never renumber them.
 */
enum password_layout {
	/**
	 * Spanish (Spain), the default. Characters: printable ASCII except ~, and
	 * ñ Ñ ç Ç º ª ¡ ¿ · ¬ á é í ó ú Á É Í Ó Ú ü Ü.
	 */
	PASSWORD_LAYOUT_SPANISH_SPAIN = 0,
	/** English (United States). Characters: printable ASCII. */
	PASSWORD_LAYOUT_ENGLISH_UNITED_STATES = 1,
	/** Number of layouts. */
	PASSWORD_LAYOUT_COUNT,
};

/** Keyboard layout used until the user chooses one. */
#define PASSWORD_LAYOUT_DEFAULT PASSWORD_LAYOUT_SPANISH_SPAIN

/** Number of password slots: one per user button. */
#define PASSWORD_SLOT_COUNT 2U

/** Most characters of a password. */
#define PASSWORD_CHARACTERS_MAX 64U

/** Settings of a password slot, written with its password. */
struct password_slot_settings {
	/**
	 * Characters left out at the end of the password while the trusted phone is not
	 * connected, for the user to type by hand. Less than the number of characters of the
	 * password. 0: the password is typed only while the trusted phone is connected.
	 */
	uint8_t omitted_count;
	/** Press Enter after the complete password. Never after a password typed in part. */
	bool enter;
};

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_PASSWORD_H_ */
