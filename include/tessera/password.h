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

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_PASSWORD_H_ */
