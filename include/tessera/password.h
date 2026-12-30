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
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/user_data_erase.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup password Password keyboard service
 * @ingroup services_layer
 * @brief Stored passwords, typed as the reports of a USB HID boot keyboard.
 *
 * A USB keyboard sends the position of each key, not the character printed on it: the host turns
 * positions into characters with its own keyboard layout. The service therefore types each
 * password for the layout of the host it is meant for, chosen among the layouts of
 * enum password_layout, and accepts only the characters that this layout types with the same keys
 * on Windows, on Linux desktops (xkb) and on the Linux console, where a disk encryption passphrase
 * is typed early in the boot.
 *
 * The service has PASSWORD_SLOT_COUNT password slots, two for each user button. A slot holds a
 * password of at most PASSWORD_CHARACTERS_MAX characters, which is never read back, and the
 * settings written with it (struct password_slot_settings): the keyboard layout of the host, the
 * number of characters left out at its end, and whether Enter follows it. Changing a setting
 * means writing the password again. The badge types the complete password, followed by Enter if
 * set, only while the trusted phone is connected over BLE. Otherwise it types the password without
 * its last characters, which the user types by hand, and never Enter. A slot that leaves out no
 * character is typed only while the trusted phone is connected.
 *
 * The passwords are kept in a data zone of the secure element, through the crypto service: the
 * unit must be paired with its secure element. The service publishes on password_state_channel
 * whether it can read the slots, which ones hold a password and which ones a gesture would type.
 *
 * Typing: the service owns the USB HID boot keyboard of the badge. On an accepted password
 * gesture of application_event_channel, it reads the header of the slot and the bytes it types,
 * never the characters left out, and sends one keyboard report per key press and release. Each
 * report waits for the previous one, sent at the polling rate of the host, and for a pause of
 * CONFIG_TESSERA_PASSWORD_REPORT_PAUSE_MS. The typing stops when the host releases the keyboard,
 * when the application leaves Run on USB power or ends its typing user mode, or when a report is
 * not sent within CONFIG_TESSERA_PASSWORD_REPORT_TIMEOUT_MS (a suspended bus); a report then
 * releases every key.
 * Each gesture ends with one message on password_event_channel.
 *
 * Calls: the functions below run on the queue of the service. They queue the request and wait
 * for its end, bounded by a timeout. One request runs at a time. A password given to the service
 * is copied, and the copy is erased when the request ends.
 *
 * Errors common to the functions below:
 * - -ENODEV: the service is not running.
 * - -EAGAIN: the request did not end within the timeout. A request still waiting for another
 *   one is cancelled. A request already queued still runs to its end.
 * - -EPERM: the secure element refuses the access: the unit is not paired with it.
 * - -ESHUTDOWN: the crypto service is stopped: the application is in the Error state, or stops,
 *   reboots or enters System OFF. Also a write while the user data are being erased.
 * - -EIO: the secure element does not answer, or its response is corrupted.
 * - -EBADMSG: the password area holds data of another format, or a record that is not valid.
 *   password_clear_all() formats the area again.
 * @{
 */

/**
 * Keyboard layout of a host. The values are stored with the passwords: never renumber them.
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

/** Keyboard layout of a password written without one: the value 0 of the settings. */
#define PASSWORD_LAYOUT_DEFAULT PASSWORD_LAYOUT_SPANISH_SPAIN

/** Number of password slots: two per user button. */
#define PASSWORD_SLOT_COUNT 4U

/** Most characters of a password. */
#define PASSWORD_CHARACTERS_MAX 64U

/**
 * Largest password in bytes: PASSWORD_CHARACTERS_MAX characters of the layouts, each of at most
 * two bytes in UTF-8.
 */
#define PASSWORD_SIZE_MAX 128U

/** Settings of a password slot, written with its password. */
struct password_slot_settings {
	/** Keyboard layout of the host the password is typed on. */
	enum password_layout layout;
	/**
	 * Characters left out at the end of the password while the trusted phone is not
	 * connected, for the user to type by hand. Less than the number of characters of the
	 * password. 0: the password is typed only while the trusted phone is connected.
	 */
	uint8_t omitted_count;
	/** Press Enter after the complete password. Never after a password typed in part. */
	bool enter;
};

/** Status of a password slot, without its password. */
struct password_slot_status {
	/** The slot holds a password. */
	bool stored;
	/** Settings written with the password. All 0 when the slot holds none. */
	struct password_slot_settings settings;
};

/** Message of password_state_channel. */
struct password_state_message {
	/**
	 * false after a fault: the secure element does not answer, or the password area is not
	 * valid. The next successful access sets it again. The application shows the fault with
	 * APPLICATION_ERROR_CODE_PASSWORD.
	 */
	bool healthy;
	/**
	 * The service read the slots at its last access to the secure element. false before the
	 * first access, on a unit that is not paired, or after a failed access.
	 */
	bool available;
	/** The host configured the keyboard interface: the service can type. */
	bool keyboard_ready;
	/** A password is being typed. */
	bool typing;
	/** Bit n set: slot n holds a password. 0 when the slots are not available. */
	uint8_t stored_slots;
	/**
	 * Bit n set: a password gesture would type slot n. The slot holds a password that leaves
	 * out characters, or the trusted phone is connected. 0 when the slots are not available.
	 */
	uint8_t typable_slots;
	/**
	 * In the services step of the erase of the user data: whether the passwords are erased.
	 * USER_DATA_ERASE_RESULT_NONE before the end, and outside that step.
	 */
	enum user_data_erase_result erase_result;
};

/** Outcome of a password gesture. */
enum password_event_type {
	/** The password, or its part typed without the trusted phone, was typed. */
	PASSWORD_EVENT_TYPE_TYPED,
	/** Nothing was typed, or the typing stopped before its end: see the result. */
	PASSWORD_EVENT_TYPE_NOT_TYPED,
};

/** Message of password_event_channel. */
struct password_event_message {
	/** Outcome. */
	enum password_event_type type;
	/** Slot of the gesture. */
	uint8_t slot;
	/**
	 * 0 when typed. Otherwise:
	 * - -EBUSY: another password is being typed, or a report of the previous typing has not
	 *   left yet.
	 * - -EINVAL: no such slot.
	 * - -ENOTCONN: the host has not configured the keyboard interface.
	 * - -ENOENT: the slot holds no password.
	 * - -EACCES: the slot leaves out no character, and the trusted phone is not connected.
	 * - -ECANCELED: the application is not in Run on USB power, it left it, or the host
	 *   released the keyboard.
	 * - -ETIMEDOUT: a report was not sent in time.
	 * - Errors common to the functions of the service, from the secure element.
	 */
	int32_t result;
};

/** State of the password keyboard service. Published by the password keyboard service only. */
ZBUS_CHAN_DECLARE(password_state_channel);

/** Outcomes of the password gestures. Published by the password keyboard service only. */
ZBUS_CHAN_DECLARE(password_event_channel);

/**
 * @brief Write a password and its settings to a slot.
 *
 * The password is checked first, without access to the secure element. The record of the slot is
 * then written in one atomic write: the slot holds the new password or the previous one.
 *
 * @param slot Slot, 0 to PASSWORD_SLOT_COUNT - 1.
 * @param password Password in UTF-8.
 * @param size Size of the password in bytes.
 * @param settings Settings of the slot.
 * @param[out] error_position On -EILSEQ or -ENOTSUP, the position of the character that fails,
 *                            from 0. May be NULL.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0         The slot holds the password.
 * @retval -EINVAL   No such slot, no password, or no such layout in the settings.
 * @retval -ENODATA  An empty password.
 * @retval -EMSGSIZE More than PASSWORD_CHARACTERS_MAX characters, or more than
 *                   PASSWORD_SIZE_MAX bytes.
 * @retval -EILSEQ   The password is not well-formed UTF-8.
 * @retval -ENOTSUP  The layout of the settings does not type a character of the password.
 * @retval -ERANGE   The settings leave out as many characters as the password has, or more.
 * @retval <0        See the common errors.
 */
int password_write(uint8_t slot, const uint8_t *password, size_t size,
		   struct password_slot_settings settings, size_t *error_position,
		   k_timeout_t timeout);

/**
 * @brief Erase the password of a slot.
 *
 * @param slot Slot, 0 to PASSWORD_SLOT_COUNT - 1.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       The slot holds no password, also if it held none.
 * @retval -EINVAL No such slot.
 * @retval <0      See the common errors.
 */
int password_clear(uint8_t slot, k_timeout_t timeout);

/**
 * @brief Erase every password and format the password area, in one atomic write.
 *
 * Also writes over an area that holds data of another format.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0  No slot holds a password.
 * @retval <0 See the common errors. -EBADMSG does not occur.
 */
int password_clear_all(k_timeout_t timeout);

/**
 * @brief List the slots: which ones hold a password, and their settings. Never the passwords.
 *
 * @param[out] statuses Status of each slot, PASSWORD_SLOT_COUNT entries.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -EINVAL No output.
 * @retval <0      See the common errors.
 */
int password_list(struct password_slot_status *statuses, k_timeout_t timeout);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_PASSWORD_H_ */
