/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport, module-internal: commands of the management interface.
 *
 * The management interface speaks the Simple Management Protocol (SMP) of MCUmgr, the protocol of
 * the serial recovery of the bootloader. A request names a command group and a command, with a
 * read or write operation, and carries a CBOR map. The badge adds its own groups, from
 * USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM on, to the OS group of MCUmgr. A group error comes back as
 * the response map {"err": {"group": group, "rc": error of the group}}.
 */

#ifndef TESSERA_USB_TRANSPORT_MANAGEMENT_H_
#define TESSERA_USB_TRANSPORT_MANAGEMENT_H_

#include <tessera/usb_transport.h>

/**
 * Group of the system commands of the badge. The user groups of MCUmgr start at 64; 64 and 65 are
 * in use elsewhere (an SMP client extension and an nRF Connect SDK group), so the badge starts at
 * 100.
 */
#define USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM 100U

/** Group of the vCard commands. */
#define USB_TRANSPORT_MANAGEMENT_GROUP_VCARD 101U

/** Group of the password commands. */
#define USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD 102U

/** System group: enter the bootloader (write, empty map). */
#define USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_BOOTLOADER 0U

/**
 * vCard group: the vCard of the NFC tag. Read: response {"vcard": bytes}. Write: request
 * {"vcard": bytes}, empty bytes to erase it.
 */
#define USB_TRANSPORT_MANAGEMENT_VCARD_COMMAND_VCARD 0U

/**
 * Password group: the slots, never their passwords. Read: response {"slots": [{"stored": bool,
 * "layout": uint, "omitted": uint, "enter": bool}, ...]}, one map per slot, in order.
 */
#define USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_SLOTS 0U

/**
 * Password group: write the password of a slot. Write: request {"slot": uint, "password": text,
 * "layout": uint, "omitted": uint, "enter": bool}, "enter" optional (false). A character
 * refused comes back with its position: {"err": {...}, "position": uint}.
 */
#define USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_PASSWORD 1U

/** Password group: erase the password of a slot. Write: request {"slot": uint}. */
#define USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR 2U

/** Password group: erase every password and format the password area. Write: empty map. */
#define USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR_ALL 3U

/** Errors of the system group. */
enum usb_transport_management_system_error {
	/** No error. */
	USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_OK = 0,
	/** The request could not be handed to the application. */
	USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_UNKNOWN = 1,
};

/** Errors of the vCard group. */
enum usb_transport_management_vcard_error {
	/** No error. */
	USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_OK = 0,
	/** An error that no other code describes. */
	USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNKNOWN = 1,
	/** The vCard is longer than the tag holds (NFC_VCARD_SIZE_MAX). */
	USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TOO_LARGE = 2,
	/** The NFC content service is busy, or did not answer in time: try again. */
	USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_BUSY = 3,
	/** The NFC content service is not running, or is quiesced for a reboot. */
	USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNAVAILABLE = 4,
	/** The tag refused the operation, or its content does not read back as written. */
	USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TAG = 5,
	/** The tag holds no NDEF content, as a factory-new tag. */
	USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_NO_CONTENT = 6,
	/** The tag holds content that the badge did not write. */
	USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_FOREIGN_CONTENT = 7,
};

/** Errors of the password group. */
enum usb_transport_management_password_error {
	/** No error. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_OK = 0,
	/** An error that no other code describes. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_UNKNOWN = 1,
	/** No such slot. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_SLOT = 2,
	/** No such keyboard layout. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_LAYOUT = 3,
	/** An empty password. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_EMPTY = 4,
	/** More than PASSWORD_CHARACTERS_MAX characters, or more than PASSWORD_SIZE_MAX bytes. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_LONG = 5,
	/** Not well-formed UTF-8, from the character at "position". */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_UTF8 = 6,
	/** The layout does not type the character at "position". */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_CHARACTER_NOT_TYPED = 7,
	/** As many characters left out as the password has, or more. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_MANY_OMITTED = 8,
	/** The password keyboard service is busy, or did not answer in time: try again. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_BUSY = 9,
	/** The password keyboard or crypto service is not running, or stops. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_UNAVAILABLE = 10,
	/** The unit is not paired with its secure element. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_PAIRED = 11,
	/** The secure element does not answer, or its response is corrupted. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_SECURE_ELEMENT = 12,
	/** The password area holds data of another format or a damaged record: clear all. */
	USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_AREA = 13,
};

/**
 * @brief Hand a request to the application, after the response to the command has left.
 *
 * The request is published on management_request_channel from the queue of the USB transport,
 * CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS after the call. A second request
 * before then replaces the first one and restarts the delay.
 *
 * @param request Request for the application.
 *
 * @retval 0       The request is scheduled.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_request(enum management_request request);

#endif /* TESSERA_USB_TRANSPORT_MANAGEMENT_H_ */
