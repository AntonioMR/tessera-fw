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

#include <stdbool.h>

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

/** Group of the token commands: the first use of the OpenPGP card. */
#define USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN 103U

/** Group of the fault commands: the fault report and the diagnostics. */
#define USB_TRANSPORT_MANAGEMENT_GROUP_FAULT 104U

/** Group of the version commands: the version information of the firmware and the hardware. */
#define USB_TRANSPORT_MANAGEMENT_GROUP_VERSION 105U

/** Group of the parameter commands: the runtime parameters of the settings service. */
#define USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER 106U

/** Group of the security log commands: the events of the security event log. */
#define USB_TRANSPORT_MANAGEMENT_GROUP_SECURITY_LOG 107U

/** System group: enter the bootloader (write, empty map). */
#define USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_BOOTLOADER 0U

/**
 * System group: the image upload window. Write: empty map, asks the user to confirm the window
 * on a button; the response does not wait for the user. Read: response {"open": bool, "request":
 * uint}, the window and the status of the last request (enum
 * usb_transport_management_upload_window_status).
 */
#define USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW 1U

/**
 * System group: the access window of the management interface, which the commands that need an
 * access confirmed by the user wait for. Write: empty map, asks the user to confirm the window on
 * a button; the response does not wait for the user. Read: response {"open": bool, "request":
 * uint}, the window and the status of the last request (enum
 * usb_transport_management_access_window_status).
 */
#define USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW 2U

/** System group: close the access window. Write: empty map. */
#define USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW_CLOSE 3U

/**
 * System group: erase the user data and go back to the factory state. Write: empty map, asks the
 * user to confirm the erase on a button; the response does not wait for the user. Needs the access
 * window.
 */
#define USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE 4U

/**
 * System group: the erase of the user data. Read: response {"request": uint, "step": uint,
 * "failed": uint}: the status of the last request (enum
 * usb_transport_management_user_data_erase_request_status), the step in progress (enum
 * user_data_erase_step) and the failed parts, one bit per enum user_data_erase_part.
 *
 * After an erase without failures the step is USER_DATA_ERASE_STEP_COMPLETED for a short time, then
 * the device restarts. After one with failures the step goes back to USER_DATA_ERASE_STEP_NONE and
 * "failed" is not 0; USER_DATA_ERASE_PARTS_ALL means that nothing was erased, as in a unit that is
 * not paired with its secure element.
 */
#define USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE_STATUS 5U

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

/**
 * Token group: the state of the first use of the OpenPGP card. Read: response {"factory": bool,
 * "request": uint}, the factory state, without PINs, and the status of the last setup request
 * (enum token_setup_status).
 */
#define USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_STATE 0U

/**
 * Token group: set the first PINs of the card, after a confirmation of the user on a button.
 * Write: request {"pw1": text, "pw3": text, "rc": text}, "rc" optional; the response does not
 * wait for the user. A PIN of the wrong length comes back with its name: {"err": {...}, "pin":
 * "pw1"}.
 */
#define USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_SETUP 1U

/**
 * Fault group: the fault report. Read: response {"reset": uint, "boot": uint, "faulted": bool,
 * "unattributable": uint, "counters": [{"module": uint, "name": text, "faults": uint}, ...],
 * "report": {"kind": uint, "module": uint, "name": text, "reason": uint, "elapsed": uint, "pc":
 * uint, "lr": uint, "xpsr": uint, "uptime": uint, "version": text, "size": uint}}. "reset" holds
 * the RESET_* flags of the hwinfo API and "kind" an enum fault_kind. "report" is there when a
 * fault is recorded; in it "module" is left out for a fault that no module caused, and "name" for
 * a module that this image lacks, whose name is empty in "counters".
 */
#define USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT 0U

/**
 * Fault group: the stack uses, as last measured by the supervisor, a page at a time. Read: request
 * {"from": uint}, the position of the first stack, optional (from the first one); response
 * {"stacks": [{"module": uint, "name": text, "size": uint, "unused": uint, "low": bool}, ...],
 * "next": uint, "count": uint}, at most USB_TRANSPORT_MANAGEMENT_FAULT_STACKS_PAGE_COUNT stacks.
 * The client reads again from "next" while it is below "count", the number of stacks: 0 before the
 * boot is stable. The supervisor has the module 4294967295 and the name "supervisor".
 */
#define USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_STACKS 1U

/** Stacks in a page of the stacks command, at most. */
#define USB_TRANSPORT_MANAGEMENT_FAULT_STACKS_PAGE_COUNT 8U

/**
 * Version group: the version information. Read: response {"application": image map, "hardware":
 * uint, "bootloader": {"slot": uint, "valid": [bool, bool], "versions": [uint, uint], "image":
 * image map}}, where an image map is the version information of an image (struct version_info of
 * <tessera/version.h>): {"image": uint, "version": text, "counter": uint, "date": uint, "commit":
 * uint, "branch": text, "flags": uint, "keys": uint, "hardware": uint}. "hardware" in the response
 * map is the revision of the straps of the board, left out before they are read. "bootloader" is
 * left out in an image without bootloader slots (native_sim): "slot" is the slot that runs, 0 (S0)
 * or 1 (S1), 255 when none does, "valid" and "versions" are those of S0 and S1, and "image" is
 * left out when the bootloader that runs has no version information.
 */
#define USB_TRANSPORT_MANAGEMENT_VERSION_COMMAND_VERSION 0U

/**
 * Parameter group: the runtime parameters. Read: response {"parameters": [{"name": text, "value":
 * uint, "default": uint, "minimum": uint, "maximum": uint, "stored": bool}, ...]}, one map per
 * parameter, in the order of enum settings_service_parameter: a new parameter comes last.
 * "stored" tells a value set on the badge, which overrides the default.
 */
#define USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_PARAMETERS 0U

/**
 * Parameter group: set a parameter. Write: request {"name": text, "value": uint}. A value out of
 * range comes back with the range: {"err": {...}, "minimum": uint, "maximum": uint}.
 */
#define USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET 1U

/**
 * Parameter group: give a parameter its default back, or every parameter without "name". Write:
 * request {"name": text}, or an empty map.
 */
#define USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET 2U

/**
 * Security log group: the events, a page at a time. Read: request {"from": uint}, the first
 * sequence number, optional (from the oldest event kept); response {"events": [[sequence, boot,
 * uptime, time, type, detail, count, value, value2], ...], "next": uint, "latest": uint, "healthy":
 * bool}, at most SECURITY_LOG_PAGE_EVENTS events by sequence number. The client reads again from
 * "next" while it is not above "latest". Needs the access window.
 */
#define USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_COMMAND_EVENTS 0U

/** Errors of the system group. */
enum usb_transport_management_system_error {
	/** No error. */
	USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_OK = 0,
	/**
	 * The request could not be handed to the application, or the state of the application
	 * could not be read.
	 */
	USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_UNKNOWN = 1,
	/** Another request waits for a confirmation of the user: try again later. */
	USB_TRANSPORT_MANAGEMENT_SYSTEM_ERROR_BUSY = 2,
};

/** Status of the last upload window request, in the read response of the upload window command. */
enum usb_transport_management_upload_window_status {
	/** No request since the start-up. */
	USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_NONE = 0,
	/** The request waits for the user. */
	USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING = 1,
	/** The user confirmed it: the window opened. */
	USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_CONFIRMED = 2,
	/** The user rejected it. */
	USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_REJECTED = 3,
	/** The user did not answer within the confirmation timeout of the application. */
	USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_TIMED_OUT = 4,
	/**
	 * Cancelled: the application left Run or changed power source, or the USB device left the
	 * configured state.
	 */
	USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_CANCELLED = 5,
	/**
	 * Not started: a request of another service, announced at the same time, was already
	 * waiting for the user.
	 */
	USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_BUSY = 6,
};

/** Status of the last access window request, in the read response of the access window command. */
enum usb_transport_management_access_window_status {
	/** No request since the start-up. */
	USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_NONE = 0,
	/** The request waits for the user. */
	USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING = 1,
	/** The user confirmed it: the window opened. */
	USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_CONFIRMED = 2,
	/** The user rejected it. */
	USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_REJECTED = 3,
	/** The user did not answer within the confirmation timeout of the application. */
	USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_TIMED_OUT = 4,
	/**
	 * Cancelled: the application left Run or changed power source, or the USB device left the
	 * configured state.
	 */
	USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_CANCELLED = 5,
	/**
	 * Not started: a request of another service, announced at the same time, was already
	 * waiting for the user.
	 */
	USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_BUSY = 6,
};

/** Status of the last erase request, in the response of the user data erase status command. */
enum usb_transport_management_user_data_erase_request_status {
	/** No request since the start-up. */
	USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_NONE = 0,
	/** The request waits for the user. */
	USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_PENDING = 1,
	/** The user confirmed it: the erase starts. */
	USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_CONFIRMED = 2,
	/** The user rejected it. */
	USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_REJECTED = 3,
	/** The user did not answer within the confirmation timeout of the application. */
	USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_TIMED_OUT = 4,
	/**
	 * Cancelled: the application left Run or changed power source, or the USB device left the
	 * configured state.
	 */
	USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_CANCELLED = 5,
	/**
	 * Not started: a request of another service, announced at the same time, was already
	 * waiting for the user.
	 */
	USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_BUSY = 6,
};

/** Errors of the security log group. */
enum usb_transport_management_security_log_error {
	/** No error. */
	USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_OK = 0,
	/** An error that no other code describes. */
	USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_UNKNOWN = 1,
	/** The security event log is busy, or did not answer in time: try again. */
	USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_BUSY = 2,
	/** The security event log is not running. */
	USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_ERROR_UNAVAILABLE = 3,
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

/** Errors of the token group. */
enum usb_transport_management_token_error {
	/** No error. */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_OK = 0,
	/** An error that no other code describes. */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_UNKNOWN = 1,
	/** A confirmation of the user is pending, or the token did not answer in time: try again.
	 */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_BUSY = 2,
	/** The token or the crypto service is not running. */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_UNAVAILABLE = 3,
	/** The unit is not paired with its secure element, or the secure element is not configured.
	 */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_NOT_PAIRED = 4,
	/** The secure element does not answer, or its response is corrupted. */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_SECURE_ELEMENT = 5,
	/** The card is not in its factory state: its PINs change with the OpenPGP commands. */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_NOT_FACTORY = 6,
	/** The PIN named in "pin" is shorter or longer than its limits. */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_INVALID_PIN = 7,
	/** The OpenPGP area holds data of another format or a damaged record. */
	USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_INVALID_AREA = 8,
};

/** Errors of the parameter group. */
enum usb_transport_management_parameter_error {
	/** Success. */
	USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_OK = 0,
	/** Another error. */
	USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_UNKNOWN = 1,
	/** No parameter has this name. */
	USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_NO_SUCH_PARAMETER = 2,
	/** The value is outside the range of the parameter. */
	USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_OUT_OF_RANGE = 3,
	/** The settings service did not answer in time; the change may still apply. */
	USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_BUSY = 4,
	/** The settings service does not run. */
	USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_UNAVAILABLE = 5,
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

/**
 * @brief Hand a request to the application at once, from the queue of the USB transport.
 *
 * For the requests that do not reboot: no response has to leave first. Independent of the
 * delayed request of usb_transport_management_request().
 *
 * @param request Request for the application.
 *
 * @retval 0       The request is scheduled.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_request_now(enum management_request request);

/**
 * @brief Tell whether a request of the USB transport waits for a confirmation of the user: the
 * upload window, the access window or the erase of the user data.
 *
 * @retval true  One waits.
 * @retval false None waits.
 */
bool usb_transport_management_confirmation_pending(void);

/**
 * @brief Upload window command (write): ask the user to confirm the upload window.
 *
 * Runs on the work queue of MCUmgr. The request is announced on usb_transport_state_channel from
 * the queue of the USB transport.
 *
 * @retval 0       The request is announced.
 * @retval -EBUSY  A confirmation is pending: this request, or one of another requester.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_upload_window_request(void);

/**
 * @brief Status of the last upload window request.
 *
 * @return Status.
 */
enum usb_transport_management_upload_window_status
usb_transport_management_upload_window_status(void);

/**
 * @brief Handle an event of the application on the queue of the USB transport: the outcome of
 * the upload window request ends it.
 *
 * @param message Event of application_event_channel.
 */
void usb_transport_management_on_application_event(const struct application_event_message *message);

/**
 * @brief Handle the end of the configured state of the USB device, on the queue of the USB
 * transport: a pending upload window request is cancelled.
 */
void usb_transport_management_on_unconfigured(void);

/**
 * @brief Access window command (write): ask the user to confirm the access window.
 *
 * Runs on the work queue of MCUmgr. The request is announced on usb_transport_state_channel from
 * the queue of the USB transport.
 *
 * @retval 0       The request is announced.
 * @retval -EBUSY  A confirmation is pending: this request, or one of another requester.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_access_window_request(void);

/**
 * @brief Status of the last access window request.
 *
 * @return Status.
 */
enum usb_transport_management_access_window_status
usb_transport_management_access_window_status(void);

/**
 * @brief Handle an event of the application on the queue of the USB transport: the outcome of
 * the access window request ends it.
 *
 * @param message Event of application_event_channel.
 */
void usb_transport_management_access_on_application_event(
	const struct application_event_message *message);

/**
 * @brief Handle the end of the configured state of the USB device, on the queue of the USB
 * transport: a pending access window request is cancelled.
 */
void usb_transport_management_access_on_unconfigured(void);

/**
 * @brief User data erase command (write): ask the user to confirm the erase of the user data.
 *
 * Runs on the work queue of MCUmgr. The request is announced on usb_transport_state_channel from
 * the queue of the USB transport.
 *
 * @retval 0       The request is announced.
 * @retval -EBUSY  A confirmation is pending: this request, or one of another requester.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_user_data_erase_request(void);

/**
 * @brief Status of the last request to erase the user data.
 *
 * @return Status.
 */
enum usb_transport_management_user_data_erase_request_status
usb_transport_management_user_data_erase_request_status(void);

/**
 * @brief Handle an event of the application on the queue of the USB transport: the outcome of
 * the erase request ends it.
 *
 * @param message Event of application_event_channel.
 */
void usb_transport_management_user_data_erase_on_application_event(
	const struct application_event_message *message);

/**
 * @brief Handle the end of the configured state of the USB device, on the queue of the USB
 * transport: a pending erase request is cancelled.
 */
void usb_transport_management_user_data_erase_on_unconfigured(void);

/**
 * @brief Announce a request that waits for a confirmation of the user on
 * usb_transport_state_channel. Runs on the queue of the USB transport only.
 *
 * @param request Request, APPLICATION_CONFIRMATION_REQUEST_NONE to withdraw it.
 */
void usb_transport_module_announce_request(enum application_confirmation_request request);

#endif /* TESSERA_USB_TRANSPORT_MANAGEMENT_H_ */
