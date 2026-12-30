/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: public interface.
 */

#ifndef TESSERA_APPLICATION_H_
#define TESSERA_APPLICATION_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/zbus/zbus.h>

#include <tessera/user_data_erase.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup application Application
 * @ingroup application_layer
 * @brief System lifecycle and user actions.
 *
 * The application module starts the other modules, runs the system lifecycle state machine and
 * turns the button gestures into actions. It broadcasts the lifecycle state and the user modes to
 * the services on application_state_channel, and the outcomes of the button gestures and of the
 * user confirmations on application_event_channel. It owns the image upload window.
 *
 * The application does not send commands to the services. Each service observes these channels
 * and implements its own reaction to each state and event. In Init, a service with a self-test
 * runs it when the image is in test mode and reports the result in its state: the application
 * confirms the image only if every self-test passes, as with the quiesce of the transient states.
 * The erase of the user data works the same way, by steps (<tessera/user_data_erase.h>).
 * @{
 */

/** Lifecycle state of the application. */
enum application_lifecycle_state {
	/** Modules being initialised and self-test running. */
	APPLICATION_LIFECYCLE_STATE_INIT,
	/** Normal operation. The Run substate gives the power source. */
	APPLICATION_LIFECYCLE_STATE_RUN,
	/** Unrecoverable functional fault. Left only by a manual reset or a bootloader request. */
	APPLICATION_LIFECYCLE_STATE_ERROR,
	/** Transient: the image in test mode failed its self-test and the device reboots. */
	APPLICATION_LIFECYCLE_STATE_REVERT,
	/** Transient: quiescing before a reboot into the application. */
	APPLICATION_LIFECYCLE_STATE_REBOOT,
	/** Transient: quiescing before the reboot into the bootloader. */
	APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
	/** Transient: quiescing before System OFF. */
	APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
	/** The user data are being erased, by the steps of enum user_data_erase_step. */
	APPLICATION_LIFECYCLE_STATE_ERASE,
};

/** Substate of the Run state. */
enum application_run_substate {
	/** Not in Run. */
	APPLICATION_RUN_SUBSTATE_NONE,
	/** Powered from USB: USB interfaces enabled, token available. */
	APPLICATION_RUN_SUBSTATE_USB_POWERED,
	/** Powered from the battery: USB disabled, secure element off, deep sleep allowed. */
	APPLICATION_RUN_SUBSTATE_BATTERY,
};

/** Code of the highest-priority faulty module, shown by the LED-2 error pattern. */
enum application_error_code {
	/** No fault. */
	APPLICATION_ERROR_CODE_NONE = 0,
	/** Crypto service or STSAFE-A120. */
	APPLICATION_ERROR_CODE_CRYPTO = 1,
	/** Token service. */
	APPLICATION_ERROR_CODE_TOKEN = 2,
	/** Fault not attributable to a module. */
	APPLICATION_ERROR_CODE_UNATTRIBUTABLE = 3,
	/** BLE transport. */
	APPLICATION_ERROR_CODE_BLE = 4,
	/** NFC content service. */
	APPLICATION_ERROR_CODE_NFC = 5,
	/** Input service. */
	APPLICATION_ERROR_CODE_INPUT = 6,
	/**
	 * Password keyboard service: the password area of the secure element does not answer or
	 * is not valid. The secure element stays in use for the other services.
	 */
	APPLICATION_ERROR_CODE_PASSWORD = 7,
	/**
	 * Security key service: the secure element or the cryptography fails for a credential.
	 * The secure element stays in use for the other services.
	 */
	APPLICATION_ERROR_CODE_SECURITY_KEY = 8,
	/**
	 * Settings service: the settings storage cannot keep the runtime parameters, which have
	 * their defaults or the values set since the start-up.
	 */
	APPLICATION_ERROR_CODE_SETTINGS = 9,
};

/**
 * Service that asks for a confirmation of the user on a button.
 *
 * A requester announces in its own state channel the request that waits for a confirmation, and
 * reads the outcome on application_event_channel. It withdraws the request by announcing
 * APPLICATION_CONFIRMATION_REQUEST_NONE, which it also does after each outcome, busy included.
 */
enum application_confirmation_requester {
	/** No requester: no confirmation is pending. */
	APPLICATION_CONFIRMATION_REQUESTER_NONE,
	/** USB transport: the management interface. */
	APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
	/** Security key: the FIDO2 authenticator. */
	APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
	/** Token: the OpenPGP card. */
	APPLICATION_CONFIRMATION_REQUESTER_TOKEN,
	/** Number of values. */
	APPLICATION_CONFIRMATION_REQUESTER_COUNT,
};

/** Request that waits for a confirmation of the user. */
enum application_confirmation_request {
	/** No request. */
	APPLICATION_CONFIRMATION_REQUEST_NONE,
	/** Open the image upload window. The application opens it when the user confirms. */
	APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW,
	/** User presence for a registration or an authentication of the security key. */
	APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE,
	/** Set the first PINs of the OpenPGP card of the token, which leave its factory state. */
	APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP,
	/** Reset the OpenPGP card of the token to its factory state, erasing its keys and data. */
	APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET,
	/**
	 * Open the access window of the management interface: the commands that need an access
	 * confirmed by the user run while it is open. The application opens it when the user
	 * confirms.
	 */
	APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS,
	/**
	 * Erase the user data and go back to the factory state. The application starts the erase
	 * when the user confirms.
	 */
	APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE,
};

/** Message of application_state_channel. */
struct application_state_message {
	/** Lifecycle state. */
	enum application_lifecycle_state lifecycle_state;
	/** Run substate, APPLICATION_RUN_SUBSTATE_NONE outside Run. */
	enum application_run_substate run_substate;
	/** Highest-priority faulty module, in Error or in a degraded Run. */
	enum application_error_code error_code;
	/** Quarantined modules, one bit per module_runtime_index(). */
	uint32_t quarantined_modules;
	/**
	 * Requester of the pending confirmation, APPLICATION_CONFIRMATION_REQUESTER_NONE when no
	 * confirmation is pending. One confirmation is pending at a time: a requester answers a
	 * second request as busy while this is not NONE, and the application answers a request
	 * announced meanwhile with APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY.
	 */
	enum application_confirmation_requester confirmation_requester;
	/**
	 * Request of the pending confirmation, APPLICATION_CONFIRMATION_REQUEST_NONE without one.
	 */
	enum application_confirmation_request confirmation_request;
	/**
	 * The image upload window is open: the transports accept image uploads. Opened by a
	 * confirmed upload window request; closed after its timeout, at the end of an upload, or
	 * when the lifecycle state or the power source changes.
	 */
	bool upload_window_open;
	/**
	 * The access window of the management interface is open: the commands that need an access
	 * confirmed by the user run. Opened by a confirmed access request; closed after its
	 * timeout, on a request of the host, or when the lifecycle state or the power source
	 * changes.
	 */
	bool management_access_open;
	/**
	 * Typing user mode: a password gesture was accepted and its password is being typed.
	 * Ends with the outcome of the password keyboard service, when the USB device is no
	 * longer configured, or outside Run on USB power. The gestures are ignored meanwhile.
	 */
	bool typing;
	/**
	 * In Init, the image runs in test mode: the bootloader reverts it at the next boot unless
	 * the application confirms it. The services with a self-test run it (crypto: an Echo of the
	 * secure element). false outside Init.
	 */
	bool image_in_test_mode;
	/**
	 * Step of the erase of the user data, of enum user_data_erase_step:
	 * USER_DATA_ERASE_STEP_NONE outside the Erase state.
	 */
	uint8_t user_data_erase_step;
	/**
	 * Parts that the erase of the user data could not erase, one bit per
	 * enum user_data_erase_part: those of the steps that ended while the erase runs, and those
	 * of the last erase since the start-up afterwards. USER_DATA_ERASE_PARTS_ALL after an erase
	 * that did not start. 0 without a failure, or without an erase.
	 */
	uint8_t user_data_erase_failed_parts;
};

/** Action of a button gesture, from the gesture map of the application. */
enum application_gesture_action {
	/** No action: the gesture is ignored. */
	APPLICATION_GESTURE_ACTION_NONE,
	/** Confirm the pending request. */
	APPLICATION_GESTURE_ACTION_CONFIRM,
	/** Reject the pending request. */
	APPLICATION_GESTURE_ACTION_REJECT,
	/** Switch BLE advertising on or off. */
	APPLICATION_GESTURE_ACTION_BLE_ADVERTISING_TOGGLE,
	/** Switch BLE scanning on or off. */
	APPLICATION_GESTURE_ACTION_BLE_SCANNING_TOGGLE,
	/** Reboot into the bootloader. */
	APPLICATION_GESTURE_ACTION_BOOTLOADER,
	/** Enter deep sleep (System OFF). */
	APPLICATION_GESTURE_ACTION_DEEP_SLEEP,
	/** Type the password of slot 0: the password gesture of BOOT. */
	APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0,
	/** Type the password of slot 1: the second password gesture of BOOT. */
	APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_1,
	/** Type the password of slot 2: the password gesture of USER. */
	APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_2,
	/** Type the password of slot 3: the second password gesture of USER. */
	APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_3,
};

/**
 * @brief Tell whether a gesture action types a password.
 *
 * @param action Gesture action.
 */
#define APPLICATION_GESTURE_ACTION_TYPES_PASSWORD(action)                                          \
	(((action) >= APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0) &&                          \
	 ((action) <= APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_3))

/**
 * @brief Password slot of a gesture action that types a password.
 *
 * @param action Gesture action, one of the APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_*.
 */
#define APPLICATION_GESTURE_ACTION_PASSWORD_SLOT(action)                                           \
	((uint8_t)((action) - APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0))

/** Version of an image, from its header: major.minor.revision+build_number. */
struct application_image_version {
	/** Major version. */
	uint8_t major;
	/** Minor version. */
	uint8_t minor;
	/** Revision. */
	uint16_t revision;
	/** Build number. */
	uint32_t build_number;
};

/** Type of an event of application_event_channel. */
enum application_event_type {
	/** A gesture had an action, which runs. */
	APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
	/** A gesture had an action that cannot run now. */
	APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
	/**
	 * The user confirmed the pending request with the confirm gesture. Also the outcome of
	 * that gesture: no GESTURE_ACCEPTED event comes with it.
	 */
	APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
	/**
	 * The user rejected the pending request with the reject gesture. Also the outcome of that
	 * gesture.
	 */
	APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
	/** No gesture confirmed or rejected the pending request within the confirmation timeout. */
	APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
	/**
	 * The application cancelled the request: it arrived outside Run, or the lifecycle state or
	 * the power source changed while it was pending.
	 */
	APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
	/**
	 * The request arrived while the request of another requester was pending: it was not
	 * started. Its requester withdraws it, and may ask again later.
	 */
	APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
	/**
	 * The bootloader reverted an update before this start-up: the image in test mode was not
	 * confirmed. Published once, in Init, with the version of the reverted image if known.
	 */
	APPLICATION_EVENT_TYPE_UPDATE_REVERTED,
};

/** Message of application_event_channel. */
struct application_event_message {
	/** Type of the event. */
	enum application_event_type type;
	/** Action of the gesture. */
	enum application_gesture_action action;
	/**
	 * Password slot of an action that types a password, as
	 * APPLICATION_GESTURE_ACTION_PASSWORD_SLOT() gives it. 0 for the other actions.
	 */
	uint8_t slot;
	/** image_version holds the version of the reverted image (UPDATE_REVERTED only). */
	bool image_version_known;
	/**
	 * Requester of a confirmation outcome, APPLICATION_CONFIRMATION_REQUESTER_NONE otherwise.
	 */
	enum application_confirmation_requester confirmation_requester;
	/** Request of a confirmation outcome, APPLICATION_CONFIRMATION_REQUEST_NONE otherwise. */
	enum application_confirmation_request confirmation_request;
	/** Version of the reverted image (UPDATE_REVERTED, when image_version_known). */
	struct application_image_version image_version;
};

/** State of the application. Published by the application only. */
ZBUS_CHAN_DECLARE(application_state_channel);

/**
 * Outcomes of the button gestures and of the confirmations, and the update reverted before the
 * start-up. Published by the application only.
 */
ZBUS_CHAN_DECLARE(application_event_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_APPLICATION_H_ */
