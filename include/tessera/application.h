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

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup application Application
 * @ingroup application_layer
 * @brief System lifecycle and user actions.
 *
 * The application module starts the other modules, runs the system lifecycle state machine and
 * turns the button gestures into actions. It broadcasts the lifecycle state to the services on
 * application_state_channel, and the outcomes of the button gestures on application_event_channel.
 *
 * The application does not send commands to the services. Each service observes these channels
 * and implements its own reaction to each state and event.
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
	/** The image upload window is open: the transports accept image uploads. */
	bool upload_window_open;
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
	/** Type password 1, the password of BOOT. */
	APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_1,
	/** Type password 2, the password of USER. */
	APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_2,
};

/** Type of an event of application_event_channel. */
enum application_event_type {
	/** A gesture had an action, which runs. */
	APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
	/** A gesture had an action that cannot run now. */
	APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
};

/** Message of application_event_channel. */
struct application_event_message {
	/** Type of the event. */
	enum application_event_type type;
	/** Action of the gesture. */
	enum application_gesture_action action;
	/**
	 * Password slot of an accepted APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_1 or _2 action,
	 * chosen by the gesture map. 0 for the other actions.
	 */
	uint8_t slot;
};

/** State of the application. Published by the application only. */
ZBUS_CHAN_DECLARE(application_state_channel);

/** Outcomes of the button gestures. Published by the application only. */
ZBUS_CHAN_DECLARE(application_event_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_APPLICATION_H_ */
