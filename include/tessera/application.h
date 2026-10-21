/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Application: system lifecycle state, broadcast to the services on application_state_channel.
 *
 * The application does not send commands to the services. Each service observes this channel and
 * implements its own reaction to each state.
 */

#ifndef TESSERA_APPLICATION_H_
#define TESSERA_APPLICATION_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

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

/** State of the application. Published by the application only. */
ZBUS_CHAN_DECLARE(application_state_channel);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_APPLICATION_H_ */
