/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: system lifecycle state machine.
 *
 * Hierarchical SMF state machine: Init, Run (UsbPowered, Battery), Error, Erase, and the transient
 * states Revert, Reboot, EnterBootloader and SystemOff, which quiesce the services before they
 * reset or power off the device. Every function runs on the application queue.
 *
 * The state machine keeps the facts published by the services (power source, health, activity,
 * quiesce state, self-test) and publishes the application state on application_state_channel
 * whenever it changes. In Init, an image in test mode is confirmed only once the services with a
 * self-test have passed it; otherwise the device reboots and the bootloader reverts the image.
 *
 * Erase runs the erase of the user data by steps (<tessera/user_data_erase.h>): it publishes each
 * step and waits for the results of the services, up to a timeout. It starts on a request that the
 * user confirmed, or at a start-up that finds the marker of an erase that did not end.
 */

#ifndef TESSERA_APPLICATION_STATE_MACHINE_H_
#define TESSERA_APPLICATION_STATE_MACHINE_H_

#include <stdbool.h>
#include <stdint.h>

#include <tessera/ble_transport.h>
#include <tessera/crypto.h>
#include <tessera/input_service.h>
#include <tessera/led.h>
#include <tessera/nfc.h>
#include <tessera/password.h>
#include <tessera/power.h>
#include <tessera/security_key.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>
#include <tessera/token.h>
#include <tessera/usb_transport.h>

#include "application_platform.h"

/** Result of the start-up sequence of Init. */
struct application_startup_result {
	/** Report of the bootloader on the last update. */
	struct application_platform_update_report update_report;
	/** Result of application_platform_self_test(). */
	int self_test_result;
	/** The running image is confirmed. */
	bool image_confirmed;
	/** Quarantined modules, not started, one bit per module_runtime_index(). */
	uint32_t quarantined_modules;
	/** Modules whose init function failed or timed out, one bit per module_runtime_index(). */
	uint32_t failed_modules;
	/** The faults that no module caused reached the quarantine limit. */
	bool unattributable_faults_exceeded;
	/** Power source at the end of the start-up. */
	enum power_source power_source;
};

/**
 * @brief Start the state machine in Init and apply the result of the start-up sequence.
 *
 * Resets every fact and timer, so it may be called again to restart the state machine.
 *
 * @param result Result of the start-up sequence.
 */
void application_state_machine_start(const struct application_startup_result *result);

/**
 * @brief Handle a message of power_state_channel.
 *
 * A change of the power source cancels the pending deep sleep, also in Error, which has no Run
 * substate to change.
 *
 * @param message Power source and charger state.
 */
void application_state_machine_on_power_state(const struct power_state_message *message);

/**
 * @brief Handle a message of ble_transport_state_channel.
 *
 * @param message BLE state, health and quiesce state.
 */
void application_state_machine_on_ble_transport_state(
	const struct ble_transport_state_message *message);

/**
 * @brief Handle a message of crypto_state_channel.
 *
 * The result of the service in the erase of the user data counts for its own step only: the service
 * takes part in the first step and in the last one.
 *
 * @param message Crypto activity, health, quiesce state, self-test of Init and erase of the user
 *                data.
 */
void application_state_machine_on_crypto_state(const struct crypto_state_message *message);

/**
 * @brief Handle a message of nfc_state_channel.
 *
 * @param message NFC content health and quiesce state.
 */
void application_state_machine_on_nfc_state(const struct nfc_state_message *message);

/**
 * @brief Handle a message of settings_state_channel.
 *
 * @param message Settings health, quiesce state and self-test of Init.
 */
void application_state_machine_on_settings_state(const struct settings_state_message *message);

/**
 * @brief Handle a message of led_state_channel.
 *
 * @param message LED health and quiesce state.
 */
void application_state_machine_on_led_state(const struct led_state_message *message);

/**
 * @brief Handle a message of security_log_state_channel.
 *
 * @param message Security event log health and quiesce state.
 */
void application_state_machine_on_security_log_state(
	const struct security_log_state_message *message);

/**
 * @brief Handle a message of parameter_change_channel: apply the new value of a parameter.
 *
 * The faults before quarantine and the stable-boot time go to the fault records. A new inactivity
 * timeout restarts a running inactivity timer. The quiesce timeout applies to the next quiesce.
 *
 * @param message Changed parameter.
 */
void application_state_machine_on_parameter_change(const struct parameter_change_message *message);

/**
 * @brief Handle a message of nfc_event_channel: an RF event is an activity.
 *
 * @param message RF event.
 */
void application_state_machine_on_nfc_event(const struct nfc_event_message *message);

/**
 * @brief Handle a message of input_service_event_channel.
 *
 * Every press phase and gesture is an activity. The press phases tell which buttons are held. A
 * gesture runs the action that the gesture map gives for the buttons of the board, the power
 * source and the lifecycle state.
 *
 * @param message Press phase or gesture of a button.
 */
void application_state_machine_on_input_service_event(
	const struct input_service_event_message *message);

/**
 * @brief Handle a message of usb_transport_state_channel.
 *
 * The typing user mode ends when the USB device is no longer configured. The request of the
 * management interface that waits for a confirmation is announced here.
 *
 * @param message State of the USB device.
 */
void application_state_machine_on_usb_transport_state(
	const struct usb_transport_state_message *message);

/**
 * @brief Handle a message of password_state_channel.
 *
 * Keeps whether the keyboard is ready and which slots a password gesture would type. A fault of
 * the password area gives its error code: the service is not essential, so Run goes on degraded,
 * and the other services keep using the secure element.
 *
 * @param message State of the password keyboard service.
 */
void application_state_machine_on_password_state(const struct password_state_message *message);

/**
 * @brief Handle a message of password_event_channel: the typing user mode ends.
 *
 * @param message Outcome of a password gesture.
 */
void application_state_machine_on_password_event(const struct password_event_message *message);

/**
 * @brief Handle a message of security_key_state_channel: the user presence request of the
 * security key is announced here, and a fault of its credentials gives its error code.
 *
 * @param message State of the security key service.
 */
void application_state_machine_on_security_key_state(
	const struct security_key_state_message *message);

/**
 * @brief Handle a message of token_state_channel: the request of the token that waits for the
 * user is announced here, and a fault of the token gives its error code.
 *
 * The token is not essential: Run goes on degraded, and the other services keep using the secure
 * element.
 *
 * @param message State of the token service.
 */
void application_state_machine_on_token_state(const struct token_state_message *message);

/**
 * @brief Handle a message of management_request_channel.
 *
 * @param message Request of the management interface.
 */
void application_state_machine_on_management_request(
	const struct management_request_message *message);

#endif /* TESSERA_APPLICATION_STATE_MACHINE_H_ */
