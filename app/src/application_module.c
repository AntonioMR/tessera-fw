/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: module, zbus listener and start-up sequence of Init.
 *
 * The application module is the first module, started by main(). Its init function runs the
 * start-up sequence: it prepares every other module, starts them in order, runs the self-test
 * and starts the state machine with the result. Messages of the services that arrive meanwhile
 * wait in the application queue and are handled once the state machine has left Init.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/iterable_sections.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/ble_transport.h>
#include <tessera/crypto.h>
#include <tessera/input_service.h>
#include <tessera/led.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>
#include <tessera/password.h>
#include <tessera/power.h>
#include <tessera/security_key.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>
#include <tessera/token.h>
#include <tessera/usb_transport.h>

#include "application_platform.h"
#include "application_state_machine.h"
#include "application_update.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(application, CONFIG_TESSERA_APPLICATION_LOG_LEVEL);

/** Start order of the application module: first. */
#define APPLICATION_MODULE_ORDER 0

/** Notification priority of the application listener on each channel. */
#define APPLICATION_MODULE_OBSERVER_PRIORITY 1

/** Time to wait for a service channel when reading its current value. */
#define APPLICATION_MODULE_CHANNEL_READ_TIMEOUT K_MSEC(100)

static int application_module_init(void);

/** The application module: essential, first in start order. */
MODULE_RUNTIME_DEFINE(application, APPLICATION_MODULE_ORDER,
		      CONFIG_TESSERA_APPLICATION_QUEUE_PRIORITY,
		      CONFIG_TESSERA_APPLICATION_QUEUE_STACK_SIZE, true, application_module_init,
		      CONFIG_TESSERA_APPLICATION_JOB_TIME_LIMIT_MS);

/**
 * @brief Listener of the service channels: pass each message to the state machine.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void application_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &power_state_channel) {
		application_state_machine_on_power_state(message);
	} else if (channel == &ble_transport_state_channel) {
		application_state_machine_on_ble_transport_state(message);
	} else if (channel == &crypto_state_channel) {
		application_state_machine_on_crypto_state(message);
	} else if (channel == &nfc_state_channel) {
		application_state_machine_on_nfc_state(message);
	} else if (channel == &nfc_event_channel) {
		application_state_machine_on_nfc_event(message);
	} else if (channel == &input_service_event_channel) {
		application_state_machine_on_input_service_event(message);
	} else if (channel == &management_request_channel) {
		application_state_machine_on_management_request(message);
	} else if (channel == &usb_transport_state_channel) {
		application_state_machine_on_usb_transport_state(message);
	} else if (channel == &password_state_channel) {
		application_state_machine_on_password_state(message);
	} else if (channel == &password_event_channel) {
		application_state_machine_on_password_event(message);
	} else if (channel == &security_key_state_channel) {
		application_state_machine_on_security_key_state(message);
	} else if (channel == &token_state_channel) {
		application_state_machine_on_token_state(message);
	} else if (channel == &settings_state_channel) {
		application_state_machine_on_settings_state(message);
	} else if (channel == &led_state_channel) {
		application_state_machine_on_led_state(message);
	} else if (channel == &parameter_change_channel) {
		application_state_machine_on_parameter_change(message);
	} else if (channel == &security_log_state_channel) {
		application_state_machine_on_security_log_state(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the service channels, on the queue of the application module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(application, application_listener, application_module_on_message);

ZBUS_CHAN_ADD_OBS(power_state_channel, application_listener, APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(ble_transport_state_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(crypto_state_channel, application_listener, APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(nfc_state_channel, application_listener, APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(nfc_event_channel, application_listener, APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(input_service_event_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(management_request_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(usb_transport_state_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(password_state_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(password_event_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(security_key_state_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(token_state_channel, application_listener, APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(settings_state_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(led_state_channel, application_listener, APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(parameter_change_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(security_log_state_channel, application_listener,
		  APPLICATION_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Start every module except the application and the quarantined ones, in order.
 *
 * @param quarantined_modules Quarantined modules, one bit per module_runtime_index().
 *
 * @return Modules whose init failed or timed out, one bit per module_runtime_index().
 */
static uint32_t application_module_start_modules(uint32_t quarantined_modules)
{
	uint32_t failed_modules = 0U;

	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		const uint32_t module_bit = BIT(module_runtime_index(module));
		int result;

		if ((module == MODULE_RUNTIME_GET(application)) ||
		    ((quarantined_modules & module_bit) != 0U)) {
			continue;
		}

		result = module_runtime_start(
			module, K_MSEC(CONFIG_TESSERA_APPLICATION_MODULE_START_TIMEOUT_MS));
		if (result != 0) {
			LOG_ERR("Module %s did not start (%d)", module->name, result);
			failed_modules |= module_bit;
		}
	}

	return failed_modules;
}

/**
 * @brief Init of the application module: the start-up sequence of Init.
 *
 * @retval 0 Always: start-up faults are handled by the state machine.
 */
static int application_module_init(void)
{
	struct application_startup_result result = {
		.power_source = POWER_SOURCE_BATTERY,
	};
	struct power_state_message power_state;
	int prepare_result;

	application_platform_take_update_report(&result.update_report);
	result.quarantined_modules = application_platform_quarantined_modules();
	result.unattributable_faults_exceeded =
		application_platform_unattributable_faults_exceeded();

	prepare_result = module_runtime_prepare_all(result.quarantined_modules);
	if (prepare_result < 0) {
		LOG_ERR("Cannot prepare the modules (%d)", prepare_result);
	}

	result.failed_modules = application_module_start_modules(result.quarantined_modules);

	/*
	 * The settings service has started, or keeps the defaults: K for the next start-up (the
	 * quarantine of this one is decided) and T for this one.
	 */
	application_platform_fault_parameters_set(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME));
	result.self_test_result =
		(prepare_result < 0) ? prepare_result : application_platform_self_test();
	result.image_confirmed = application_platform_image_is_confirmed();

	/* The security event log has started: the outcome of the last update. */
	application_update_check(&result.update_report, result.image_confirmed);

	if (zbus_chan_read(&power_state_channel, &power_state,
			   APPLICATION_MODULE_CHANNEL_READ_TIMEOUT) == 0) {
		result.power_source = power_state.source;
	}

	application_state_machine_start(&result);

	return 0;
}
