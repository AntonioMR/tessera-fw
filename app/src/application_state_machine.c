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
 * See application_state_machine.h.
 *
 * States:
 *
 *   Init
 *   Run                 parent of UsbPowered and Battery
 *     UsbPowered
 *     Battery
 *   Error
 *   Erase               erase of the user data, by steps, then Reboot, or back to Run
 *   Shutdown            parent of the transient states: quiesce, then reset or power off
 *     Revert            reboot into the application, which the bootloader reverts
 *     Reboot            reboot into the application
 *     EnterBootloader   reboot into the bootloader
 *     SystemOff         power off, or back to the previous state if the services do not quiesce
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/smf.h>
#include <zephyr/sys/iterable_sections.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/input_service.h>
#include <tessera/module_runtime.h>
#include <tessera/password.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>
#include <tessera/usb_transport.h>
#include <tessera/user_data_erase.h>

#include "application_gesture_map.h"
#include "application_platform.h"
#include "application_state_machine.h"
#include "application_update.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(application, CONFIG_TESSERA_APPLICATION_LOG_LEVEL);

MODULE_RUNTIME_DECLARE(application);

/** Time to wait for the application channels when publishing on them. */
#define APPLICATION_STATE_PUBLISH_TIMEOUT K_MSEC(100)

/** Services that report their state to the application, to attribute faults and quiesce. */
enum application_service {
	/** Crypto service. */
	APPLICATION_SERVICE_CRYPTO,
	/** Token service. */
	APPLICATION_SERVICE_TOKEN,
	/** BLE transport. */
	APPLICATION_SERVICE_BLE_TRANSPORT,
	/** NFC content service. */
	APPLICATION_SERVICE_NFC,
	/** Input service. */
	APPLICATION_SERVICE_INPUT_SERVICE,
	/** Password keyboard service. */
	APPLICATION_SERVICE_PASSWORD,
	/** Security key service. */
	APPLICATION_SERVICE_SECURITY_KEY,
	/** Settings service. */
	APPLICATION_SERVICE_SETTINGS,
	/** LED service. */
	APPLICATION_SERVICE_LED,
	/** Security event log. */
	APPLICATION_SERVICE_SECURITY_LOG,
	/** Number of services. */
	APPLICATION_SERVICE_COUNT,
};

/** Description of a service. */
struct application_service_description {
	/** Module name given to MODULE_RUNTIME_DEFINE() by the service. */
	const char *name;
	/**
	 * Code shown by the LED-2 error pattern when the service is faulty, or
	 * APPLICATION_ERROR_CODE_NONE for a service whose fault is reported over USB only: the LED
	 * service, which cannot show its own fault.
	 */
	enum application_error_code error_code;
	/** The service reports in its state channel when it is quiesced. */
	bool reports_quiesce;
	/**
	 * The service runs a self-test in Init for an image in test mode, and reports it in its
	 * state channel: the application waits for it before it confirms the image.
	 */
	bool runs_self_test;
};

/**
 * Description of each service.
 *
 * A service counts only when its module is defined and initialised: until then, its health and
 * quiesce state are ignored.
 */
static const struct application_service_description
	application_services[APPLICATION_SERVICE_COUNT] = {
		[APPLICATION_SERVICE_CRYPTO] = {"crypto", APPLICATION_ERROR_CODE_CRYPTO, true,
						true},
		[APPLICATION_SERVICE_TOKEN] = {"token", APPLICATION_ERROR_CODE_TOKEN, false, false},
		[APPLICATION_SERVICE_BLE_TRANSPORT] = {"ble_transport", APPLICATION_ERROR_CODE_BLE,
						       true, false},
		[APPLICATION_SERVICE_NFC] = {"nfc", APPLICATION_ERROR_CODE_NFC, true, false},
		[APPLICATION_SERVICE_INPUT_SERVICE] = {"input_service",
						       APPLICATION_ERROR_CODE_INPUT, false, false},
		[APPLICATION_SERVICE_PASSWORD] = {"password", APPLICATION_ERROR_CODE_PASSWORD,
						  false, false},
		[APPLICATION_SERVICE_SECURITY_KEY] = {"security_key",
						      APPLICATION_ERROR_CODE_SECURITY_KEY, false,
						      false},
		[APPLICATION_SERVICE_SETTINGS] = {"settings_service",
						  APPLICATION_ERROR_CODE_SETTINGS, true, true},
		[APPLICATION_SERVICE_LED] = {"led", APPLICATION_ERROR_CODE_NONE, true, false},
		[APPLICATION_SERVICE_SECURITY_LOG] = {"security_log", APPLICATION_ERROR_CODE_NONE,
						      true, false},
};

/** Part of the erase of the user data: who erases it, and when. */
struct application_erase_part_description {
	/** Part, a bit of the mask of the failed parts. */
	enum user_data_erase_part part;
	/** Step that erases it. */
	enum user_data_erase_step step;
	/** Service that erases it and reports the result in its state channel. */
	enum application_service service;
};

/** Parts of the erase of the user data. A step ends when the services of its parts reported. */
static const struct application_erase_part_description application_erase_parts[] = {
	{USER_DATA_ERASE_PART_KEY_RECORDS, USER_DATA_ERASE_STEP_BEGIN, APPLICATION_SERVICE_CRYPTO},
	{USER_DATA_ERASE_PART_VCARD, USER_DATA_ERASE_STEP_SERVICES, APPLICATION_SERVICE_NFC},
	{USER_DATA_ERASE_PART_PASSWORDS, USER_DATA_ERASE_STEP_SERVICES,
	 APPLICATION_SERVICE_PASSWORD},
	{USER_DATA_ERASE_PART_SECURITY_KEY, USER_DATA_ERASE_STEP_SERVICES,
	 APPLICATION_SERVICE_SECURITY_KEY},
	{USER_DATA_ERASE_PART_TOKEN, USER_DATA_ERASE_STEP_SERVICES, APPLICATION_SERVICE_TOKEN},
	{USER_DATA_ERASE_PART_STORAGE, USER_DATA_ERASE_STEP_STORAGE, APPLICATION_SERVICE_SETTINGS},
	{USER_DATA_ERASE_PART_LOG_RECORD, USER_DATA_ERASE_STEP_STORAGE,
	 APPLICATION_SERVICE_SECURITY_LOG},
	{USER_DATA_ERASE_PART_MARKER, USER_DATA_ERASE_STEP_END, APPLICATION_SERVICE_CRYPTO},
};

/** Event handled by the run functions of the states. */
enum application_state_machine_event {
	/** The start-up sequence has ended: its result is in the context. */
	APPLICATION_STATE_MACHINE_EVENT_STARTUP_COMPLETED,
	/** The power source changed. */
	APPLICATION_STATE_MACHINE_EVENT_POWER_SOURCE_CHANGED,
	/** The health of a service changed. */
	APPLICATION_STATE_MACHINE_EVENT_HEALTH_CHANGED,
	/** The quiesce state of a service changed. */
	APPLICATION_STATE_MACHINE_EVENT_QUIESCE_CHANGED,
	/** Reboot into the bootloader, requested by a gesture or the management interface. */
	APPLICATION_STATE_MACHINE_EVENT_BOOTLOADER_REQUEST,
	/** Reboot into the application, requested by the management interface. */
	APPLICATION_STATE_MACHINE_EVENT_REBOOT_REQUEST,
	/** System OFF, requested by a gesture. */
	APPLICATION_STATE_MACHINE_EVENT_DEEP_SLEEP_REQUEST,
	/** The inactivity timer expired. */
	APPLICATION_STATE_MACHINE_EVENT_INACTIVITY_TIMEOUT,
	/** The services did not quiesce within the quiesce timeout. */
	APPLICATION_STATE_MACHINE_EVENT_QUIESCE_TIMEOUT,
	/** A service reported whether its self-test has run. */
	APPLICATION_STATE_MACHINE_EVENT_SELF_TEST_CHANGED,
	/** The services did not report their self-test within the self-test timeout. */
	APPLICATION_STATE_MACHINE_EVENT_SELF_TEST_TIMEOUT,
	/** The crypto service looked for the marker of an erase of the user data, or found it. */
	APPLICATION_STATE_MACHINE_EVENT_ERASE_MARKER_CHANGED,
	/** The user confirmed the erase of the user data. */
	APPLICATION_STATE_MACHINE_EVENT_ERASE_REQUEST,
	/** A service reported its result in the current step of the erase. */
	APPLICATION_STATE_MACHINE_EVENT_ERASE_RESULT_CHANGED,
	/** The time of the current step of the erase is over. */
	APPLICATION_STATE_MACHINE_EVENT_ERASE_TIMEOUT,
};

/** States, indexes of application_states. */
enum application_state {
	/** Init: modules being initialised and self-test running. */
	APPLICATION_STATE_INIT,
	/** Run: normal operation, parent of UsbPowered and Battery. */
	APPLICATION_STATE_RUN,
	/** Run.UsbPowered: running on USB power. */
	APPLICATION_STATE_RUN_USB_POWERED,
	/** Run.Battery: running on battery. */
	APPLICATION_STATE_RUN_BATTERY,
	/** Error: unrecoverable functional fault. */
	APPLICATION_STATE_ERROR,
	/** Erase: the services erase the user data, step by step. */
	APPLICATION_STATE_ERASE,
	/** Shutdown: parent of the transient states, which quiesce, then reset or power off. */
	APPLICATION_STATE_SHUTDOWN,
	/** Shutdown.Revert: reboot into the application, which the bootloader reverts. */
	APPLICATION_STATE_REVERT,
	/** Shutdown.Reboot: reboot into the application. */
	APPLICATION_STATE_REBOOT,
	/** Shutdown.EnterBootloader: reboot into the bootloader. */
	APPLICATION_STATE_ENTER_BOOTLOADER,
	/**
	 * Shutdown.SystemOff: power off, or back to the previous state if the services do not
	 * quiesce.
	 */
	APPLICATION_STATE_SYSTEM_OFF,
	/** Number of states. */
	APPLICATION_STATE_COUNT,
};

/** Facts reported by a service on its state channel. */
struct application_service_facts {
	/** The service reports a fault. */
	bool unhealthy;
	/** The service is quiesced. */
	bool quiesced;
	/** In Init, the self-test of the service has run: its health is the result. */
	bool self_test_done;
	/** Result of the service in the current step of the erase of the user data. */
	enum user_data_erase_result erase_result;
};

/** Context of the state machine. */
struct application_state_machine_context {
	/** SMF context. First member, so that SMF_CTX() applies to the context. */
	struct smf_ctx smf;
	/** Event being handled. */
	enum application_state_machine_event event;
	/** Result of the start-up sequence. */
	struct application_startup_result startup;
	/** Error codes of the start-up faults, one bit per enum application_error_code. */
	uint32_t startup_error_codes;
	/** An essential module failed or the self-test failed. */
	bool startup_essential_failure;
	/**
	 * The services did not report within the self-test timeout: their self-test, or the marker
	 * of an erase for a confirmed image.
	 */
	bool self_test_timed_out;
	/** The crypto service looked for the marker of an erase that did not end. */
	bool erase_marker_checked;
	/** The secure element holds the marker of an erase. */
	bool erase_marked;
	/** Current step of the erase, USER_DATA_ERASE_STEP_NONE outside Erase. */
	enum user_data_erase_step erase_step;
	/** Failed parts of the erase in progress, or of the last one. */
	uint8_t erase_failed_parts;
	/** Power source. */
	enum power_source power_source;
	/** A central is connected over BLE. */
	bool ble_connected;
	/** A crypto operation is in progress. */
	bool crypto_busy;
	/** State of the USB device. */
	enum usb_transport_state usb_state;
	/** The host configured the keyboard of the password keyboard service. */
	bool password_keyboard_ready;
	/** Slots that a password gesture would type, one bit per slot. */
	uint8_t password_typable_slots;
	/** Typing user mode: a password is being typed. */
	bool typing;
	/** Buttons held, from the press phases of the input service, indexed by button. */
	bool buttons_held[INPUT_SERVICE_BUTTON_COUNT];
	/** An accepted deep-sleep gesture waits for the release of its button. */
	bool deep_sleep_pending;
	/** Button whose release the pending deep sleep waits for. */
	enum input_service_button deep_sleep_button;
	/** Request last announced by each requester, indexed by its requester. */
	enum application_confirmation_request
		announced_requests[APPLICATION_CONFIRMATION_REQUESTER_COUNT];
	/** Requester of the pending confirmation, NONE without one. */
	enum application_confirmation_requester confirmation_requester;
	/** Request of the pending confirmation, NONE without one. */
	enum application_confirmation_request confirmation_request;
	/** Upload window user mode: the transports accept image uploads. */
	bool upload_window_open;
	/** Access window of the management interface: the commands that need an access run. */
	bool management_access_open;
	/** Facts of each service. */
	struct application_service_facts facts[APPLICATION_SERVICE_COUNT];
	/** Lifecycle state to publish. */
	enum application_lifecycle_state lifecycle_state;
	/** Run substate to publish. */
	enum application_run_substate run_substate;
	/** Image booted at the end of a transient state, except SystemOff. */
	enum application_platform_reboot_target reboot_target;
	/** State SystemOff returns to when the services do not quiesce. */
	enum application_state system_off_return_state;
	/** The transient state has reset or powered off the device. */
	bool shutdown_completed;
	/** The inactivity timer is scheduled. */
	bool inactivity_running;
	/** Last published message. Valid once published is true. */
	struct application_state_message published_message;
	/** A message was published since the start. */
	bool published;
};

/** Context of the state machine. */
static struct application_state_machine_context application_context;
/** Inactivity timer: System OFF on battery after a period without activity. */
static struct module_runtime_delayable_work application_inactivity_work;
/** Quiesce timeout of the transient states. */
static struct module_runtime_delayable_work application_quiesce_work;
/** Timeout of the pending confirmation. */
static struct module_runtime_delayable_work application_confirmation_work;
/** Timeout of the upload window. */
static struct module_runtime_delayable_work application_upload_window_work;

/** Closes the access window of the management interface at its timeout. */
static struct module_runtime_delayable_work application_access_window_work;
/** Self-test timeout of an image in test mode, in Init. */
static struct module_runtime_delayable_work application_self_test_work;
/** Time limit of a step of the erase, and time in its completed step. */
static struct module_runtime_delayable_work application_erase_work;
/** States of the state machine, defined after their functions. */
static const struct smf_state application_states[APPLICATION_STATE_COUNT];

/**
 * @brief Get the module of a service if it is defined and initialised.
 *
 * @param service Service.
 *
 * @return The module, or NULL if it is not defined or not initialised.
 */
static const struct module_runtime_module *
application_state_machine_running_service(enum application_service service)
{
	const struct module_runtime_module *module =
		module_runtime_get_by_name(application_services[service].name);
	struct module_runtime_status status;

	if (module == NULL) {
		return NULL;
	}

	module_runtime_status_get(module, &status);

	return status.initialised ? module : NULL;
}

/**
 * @brief Error code of a module, from its name.
 *
 * @param name Module name.
 *
 * @return Error code of the service, or APPLICATION_ERROR_CODE_NONE if the module is not a
 *         service of the table.
 */
static enum application_error_code application_state_machine_module_error_code(const char *name)
{
	for (size_t index = 0; index < ARRAY_SIZE(application_services); index++) {
		if (strcmp(application_services[index].name, name) == 0) {
			return application_services[index].error_code;
		}
	}

	return APPLICATION_ERROR_CODE_NONE;
}

/**
 * @brief Bit of an error code in a mask of error codes.
 *
 * @param error_code Error code.
 *
 * @return BIT(error_code), or 0 for APPLICATION_ERROR_CODE_NONE: a service without an error code
 *         must not hide the codes of the other faults, the lowest bit of the mask.
 */
static uint32_t application_state_machine_error_code_bit(enum application_error_code error_code)
{
	return (error_code == APPLICATION_ERROR_CODE_NONE) ? 0U : BIT(error_code);
}

/**
 * @brief Error codes of the running services that report a fault.
 *
 * @param[out] essential Set to true if one of them is essential, otherwise unchanged.
 *
 * @return Error codes, one bit per enum application_error_code.
 */
static uint32_t application_state_machine_health_error_codes(bool *essential)
{
	uint32_t error_codes = 0U;

	for (size_t index = 0; index < ARRAY_SIZE(application_services); index++) {
		const struct module_runtime_module *module;

		if (!application_context.facts[index].unhealthy) {
			continue;
		}

		module = application_state_machine_running_service((enum application_service)index);
		if (module == NULL) {
			continue;
		}

		error_codes |= application_state_machine_error_code_bit(
			application_services[index].error_code);
		if (module->essential) {
			*essential = true;
		}
	}

	return error_codes;
}

/**
 * @brief Code of the highest-priority faulty module: the lowest code.
 *
 * @return Error code, APPLICATION_ERROR_CODE_NONE without a fault.
 */
static enum application_error_code application_state_machine_error_code(void)
{
	bool essential = false;
	const uint32_t error_codes = application_context.startup_error_codes |
				     application_state_machine_health_error_codes(&essential);

	if (error_codes == 0U) {
		return APPLICATION_ERROR_CODE_NONE;
	}

	return (enum application_error_code)(find_lsb_set(error_codes) - 1U);
}

/**
 * @brief Name of a state, for the log.
 *
 * @param lifecycle_state Lifecycle state.
 * @param run_substate    Run substate.
 *
 * @return State name.
 */
static const char *
application_state_machine_state_name(enum application_lifecycle_state lifecycle_state,
				     enum application_run_substate run_substate)
{
	switch (lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_INIT:
		return "Init";
	case APPLICATION_LIFECYCLE_STATE_RUN:
		return (run_substate == APPLICATION_RUN_SUBSTATE_USB_POWERED) ? "Run.UsbPowered"
									      : "Run.Battery";
	case APPLICATION_LIFECYCLE_STATE_ERROR:
		return "Error";
	case APPLICATION_LIFECYCLE_STATE_REVERT:
		return "Revert";
	case APPLICATION_LIFECYCLE_STATE_REBOOT:
		return "Reboot";
	case APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER:
		return "EnterBootloader";
	case APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF:
		return "SystemOff";
	case APPLICATION_LIFECYCLE_STATE_ERASE:
		return "Erase";
	default:
		return "Unknown";
	}
}

/**
 * @brief Publish the application state on application_state_channel if it changed.
 */
static void application_state_machine_publish(void)
{
	const struct application_state_message *previous = &application_context.published_message;
	struct application_state_message message;
	bool state_changed;
	bool fault_changed;
	bool mode_changed;
	int result;

	/* The typing user mode needs Run on USB power: a change of power source or Error ends it.
	 */
	if ((application_context.lifecycle_state != APPLICATION_LIFECYCLE_STATE_RUN) ||
	    (application_context.run_substate != APPLICATION_RUN_SUBSTATE_USB_POWERED)) {
		application_context.typing = false;
	}

	message = (struct application_state_message){
		.lifecycle_state = application_context.lifecycle_state,
		.run_substate = application_context.run_substate,
		.error_code = application_state_machine_error_code(),
		.quarantined_modules = application_context.startup.quarantined_modules,
		.confirmation_requester = application_context.confirmation_requester,
		.confirmation_request = application_context.confirmation_request,
		.upload_window_open = application_context.upload_window_open,
		.management_access_open = application_context.management_access_open,
		.typing = application_context.typing,
		.image_in_test_mode =
			(application_context.lifecycle_state == APPLICATION_LIFECYCLE_STATE_INIT) &&
			!application_context.startup.image_confirmed,
		.user_data_erase_step = (uint8_t)application_context.erase_step,
		.user_data_erase_failed_parts = application_context.erase_failed_parts,
	};
	state_changed = (message.lifecycle_state != previous->lifecycle_state) ||
			(message.run_substate != previous->run_substate);
	fault_changed = (message.error_code != previous->error_code) ||
			(message.quarantined_modules != previous->quarantined_modules);
	mode_changed =
		(message.typing != previous->typing) ||
		(message.confirmation_requester != previous->confirmation_requester) ||
		(message.confirmation_request != previous->confirmation_request) ||
		(message.upload_window_open != previous->upload_window_open) ||
		(message.management_access_open != previous->management_access_open) ||
		(message.image_in_test_mode != previous->image_in_test_mode) ||
		(message.user_data_erase_step != previous->user_data_erase_step) ||
		(message.user_data_erase_failed_parts != previous->user_data_erase_failed_parts);

	if (application_context.published && !state_changed && !fault_changed && !mode_changed) {
		return;
	}

	if (application_context.published && (message.typing != previous->typing)) {
		LOG_INF("Typing %s", message.typing ? "started" : "ended");
	}

	if (!application_context.published) {
		LOG_INF("State: %s", application_state_machine_state_name(message.lifecycle_state,
									  message.run_substate));
	} else if (state_changed) {
		LOG_INF("State: %s -> %s",
			application_state_machine_state_name(previous->lifecycle_state,
							     previous->run_substate),
			application_state_machine_state_name(message.lifecycle_state,
							     message.run_substate));
	} else {
		/* Same state, other fault indication: logged below. */
	}

	if (message.error_code != APPLICATION_ERROR_CODE_NONE) {
		LOG_WRN("Error code %d, quarantined modules 0x%08x", (int)message.error_code,
			message.quarantined_modules);
	}

	result = zbus_chan_pub(&application_state_channel, &message,
			       APPLICATION_STATE_PUBLISH_TIMEOUT);
	if (result < 0) {
		LOG_ERR("Cannot publish the application state (%d)", result);
	}

	application_context.published_message = message;
	application_context.published = true;
}

/**
 * @brief Publish an event on application_event_channel.
 *
 * @param message Event.
 */
static void application_state_machine_publish_event(const struct application_event_message *message)
{
	const int result = zbus_chan_pub(&application_event_channel, message,
					 APPLICATION_STATE_PUBLISH_TIMEOUT);

	if (result < 0) {
		LOG_ERR("Cannot publish the application event (%d)", result);
	}
}

/**
 * @brief Name of a confirmation request, for the log.
 *
 * @param request Confirmation request.
 *
 * @return Name.
 */
static const char *
application_state_machine_request_name(enum application_confirmation_request request)
{
	switch (request) {
	case APPLICATION_CONFIRMATION_REQUEST_NONE:
		return "none";
	case APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW:
		return "upload window";
	case APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE:
		return "user presence";
	case APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP:
		return "token setup";
	case APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET:
		return "token reset";
	case APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS:
		return "management access";
	case APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE:
		return "user data erase";
	default:
		return "unknown";
	}
}

/**
 * @brief Name of a confirmation outcome, for the log.
 *
 * @param outcome Event type of a confirmation outcome.
 *
 * @return Name.
 */
static const char *application_state_machine_outcome_name(enum application_event_type outcome)
{
	switch (outcome) {
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED:
		return "confirmed";
	case APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED:
		return "rejected";
	case APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT:
		return "timed out";
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED:
		return "cancelled";
	case APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY:
		return "busy";
	default:
		return "unknown";
	}
}

/**
 * @brief Open the upload window, or restart its timeout if it is open. Does not publish the
 * state.
 */
static void application_state_machine_open_upload_window(void)
{
	application_context.upload_window_open = true;
	(void)module_runtime_delayable_work_reschedule(
		&application_upload_window_work,
		K_SECONDS(CONFIG_TESSERA_APPLICATION_UPLOAD_WINDOW_TIMEOUT_S));
	LOG_INF("Upload window open for %d s", CONFIG_TESSERA_APPLICATION_UPLOAD_WINDOW_TIMEOUT_S);
}

/**
 * @brief Close the upload window if it is open. Does not publish the state.
 *
 * @param reason Why the window closes, for the log.
 */
static void application_state_machine_close_upload_window(const char *reason)
{
	if (!application_context.upload_window_open) {
		return;
	}

	application_context.upload_window_open = false;
	(void)module_runtime_delayable_work_cancel(&application_upload_window_work);
	LOG_INF("Upload window closed: %s", reason);
}

/**
 * @brief Open the access window of the management interface, or restart its timeout if it is
 * open. Does not publish the state.
 */
static void application_state_machine_open_access_window(void)
{
	application_context.management_access_open = true;
	(void)module_runtime_delayable_work_reschedule(
		&application_access_window_work,
		K_SECONDS(CONFIG_TESSERA_APPLICATION_ACCESS_WINDOW_TIMEOUT_S));
	LOG_INF("Access window open for %d s", CONFIG_TESSERA_APPLICATION_ACCESS_WINDOW_TIMEOUT_S);
}

/**
 * @brief Close the access window of the management interface if it is open. Does not publish
 * the state.
 *
 * @param reason Why the window closes, for the log.
 */
static void application_state_machine_close_access_window(const char *reason)
{
	if (!application_context.management_access_open) {
		return;
	}

	application_context.management_access_open = false;
	(void)module_runtime_delayable_work_cancel(&application_access_window_work);
	LOG_INF("Access window closed: %s", reason);
}

/**
 * @brief Clear the pending confirmation and stop its timeout. Does not publish the state.
 */
static void application_state_machine_clear_confirmation(void)
{
	application_context.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE;
	application_context.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE;
	(void)module_runtime_delayable_work_cancel(&application_confirmation_work);
}

/**
 * @brief Record the outcome of a request of the management interface in the security event log:
 * the upload window and the access window. A cancelled or busy request is not recorded.
 *
 * @param request Request.
 * @param outcome One of the APPLICATION_EVENT_TYPE_CONFIRMATION_* types.
 */
static void application_state_machine_record_outcome(enum application_confirmation_request request,
						     enum application_event_type outcome)
{
	enum security_log_event_type type;
	enum security_log_outcome log_outcome;

	switch (request) {
	case APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW:
		type = SECURITY_LOG_EVENT_UPLOAD_WINDOW;
		break;
	case APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS:
		type = SECURITY_LOG_EVENT_ACCESS_WINDOW;
		break;
	default:
		return;
	}

	switch (outcome) {
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED:
		log_outcome = SECURITY_LOG_OUTCOME_SUCCEEDED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED:
		log_outcome = SECURITY_LOG_OUTCOME_REJECTED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT:
		log_outcome = SECURITY_LOG_OUTCOME_TIMED_OUT;
		break;
	default:
		return;
	}

	application_platform_record_event(type, (uint8_t)log_outcome, 0U, 0U);
}

/**
 * @brief Record an image uploaded to the secondary slot in the security event log, with its
 * version, 0.0.0 when its header cannot be read.
 */
static void application_state_machine_record_upload(void)
{
	struct application_image_version version = {0};

	if (application_platform_secondary_image_version(&version) != 0) {
		LOG_WRN("Version of the uploaded image unknown");
	}

	application_platform_record_event(SECURITY_LOG_EVENT_IMAGE_UPLOADED, 0U,
					  application_update_version(&version), 0U);
}

/**
 * @brief Publish the outcome of a confirmation for its requester and apply it.
 *
 * A confirmed upload window request opens the upload window, and a confirmed access request the
 * access window of the management interface: the application owns them. The caller starts the
 * erase of the user data, which changes the state. The outcome comes before the state, as for the
 * gestures. Does not publish the state.
 *
 * @param requester Requester of the request.
 * @param request   Request.
 * @param outcome   One of the APPLICATION_EVENT_TYPE_CONFIRMATION_* types.
 * @param action    Gesture action that gave the outcome, APPLICATION_GESTURE_ACTION_NONE for a
 *                  timeout or a cancellation.
 */
static void
application_state_machine_publish_outcome(enum application_confirmation_requester requester,
					  enum application_confirmation_request request,
					  enum application_event_type outcome,
					  enum application_gesture_action action)
{
	const struct application_event_message message = {
		.type = outcome,
		.action = action,
		.confirmation_requester = requester,
		.confirmation_request = request,
	};

	LOG_INF("Confirmation %s: %s", application_state_machine_outcome_name(outcome),
		application_state_machine_request_name(request));
	application_state_machine_publish_event(&message);
	application_state_machine_record_outcome(request, outcome);

	if (outcome != APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED) {
		return;
	}

	if (request == APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW) {
		application_state_machine_open_upload_window();
	} else if (request == APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS) {
		application_state_machine_open_access_window();
	} else {
		/* The caller starts an erase; the other requesters apply their confirmation. */
	}
}

/**
 * @brief End the pending confirmation with an outcome. Does not publish the state.
 *
 * @param outcome One of the APPLICATION_EVENT_TYPE_CONFIRMATION_* types.
 * @param action  Gesture action that gave the outcome, APPLICATION_GESTURE_ACTION_NONE for a
 *                timeout or a cancellation.
 */
static void application_state_machine_end_confirmation(enum application_event_type outcome,
						       enum application_gesture_action action)
{
	const enum application_confirmation_requester requester =
		application_context.confirmation_requester;
	const enum application_confirmation_request request =
		application_context.confirmation_request;

	if (requester == APPLICATION_CONFIRMATION_REQUESTER_NONE) {
		return;
	}

	application_state_machine_clear_confirmation();
	application_state_machine_publish_outcome(requester, request, outcome, action);
}

/**
 * @brief Cancel the deep sleep that waits for the release of its button, if any. Does not
 * publish the state.
 *
 * @param reason Why the deep sleep is cancelled, for the log.
 */
static void application_state_machine_cancel_deep_sleep(const char *reason)
{
	if (!application_context.deep_sleep_pending) {
		return;
	}

	application_context.deep_sleep_pending = false;
	LOG_INF("Deep sleep cancelled: %s", reason);
}

/**
 * @brief End the pending confirmation, the upload and access windows and the pending deep sleep,
 * at a change of the lifecycle state or of the Run substate. Does not publish the state.
 */
static void application_state_machine_end_user_modes(void)
{
	application_state_machine_end_confirmation(APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
						   APPLICATION_GESTURE_ACTION_NONE);
	application_state_machine_close_upload_window("state changed");
	application_state_machine_close_access_window("state changed");
	application_state_machine_cancel_deep_sleep("state changed");
}

/**
 * @brief Set the state to publish and publish it.
 *
 * A change of the lifecycle state or of the Run substate (the power source) ends the pending
 * confirmation, closes the upload and access windows and cancels the pending deep sleep first.
 *
 * @param lifecycle_state Lifecycle state.
 * @param run_substate    Run substate.
 */
static void application_state_machine_enter(enum application_lifecycle_state lifecycle_state,
					    enum application_run_substate run_substate)
{
	if ((lifecycle_state != application_context.lifecycle_state) ||
	    (run_substate != application_context.run_substate)) {
		application_state_machine_end_user_modes();
	}

	application_context.lifecycle_state = lifecycle_state;
	application_context.run_substate = run_substate;
	application_state_machine_publish();
}

/**
 * @brief Transition to a state.
 *
 * @param context State machine context.
 * @param state   Target state.
 */
static void application_state_machine_transition(struct application_state_machine_context *context,
						 enum application_state state)
{
	smf_set_state(SMF_CTX(context), &application_states[state]);
}

/**
 * @brief Tell whether the inactivity timeout applies in the current state.
 *
 * @retval true  On battery in Run or in Error, with no BLE connection and no crypto operation.
 * @retval false Otherwise, or when the timeout is disabled.
 */
static bool application_state_machine_inactivity_applies(void)
{
	if ((settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT) == 0U) ||
	    application_context.ble_connected || application_context.crypto_busy) {
		return false;
	}

	if (application_context.lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN) {
		return application_context.run_substate == APPLICATION_RUN_SUBSTATE_BATTERY;
	}

	return (application_context.lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERROR) &&
	       (application_context.power_source != POWER_SOURCE_USB);
}

/**
 * @brief Start, restart or stop the inactivity timer for the current state.
 *
 * @param activity true on an activity, which restarts a running timer.
 */
static void application_state_machine_inactivity_update(bool activity)
{
	if (!application_state_machine_inactivity_applies()) {
		if (application_context.inactivity_running) {
			(void)module_runtime_delayable_work_cancel(&application_inactivity_work);
			application_context.inactivity_running = false;
		}
		return;
	}

	if (!application_context.inactivity_running || activity) {
		(void)module_runtime_delayable_work_reschedule(
			&application_inactivity_work,
			K_SECONDS(settings_service_parameter_get(
				SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT)));
		application_context.inactivity_running = true;
	}
}

/**
 * @brief Run the state machine on an event, then publish and update the inactivity timer.
 *
 * @param event Event.
 */
static void application_state_machine_run_event(enum application_state_machine_event event)
{
	application_context.event = event;
	(void)smf_run_state(SMF_CTX(&application_context));
	application_state_machine_publish();
	application_state_machine_inactivity_update(false);
}

/**
 * @brief Tell whether every running service that reports its quiesce state is quiesced.
 *
 * @retval true  Every such service is quiesced, or none is running.
 * @retval false A running service is not quiesced yet.
 */
static bool application_state_machine_all_quiesced(void)
{
	for (size_t index = 0; index < ARRAY_SIZE(application_services); index++) {
		if (application_services[index].reports_quiesce &&
		    !application_context.facts[index].quiesced &&
		    (application_state_machine_running_service((enum application_service)index) !=
		     NULL)) {
			return false;
		}
	}

	return true;
}

/**
 * @brief End the transient state: power off in SystemOff, reboot in the others.
 *
 * System OFF is aborted, as on a quiesce timeout, when its wake-up sources cannot be armed: a
 * button still held would wake the system at once.
 */
static void application_state_machine_shutdown_complete(void)
{
	int result;

	if (application_context.shutdown_completed) {
		return;
	}

	application_context.shutdown_completed = true;
	(void)module_runtime_delayable_work_cancel(&application_quiesce_work);

	if (application_context.lifecycle_state != APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF) {
		application_platform_reboot(application_context.reboot_target);
		return;
	}

	result = application_platform_prepare_power_off();
	if (result < 0) {
		LOG_WRN("System OFF aborted: wake-up sources not armed (%d)", result);
		application_state_machine_transition(&application_context,
						     application_context.system_off_return_state);
		return;
	}

	LOG_INF("Entering System OFF");
	application_platform_power_off();
}

/**
 * @brief End the transient state once every service is quiesced.
 */
static void application_state_machine_quiesce_check(void)
{
	if (application_state_machine_all_quiesced()) {
		application_state_machine_shutdown_complete();
	}
}

/**
 * @brief Entry of Init.
 *
 * @param object State machine context.
 */
static void application_state_init_entry(void *object)
{
	ARG_UNUSED(object);
	application_state_machine_enter(APPLICATION_LIFECYCLE_STATE_INIT,
					APPLICATION_RUN_SUBSTATE_NONE);
}

/**
 * @brief Exit of Init: stop the self-test timeout.
 *
 * @param object State machine context.
 */
static void application_state_init_exit(void *object)
{
	ARG_UNUSED(object);
	(void)module_runtime_delayable_work_cancel(&application_self_test_work);
}

/**
 * @brief Report an update that the bootloader reverted before this start-up: log and event.
 *
 * @param report Report of the bootloader on the last update.
 */
static void
application_state_machine_report_revert(const struct application_platform_update_report *report)
{
	const struct application_event_message message = {
		.type = APPLICATION_EVENT_TYPE_UPDATE_REVERTED,
		.action = APPLICATION_GESTURE_ACTION_NONE,
		.image_version_known = report->version_known,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
		.image_version = report->version,
	};

	if (!report->reverted) {
		return;
	}

	if (report->version_known) {
		LOG_WRN("Update v%u.%u.%u+%u reverted by the bootloader", report->version.major,
			report->version.minor, report->version.revision,
			report->version.build_number);
	} else {
		LOG_WRN("Update reverted by the bootloader, version unknown");
	}

	application_state_machine_publish_event(&message);
}

/**
 * @brief Tell whether a running service with a self-test has not reported it yet.
 *
 * @retval true  A self-test is pending.
 * @retval false Every running service with a self-test has reported it, or none runs.
 */
static bool application_state_machine_self_test_pending(void)
{
	for (size_t index = 0; index < ARRAY_SIZE(application_services); index++) {
		if (application_services[index].runs_self_test &&
		    !application_context.facts[index].self_test_done &&
		    (application_state_machine_running_service((enum application_service)index) !=
		     NULL)) {
			return true;
		}
	}

	return false;
}

/**
 * @brief Error codes of the running services whose self-test failed or was not reported.
 *
 * @return Error codes, one bit per enum application_error_code.
 */
static uint32_t application_state_machine_self_test_error_codes(void)
{
	uint32_t error_codes = 0U;

	for (size_t index = 0; index < ARRAY_SIZE(application_services); index++) {
		const struct application_service_facts *facts = &application_context.facts[index];

		if (!application_services[index].runs_self_test ||
		    (application_state_machine_running_service((enum application_service)index) ==
		     NULL)) {
			continue;
		}

		if (!facts->self_test_done || facts->unhealthy) {
			error_codes |= application_state_machine_error_code_bit(
				application_services[index].error_code);
		}
	}

	return error_codes;
}

/**
 * @brief Run state that matches the power source.
 *
 * @param context State machine context.
 *
 * @return APPLICATION_STATE_RUN_USB_POWERED or APPLICATION_STATE_RUN_BATTERY.
 */
static enum application_state
application_state_machine_run_state(const struct application_state_machine_context *context)
{
	return (context->power_source == POWER_SOURCE_USB) ? APPLICATION_STATE_RUN_USB_POWERED
							   : APPLICATION_STATE_RUN_BATTERY;
}

/**
 * @brief State that follows Init or an erase that failed: Error if an essential service is faulty,
 * otherwise Run.
 *
 * The services report their health while the application is in the other state, which does not
 * react to it.
 *
 * @param context State machine context.
 *
 * @return APPLICATION_STATE_ERROR or the Run state that matches the power source.
 */
static enum application_state
application_state_machine_operating_state(const struct application_state_machine_context *context)
{
	bool essential = false;

	(void)application_state_machine_health_error_codes(&essential);

	return essential ? APPLICATION_STATE_ERROR : application_state_machine_run_state(context);
}

/**
 * @brief Leave Init with a confirmed image: complete an erase of the user data that did not end, or
 * run.
 *
 * The application waits until the crypto service has looked for the marker of the erase, up to the
 * self-test timeout. Without an answer the start-up goes on: a marker found later starts the erase
 * from Run.
 *
 * @param context State machine context.
 */
static void
application_state_machine_check_confirmed_image(struct application_state_machine_context *context)
{
	if (context->startup_essential_failure) {
		application_state_machine_transition(context, APPLICATION_STATE_ERROR);
		return;
	}

	if (!context->erase_marker_checked &&
	    (application_state_machine_running_service(APPLICATION_SERVICE_CRYPTO) != NULL)) {
		if (!context->self_test_timed_out) {
			return;
		}
		LOG_WRN("Marker of an erase of the user data not looked for in time");
	}

	if (context->erase_marked) {
		LOG_WRN("Erase of the user data not completed: it starts again");
		application_state_machine_transition(context, APPLICATION_STATE_ERASE);
		return;
	}

	application_state_machine_transition(context,
					     application_state_machine_operating_state(context));
}

/**
 * @brief Leave Init with an image in test mode once its checks are known: confirm the image and
 * run, or revert it.
 *
 * The checks are the self-test of Init, the start of every module that is not quarantined, and
 * the self-test of the services that have one. The application waits for these until the
 * self-test timeout: a service that has not reported by then fails its self-test.
 *
 * @param context State machine context.
 */
static void application_state_machine_check_image_in_test_mode(
	struct application_state_machine_context *context)
{
	uint32_t error_codes;
	int result;

	if (context->startup_essential_failure || (context->startup.failed_modules != 0U)) {
		LOG_ERR("Image in test mode not confirmed: self-test %d, failed modules 0x%08x",
			context->startup.self_test_result, context->startup.failed_modules);
		application_state_machine_transition(context, APPLICATION_STATE_REVERT);
		return;
	}

	if (!context->self_test_timed_out && application_state_machine_self_test_pending()) {
		return;
	}

	error_codes = application_state_machine_self_test_error_codes();
	if (error_codes != 0U) {
		context->startup_error_codes |= error_codes;
		LOG_ERR("Image in test mode not confirmed: self-test of the services %s",
			context->self_test_timed_out ? "failed or not reported" : "failed");
		application_state_machine_transition(context, APPLICATION_STATE_REVERT);
		return;
	}

	result = application_platform_image_confirm();
	if (result < 0) {
		LOG_ERR("Cannot confirm the image (%d)", result);
	} else {
		LOG_INF("Image in test mode confirmed");
	}

	application_state_machine_transition(context, application_state_machine_run_state(context));
}

/**
 * @brief Run of Init: leave Init with the result of the start-up sequence.
 *
 * A confirmed image goes to Error after a failed self-test or essential module, otherwise to Run,
 * or to Erase to complete an erase of the user data
 * (application_state_machine_check_confirmed_image()). An image in test mode is confirmed and runs
 * once its checks pass, and is reverted otherwise
 * (application_state_machine_check_image_in_test_mode()). An update that the bootloader reverted
 * before this start-up is reported first.
 *
 * @param object State machine context.
 *
 * @return SMF_EVENT_HANDLED.
 */
static enum smf_state_result application_state_init_run(void *object)
{
	struct application_state_machine_context *context = object;

	switch (context->event) {
	case APPLICATION_STATE_MACHINE_EVENT_STARTUP_COMPLETED:
		application_state_machine_report_revert(&context->startup.update_report);
		(void)module_runtime_delayable_work_reschedule(
			&application_self_test_work,
			K_MSEC(CONFIG_TESSERA_APPLICATION_SELF_TEST_TIMEOUT_MS));
		break;
	case APPLICATION_STATE_MACHINE_EVENT_SELF_TEST_TIMEOUT:
		context->self_test_timed_out = true;
		break;
	case APPLICATION_STATE_MACHINE_EVENT_SELF_TEST_CHANGED:
	case APPLICATION_STATE_MACHINE_EVENT_HEALTH_CHANGED:
	case APPLICATION_STATE_MACHINE_EVENT_ERASE_MARKER_CHANGED:
		break;
	default:
		return SMF_EVENT_HANDLED;
	}

	if (context->startup.image_confirmed) {
		application_state_machine_check_confirmed_image(context);
	} else {
		application_state_machine_check_image_in_test_mode(context);
	}

	return SMF_EVENT_HANDLED;
}

/**
 * @brief Run of Run, after its substates: reboot request, faults of essential services, and erase
 * of the user data.
 *
 * An erase starts on the request that the user confirmed, or when the crypto service finds the
 * marker of one that did not end: with an image that was in test mode it looks for it in Run.
 *
 * @param object State machine context.
 *
 * @return SMF_EVENT_HANDLED.
 */
static enum smf_state_result application_state_run_run(void *object)
{
	struct application_state_machine_context *context = object;
	bool essential = false;

	switch (context->event) {
	case APPLICATION_STATE_MACHINE_EVENT_REBOOT_REQUEST:
		application_state_machine_transition(context, APPLICATION_STATE_REBOOT);
		break;
	case APPLICATION_STATE_MACHINE_EVENT_HEALTH_CHANGED:
		(void)application_state_machine_health_error_codes(&essential);
		if (essential) {
			application_state_machine_transition(context, APPLICATION_STATE_ERROR);
		}
		break;
	case APPLICATION_STATE_MACHINE_EVENT_ERASE_REQUEST:
		application_state_machine_transition(context, APPLICATION_STATE_ERASE);
		break;
	case APPLICATION_STATE_MACHINE_EVENT_ERASE_MARKER_CHANGED:
		if (context->erase_marked) {
			LOG_WRN("Erase of the user data not completed: it starts again");
			application_state_machine_transition(context, APPLICATION_STATE_ERASE);
		}
		break;
	default:
		break;
	}

	return SMF_EVENT_HANDLED;
}

/**
 * @brief Entry of Run, from Init or from an aborted SystemOff: the stable-boot time of the fault
 * records starts.
 *
 * @param object State machine context.
 */
static void application_state_run_entry(void *object)
{
	ARG_UNUSED(object);
	application_platform_run_state_set(true);
}

/**
 * @brief Exit of Run: the boot is not stable while the application is in another state.
 *
 * @param object State machine context.
 */
static void application_state_run_exit(void *object)
{
	ARG_UNUSED(object);
	application_platform_run_state_set(false);
}

/**
 * @brief Entry of Run.UsbPowered.
 *
 * @param object State machine context.
 */
static void application_state_run_usb_powered_entry(void *object)
{
	ARG_UNUSED(object);
	application_state_machine_enter(APPLICATION_LIFECYCLE_STATE_RUN,
					APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/**
 * @brief Run of Run.UsbPowered: bootloader request and loss of VBUS.
 *
 * @param object State machine context.
 *
 * @return SMF_EVENT_HANDLED, or SMF_EVENT_PROPAGATE for the events handled by Run.
 */
static enum smf_state_result application_state_run_usb_powered_run(void *object)
{
	struct application_state_machine_context *context = object;

	switch (context->event) {
	case APPLICATION_STATE_MACHINE_EVENT_BOOTLOADER_REQUEST:
		application_state_machine_transition(context, APPLICATION_STATE_ENTER_BOOTLOADER);
		return SMF_EVENT_HANDLED;
	case APPLICATION_STATE_MACHINE_EVENT_POWER_SOURCE_CHANGED:
		if (context->power_source != POWER_SOURCE_USB) {
			application_state_machine_transition(context,
							     APPLICATION_STATE_RUN_BATTERY);
		}
		return SMF_EVENT_HANDLED;
	default:
		return SMF_EVENT_PROPAGATE;
	}
}

/**
 * @brief Entry of Run.Battery.
 *
 * @param object State machine context.
 */
static void application_state_run_battery_entry(void *object)
{
	ARG_UNUSED(object);
	application_state_machine_enter(APPLICATION_LIFECYCLE_STATE_RUN,
					APPLICATION_RUN_SUBSTATE_BATTERY);
}

/**
 * @brief Run of Run.Battery: deep sleep, VBUS detection, and bootloader requests ignored.
 *
 * @param object State machine context.
 *
 * @return SMF_EVENT_HANDLED, or SMF_EVENT_PROPAGATE for the events handled by Run.
 */
static enum smf_state_result application_state_run_battery_run(void *object)
{
	struct application_state_machine_context *context = object;

	switch (context->event) {
	case APPLICATION_STATE_MACHINE_EVENT_DEEP_SLEEP_REQUEST:
	case APPLICATION_STATE_MACHINE_EVENT_INACTIVITY_TIMEOUT:
		context->system_off_return_state = APPLICATION_STATE_RUN_BATTERY;
		application_state_machine_transition(context, APPLICATION_STATE_SYSTEM_OFF);
		return SMF_EVENT_HANDLED;
	case APPLICATION_STATE_MACHINE_EVENT_POWER_SOURCE_CHANGED:
		if (context->power_source == POWER_SOURCE_USB) {
			application_state_machine_transition(context,
							     APPLICATION_STATE_RUN_USB_POWERED);
		}
		return SMF_EVENT_HANDLED;
	case APPLICATION_STATE_MACHINE_EVENT_BOOTLOADER_REQUEST:
		LOG_INF("Bootloader request ignored on battery");
		return SMF_EVENT_HANDLED;
	default:
		return SMF_EVENT_PROPAGATE;
	}
}

/**
 * @brief Entry of Error. Error always shows an error code.
 *
 * @param object State machine context.
 */
static void application_state_error_entry(void *object)
{
	struct application_state_machine_context *context = object;

	if (application_state_machine_error_code() == APPLICATION_ERROR_CODE_NONE) {
		context->startup_error_codes |= BIT(APPLICATION_ERROR_CODE_UNATTRIBUTABLE);
	}

	application_state_machine_enter(APPLICATION_LIFECYCLE_STATE_ERROR,
					APPLICATION_RUN_SUBSTATE_NONE);
}

/**
 * @brief Run of Error: left only by a reboot or bootloader request, or by deep sleep.
 *
 * @param object State machine context.
 *
 * @return SMF_EVENT_HANDLED.
 */
static enum smf_state_result application_state_error_run(void *object)
{
	struct application_state_machine_context *context = object;
	const bool usb_powered = (context->power_source == POWER_SOURCE_USB);

	switch (context->event) {
	case APPLICATION_STATE_MACHINE_EVENT_BOOTLOADER_REQUEST:
		if (usb_powered) {
			application_state_machine_transition(context,
							     APPLICATION_STATE_ENTER_BOOTLOADER);
		} else {
			LOG_INF("Bootloader request ignored on battery");
		}
		break;
	case APPLICATION_STATE_MACHINE_EVENT_REBOOT_REQUEST:
		application_state_machine_transition(context, APPLICATION_STATE_REBOOT);
		break;
	case APPLICATION_STATE_MACHINE_EVENT_DEEP_SLEEP_REQUEST:
	case APPLICATION_STATE_MACHINE_EVENT_INACTIVITY_TIMEOUT:
		if (!usb_powered) {
			context->system_off_return_state = APPLICATION_STATE_ERROR;
			application_state_machine_transition(context, APPLICATION_STATE_SYSTEM_OFF);
		}
		break;
	default:
		break;
	}

	return SMF_EVENT_HANDLED;
}

/**
 * @brief Result of the service that erases a part.
 *
 * @param description Part.
 *
 * @return USER_DATA_ERASE_RESULT_DONE for a service that the image does not have,
 *         USER_DATA_ERASE_RESULT_FAILED for one that is not running (quarantined, or its start
 *         failed), otherwise the result that it reported.
 */
static enum user_data_erase_result
application_state_machine_erase_result(const struct application_erase_part_description *description)
{
	if (module_runtime_get_by_name(application_services[description->service].name) == NULL) {
		return USER_DATA_ERASE_RESULT_DONE;
	}

	if (application_state_machine_running_service(description->service) == NULL) {
		return USER_DATA_ERASE_RESULT_FAILED;
	}

	return application_context.facts[description->service].erase_result;
}

/**
 * @brief Add the failed parts of the current step of the erase, once the step has ended.
 *
 * @param context State machine context.
 * @param timed_out The time of the step is over: a service without a result has failed.
 *
 * @retval true  The step has ended.
 * @retval false A service has not reported yet: nothing changed.
 */
static bool
application_state_machine_erase_step_ended(struct application_state_machine_context *context,
					   bool timed_out)
{
	uint8_t failed_parts = 0U;

	ARRAY_FOR_EACH_PTR(application_erase_parts, description) {
		enum user_data_erase_result result;

		if (description->step != context->erase_step) {
			continue;
		}

		result = application_state_machine_erase_result(description);
		if ((result == USER_DATA_ERASE_RESULT_NONE) && !timed_out) {
			return false;
		}

		if (result != USER_DATA_ERASE_RESULT_DONE) {
			LOG_ERR("%s did not erase the user data (%s)",
				application_services[description->service].name,
				(result == USER_DATA_ERASE_RESULT_NONE) ? "no answer" : "failed");
			failed_parts |= (uint8_t)BIT(description->part);
		}
	}

	context->erase_failed_parts |= failed_parts;

	return true;
}

/**
 * @brief Start a step of the erase: forget the results of its services, start its time and publish
 * it.
 *
 * @param context State machine context.
 * @param step Step.
 */
static void
application_state_machine_start_erase_step(struct application_state_machine_context *context,
					   enum user_data_erase_step step)
{
	const int time_ms = (step == USER_DATA_ERASE_STEP_COMPLETED)
				    ? CONFIG_TESSERA_APPLICATION_ERASE_COMPLETED_TIME_MS
				    : CONFIG_TESSERA_APPLICATION_ERASE_STEP_TIMEOUT_MS;

	ARRAY_FOR_EACH_PTR(application_erase_parts, description) {
		if (description->step == step) {
			context->facts[description->service].erase_result =
				USER_DATA_ERASE_RESULT_NONE;
		}
	}

	LOG_INF("Erase of the user data: step %d", (int)step);
	context->erase_step = step;
	(void)module_runtime_delayable_work_reschedule(&application_erase_work, K_MSEC(time_ms));
	application_state_machine_enter(APPLICATION_LIFECYCLE_STATE_ERASE,
					APPLICATION_RUN_SUBSTATE_NONE);
}

/**
 * @brief Entry of Erase: the first step.
 *
 * @param object State machine context.
 */
static void application_state_erase_entry(void *object)
{
	struct application_state_machine_context *context = object;

	context->erase_failed_parts = 0U;
	application_state_machine_start_erase_step(context, USER_DATA_ERASE_STEP_BEGIN);
}

/**
 * @brief Go on after a step of the erase that has ended: start the next step or leave Erase.
 *
 * Without the marker the first step erased nothing, and the erase does not start. The fault record
 * goes before the marker. After the last step, Erase waits in the completed step if every part is
 * erased; otherwise the device goes back to its normal operation, where the host reads the failed
 * parts and the user may erase again.
 *
 * @param context State machine context.
 */
static void
application_state_machine_erase_next_step(struct application_state_machine_context *context)
{
	switch (context->erase_step) {
	case USER_DATA_ERASE_STEP_BEGIN:
		if ((context->erase_failed_parts != 0U) && !context->erase_marked) {
			LOG_ERR("Erase of the user data not started: nothing erased");
			context->erase_failed_parts = USER_DATA_ERASE_PARTS_ALL;
			application_state_machine_transition(
				context, application_state_machine_operating_state(context));
			break;
		}
		application_state_machine_start_erase_step(context, USER_DATA_ERASE_STEP_SERVICES);
		break;
	case USER_DATA_ERASE_STEP_SERVICES:
		application_state_machine_start_erase_step(context, USER_DATA_ERASE_STEP_STORAGE);
		break;
	case USER_DATA_ERASE_STEP_STORAGE:
		application_platform_fault_erase();
		application_state_machine_start_erase_step(context, USER_DATA_ERASE_STEP_END);
		break;
	default:
		if (context->erase_failed_parts == 0U) {
			LOG_INF("User data erased");
			application_state_machine_start_erase_step(context,
								   USER_DATA_ERASE_STEP_COMPLETED);
			break;
		}
		LOG_ERR("Erase of the user data incomplete: failed parts 0x%02x",
			context->erase_failed_parts);
		application_state_machine_transition(
			context, application_state_machine_operating_state(context));
		break;
	}
}

/**
 * @brief Run of Erase: go through the steps as the services report. Every other event is ignored,
 * also the requests to reboot: the erase ends first.
 *
 * @param object State machine context.
 *
 * @return SMF_EVENT_HANDLED.
 */
static enum smf_state_result application_state_erase_run(void *object)
{
	struct application_state_machine_context *context = object;
	const bool timed_out = (context->event == APPLICATION_STATE_MACHINE_EVENT_ERASE_TIMEOUT);

	if (!timed_out &&
	    (context->event != APPLICATION_STATE_MACHINE_EVENT_ERASE_RESULT_CHANGED)) {
		return SMF_EVENT_HANDLED;
	}

	if (context->erase_step == USER_DATA_ERASE_STEP_COMPLETED) {
		if (timed_out) {
			application_state_machine_transition(context, APPLICATION_STATE_REBOOT);
		}
		return SMF_EVENT_HANDLED;
	}

	if (application_state_machine_erase_step_ended(context, timed_out)) {
		application_state_machine_erase_next_step(context);
	}

	return SMF_EVENT_HANDLED;
}

/**
 * @brief Exit of Erase: no step. The failed parts stay for the host.
 *
 * @param object State machine context.
 */
static void application_state_erase_exit(void *object)
{
	struct application_state_machine_context *context = object;

	context->erase_step = USER_DATA_ERASE_STEP_NONE;
	(void)module_runtime_delayable_work_cancel(&application_erase_work);
}

/**
 * @brief Entry of Shutdown, before the transient substate: start the quiesce timeout.
 *
 * @param object State machine context.
 */
static void application_state_shutdown_entry(void *object)
{
	struct application_state_machine_context *context = object;

	context->shutdown_completed = false;
	(void)module_runtime_delayable_work_schedule(
		&application_quiesce_work,
		K_MSEC(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT)));
}

/**
 * @brief Run of Shutdown: wait for the services to quiesce, bounded by the quiesce timeout.
 *
 * On timeout a reboot proceeds, and System OFF is aborted: the fault is recorded and the state
 * machine returns to the previous state.
 *
 * @param object State machine context.
 *
 * @return SMF_EVENT_HANDLED: every other event is ignored.
 */
static enum smf_state_result application_state_shutdown_run(void *object)
{
	struct application_state_machine_context *context = object;

	switch (context->event) {
	case APPLICATION_STATE_MACHINE_EVENT_QUIESCE_CHANGED:
		application_state_machine_quiesce_check();
		break;
	case APPLICATION_STATE_MACHINE_EVENT_QUIESCE_TIMEOUT:
		if (context->lifecycle_state == APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF) {
			application_platform_quiesce_failed();
			application_state_machine_transition(context,
							     context->system_off_return_state);
		} else {
			LOG_WRN("Services did not quiesce: rebooting anyway");
			application_state_machine_shutdown_complete();
		}
		break;
	default:
		break;
	}

	return SMF_EVENT_HANDLED;
}

/**
 * @brief Exit of Shutdown, after an aborted System OFF: stop the quiesce timeout.
 *
 * @param object State machine context.
 */
static void application_state_shutdown_exit(void *object)
{
	ARG_UNUSED(object);
	(void)module_runtime_delayable_work_cancel(&application_quiesce_work);
}

/**
 * @brief Enter a transient state: publish it, so that the services quiesce, then check them.
 *
 * @param lifecycle_state Transient lifecycle state.
 * @param reboot_target   Image booted at the end, except in SystemOff.
 */
static void
application_state_machine_enter_transient(enum application_lifecycle_state lifecycle_state,
					  enum application_platform_reboot_target reboot_target)
{
	application_context.reboot_target = reboot_target;
	application_state_machine_enter(lifecycle_state, APPLICATION_RUN_SUBSTATE_NONE);
	application_state_machine_quiesce_check();
}

/**
 * @brief Entry of Revert.
 *
 * @param object State machine context.
 */
static void application_state_revert_entry(void *object)
{
	ARG_UNUSED(object);
	application_state_machine_enter_transient(APPLICATION_LIFECYCLE_STATE_REVERT,
						  APPLICATION_PLATFORM_REBOOT_TARGET_APPLICATION);
}

/**
 * @brief Entry of Reboot.
 *
 * @param object State machine context.
 */
static void application_state_reboot_entry(void *object)
{
	ARG_UNUSED(object);
	application_state_machine_enter_transient(APPLICATION_LIFECYCLE_STATE_REBOOT,
						  APPLICATION_PLATFORM_REBOOT_TARGET_APPLICATION);
}

/**
 * @brief Entry of EnterBootloader.
 *
 * @param object State machine context.
 */
static void application_state_enter_bootloader_entry(void *object)
{
	ARG_UNUSED(object);
	application_platform_record_event(SECURITY_LOG_EVENT_BOOTLOADER_REQUEST, 0U, 0U, 0U);
	application_state_machine_enter_transient(APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
						  APPLICATION_PLATFORM_REBOOT_TARGET_BOOTLOADER);
}

/**
 * @brief Entry of SystemOff.
 *
 * @param object State machine context.
 */
static void application_state_system_off_entry(void *object)
{
	ARG_UNUSED(object);
	application_state_machine_enter_transient(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
						  APPLICATION_PLATFORM_REBOOT_TARGET_APPLICATION);
}

/* clang-format off */
static const struct smf_state application_states[APPLICATION_STATE_COUNT] = {
	[APPLICATION_STATE_INIT] = SMF_CREATE_STATE(
		application_state_init_entry, application_state_init_run,
		application_state_init_exit, NULL, NULL),
	[APPLICATION_STATE_RUN] = SMF_CREATE_STATE(
		application_state_run_entry, application_state_run_run,
		application_state_run_exit, NULL, NULL),
	[APPLICATION_STATE_RUN_USB_POWERED] = SMF_CREATE_STATE(
		application_state_run_usb_powered_entry, application_state_run_usb_powered_run,
		NULL, &application_states[APPLICATION_STATE_RUN], NULL),
	[APPLICATION_STATE_RUN_BATTERY] = SMF_CREATE_STATE(
		application_state_run_battery_entry, application_state_run_battery_run,
		NULL, &application_states[APPLICATION_STATE_RUN], NULL),
	[APPLICATION_STATE_ERROR] = SMF_CREATE_STATE(
		application_state_error_entry, application_state_error_run, NULL, NULL, NULL),
	[APPLICATION_STATE_ERASE] = SMF_CREATE_STATE(
		application_state_erase_entry, application_state_erase_run,
		application_state_erase_exit, NULL, NULL),
	[APPLICATION_STATE_SHUTDOWN] = SMF_CREATE_STATE(
		application_state_shutdown_entry, application_state_shutdown_run,
		application_state_shutdown_exit, NULL, NULL),
	[APPLICATION_STATE_REVERT] = SMF_CREATE_STATE(
		application_state_revert_entry, NULL, NULL,
		&application_states[APPLICATION_STATE_SHUTDOWN], NULL),
	[APPLICATION_STATE_REBOOT] = SMF_CREATE_STATE(
		application_state_reboot_entry, NULL, NULL,
		&application_states[APPLICATION_STATE_SHUTDOWN], NULL),
	[APPLICATION_STATE_ENTER_BOOTLOADER] = SMF_CREATE_STATE(
		application_state_enter_bootloader_entry, NULL, NULL,
		&application_states[APPLICATION_STATE_SHUTDOWN], NULL),
	[APPLICATION_STATE_SYSTEM_OFF] = SMF_CREATE_STATE(
		application_state_system_off_entry, NULL, NULL,
		&application_states[APPLICATION_STATE_SHUTDOWN], NULL),
};
/* clang-format on */

/**
 * @brief Inactivity timer: the device has been inactive for the inactivity timeout.
 *
 * @param work Inactivity work item.
 */
static void application_state_machine_inactivity_expired(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);
	application_context.inactivity_running = false;
	application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_INACTIVITY_TIMEOUT);
}

/**
 * @brief Quiesce timer: the services did not quiesce within the quiesce timeout.
 *
 * @param work Quiesce work item.
 */
static void application_state_machine_quiesce_expired(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);
	application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_QUIESCE_TIMEOUT);
}

/**
 * @brief Self-test timer: the services did not report their self-test within the self-test
 * timeout.
 *
 * @param work Self-test work item.
 */
static void application_state_machine_self_test_expired(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);
	application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_SELF_TEST_TIMEOUT);
}

/**
 * @brief Erase timer: the time of the current step of the erase is over.
 *
 * @param work Erase work item.
 */
static void application_state_machine_erase_expired(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);
	application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_ERASE_TIMEOUT);
}

/**
 * @brief Confirmation timer: no gesture confirmed or rejected the pending request in time.
 *
 * @param work Confirmation work item.
 */
static void
application_state_machine_confirmation_expired(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);
	application_state_machine_end_confirmation(APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
						   APPLICATION_GESTURE_ACTION_NONE);
	application_state_machine_publish();
}

/**
 * @brief Upload window timer: the window closes.
 *
 * @param work Upload window work item.
 */
static void
application_state_machine_upload_window_expired(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);
	application_state_machine_close_upload_window("timeout");
	application_state_machine_publish();
}

/**
 * @brief Access window timer: the access window of the management interface closes.
 *
 * @param work Access window work item.
 */
static void
application_state_machine_access_window_expired(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);
	application_state_machine_close_access_window("timeout");
	application_state_machine_publish();
}

/**
 * @brief Record the start-up faults: failed and quarantined modules, failed self-test, faults
 * that no module caused.
 *
 * @param result Result of the start-up sequence.
 */
static void
application_state_machine_record_startup_faults(const struct application_startup_result *result)
{
	const uint32_t faulty_modules = result->failed_modules | result->quarantined_modules;

	if ((result->self_test_result < 0) || result->unattributable_faults_exceeded) {
		application_context.startup_essential_failure = true;
		application_context.startup_error_codes |=
			BIT(APPLICATION_ERROR_CODE_UNATTRIBUTABLE);
	}

	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		const enum application_error_code error_code =
			application_state_machine_module_error_code(module->name);

		if ((faulty_modules & BIT(module_runtime_index(module))) == 0U) {
			continue;
		}

		application_context.startup_error_codes |=
			application_state_machine_error_code_bit(error_code);

		if (module->essential) {
			application_context.startup_essential_failure = true;
		}
	}
}

/**
 * @brief Start the state machine in Init and apply the result of the start-up sequence.
 *
 * Resets every fact and timer, so it may be called again to restart the state machine.
 *
 * @param result Result of the start-up sequence.
 */
void application_state_machine_start(const struct application_startup_result *result)
{
	__ASSERT_NO_MSG(result != NULL);

	(void)module_runtime_delayable_work_cancel(&application_inactivity_work);
	(void)module_runtime_delayable_work_cancel(&application_quiesce_work);
	(void)module_runtime_delayable_work_cancel(&application_confirmation_work);
	(void)module_runtime_delayable_work_cancel(&application_upload_window_work);
	(void)module_runtime_delayable_work_cancel(&application_access_window_work);
	(void)module_runtime_delayable_work_cancel(&application_self_test_work);
	(void)module_runtime_delayable_work_cancel(&application_erase_work);
	module_runtime_delayable_work_init(&application_inactivity_work,
					   MODULE_RUNTIME_GET(application),
					   application_state_machine_inactivity_expired);
	module_runtime_delayable_work_init(&application_quiesce_work,
					   MODULE_RUNTIME_GET(application),
					   application_state_machine_quiesce_expired);
	module_runtime_delayable_work_init(&application_confirmation_work,
					   MODULE_RUNTIME_GET(application),
					   application_state_machine_confirmation_expired);
	module_runtime_delayable_work_init(&application_upload_window_work,
					   MODULE_RUNTIME_GET(application),
					   application_state_machine_upload_window_expired);
	module_runtime_delayable_work_init(&application_access_window_work,
					   MODULE_RUNTIME_GET(application),
					   application_state_machine_access_window_expired);
	module_runtime_delayable_work_init(&application_self_test_work,
					   MODULE_RUNTIME_GET(application),
					   application_state_machine_self_test_expired);
	module_runtime_delayable_work_init(&application_erase_work, MODULE_RUNTIME_GET(application),
					   application_state_machine_erase_expired);

	(void)memset(&application_context, 0, sizeof(application_context));
	application_context.startup = *result;
	application_context.power_source = result->power_source;
	application_state_machine_record_startup_faults(result);

	smf_set_initial(SMF_CTX(&application_context), &application_states[APPLICATION_STATE_INIT]);
	application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_STARTUP_COMPLETED);
}

/**
 * @brief Update the facts of a service and run the events of the changed facts.
 *
 * @param service        Service that reported its state.
 * @param healthy        The service reports no unrecoverable fault.
 * @param quiesced       The service reports that it is quiesced.
 * @param self_test_done The service reports that its self-test of Init has run.
 */
static void application_state_machine_on_service_state(enum application_service service,
						       bool healthy, bool quiesced,
						       bool self_test_done)
{
	struct application_service_facts *facts = &application_context.facts[service];
	const bool health_changed = (facts->unhealthy == healthy);
	const bool quiesce_changed = (facts->quiesced != quiesced);
	const bool self_test_changed = (facts->self_test_done != self_test_done);

	facts->unhealthy = !healthy;
	facts->quiesced = quiesced;
	facts->self_test_done = self_test_done;

	if (health_changed) {
		application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_HEALTH_CHANGED);
	}

	if (quiesce_changed) {
		application_state_machine_run_event(
			APPLICATION_STATE_MACHINE_EVENT_QUIESCE_CHANGED);
	}

	if (self_test_changed) {
		application_state_machine_run_event(
			APPLICATION_STATE_MACHINE_EVENT_SELF_TEST_CHANGED);
	}

	if (!health_changed && !quiesce_changed && !self_test_changed) {
		application_state_machine_inactivity_update(false);
	}
}

/**
 * @brief Update the result of a service in the current step of the erase of the user data, and run
 * the event if it changed.
 *
 * @param service Service that reported its state.
 * @param result Result, USER_DATA_ERASE_RESULT_NONE before the end.
 */
static void application_state_machine_on_erase_result(enum application_service service,
						      enum user_data_erase_result result)
{
	struct application_service_facts *facts = &application_context.facts[service];

	if (facts->erase_result == result) {
		return;
	}

	facts->erase_result = result;
	application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_ERASE_RESULT_CHANGED);
}

/**
 * @brief Handle a message of power_state_channel.
 *
 * A change of the power source cancels the pending deep sleep, also in Error, which has no Run
 * substate to change.
 *
 * @param message Power source and charger state.
 */
void application_state_machine_on_power_state(const struct power_state_message *message)
{
	if (message->source == application_context.power_source) {
		return;
	}

	application_context.power_source = message->source;
	application_state_machine_cancel_deep_sleep("power source changed");
	application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_POWER_SOURCE_CHANGED);
}

/**
 * @brief Handle a message of ble_transport_state_channel.
 *
 * @param message BLE state, health and quiesce state.
 */
void application_state_machine_on_ble_transport_state(
	const struct ble_transport_state_message *message)
{
	application_context.ble_connected = (message->state == BLE_TRANSPORT_STATE_CONNECTED);
	application_state_machine_on_service_state(APPLICATION_SERVICE_BLE_TRANSPORT,
						   message->healthy, message->quiesced, false);
}

/**
 * @brief Handle a message of crypto_state_channel.
 *
 * The result of the service in the erase of the user data counts for its own step only: the service
 * takes part in the first step and in the last one.
 *
 * @param message Crypto activity, health, quiesce state, self-test of Init and erase of the user
 *                data.
 */
void application_state_machine_on_crypto_state(const struct crypto_state_message *message)
{
	const bool marker_changed =
		(message->erase_marker_checked && !application_context.erase_marker_checked) ||
		(message->erase_marked && !application_context.erase_marked);

	application_context.crypto_busy = (message->activity == CRYPTO_ACTIVITY_BUSY);
	application_context.erase_marker_checked = message->erase_marker_checked;
	application_context.erase_marked = message->erase_marked;
	application_state_machine_on_service_state(APPLICATION_SERVICE_CRYPTO, message->healthy,
						   message->quiesced, message->self_test_done);
	if (marker_changed) {
		application_state_machine_run_event(
			APPLICATION_STATE_MACHINE_EVENT_ERASE_MARKER_CHANGED);
	}
	application_state_machine_on_erase_result(
		APPLICATION_SERVICE_CRYPTO, (message->erase_step == application_context.erase_step)
						    ? message->erase_result
						    : USER_DATA_ERASE_RESULT_NONE);
}

/**
 * @brief Handle a message of nfc_state_channel.
 *
 * @param message NFC content health and quiesce state.
 */
void application_state_machine_on_nfc_state(const struct nfc_state_message *message)
{
	application_state_machine_on_service_state(APPLICATION_SERVICE_NFC, message->healthy,
						   message->quiesced, false);
	application_state_machine_on_erase_result(APPLICATION_SERVICE_NFC, message->erase_result);
}

/**
 * @brief Handle a message of settings_state_channel.
 *
 * @param message Settings health, quiesce state and self-test of Init.
 */
void application_state_machine_on_settings_state(const struct settings_state_message *message)
{
	application_state_machine_on_service_state(APPLICATION_SERVICE_SETTINGS, message->healthy,
						   message->quiesced, message->self_test_done);
	application_state_machine_on_erase_result(APPLICATION_SERVICE_SETTINGS,
						  message->erase_result);
}

/**
 * @brief Handle a message of led_state_channel.
 *
 * @param message LED health and quiesce state.
 */
void application_state_machine_on_led_state(const struct led_state_message *message)
{
	application_state_machine_on_service_state(APPLICATION_SERVICE_LED, message->healthy,
						   message->quiesced, false);
}

/**
 * @brief Handle a message of security_log_state_channel.
 *
 * @param message Security event log health and quiesce state.
 */
void application_state_machine_on_security_log_state(
	const struct security_log_state_message *message)
{
	application_state_machine_on_service_state(APPLICATION_SERVICE_SECURITY_LOG,
						   message->healthy, message->quiesced, false);
	application_state_machine_on_erase_result(APPLICATION_SERVICE_SECURITY_LOG,
						  message->erase_result);
}

/**
 * @brief Handle a message of parameter_change_channel: apply the new value of a parameter.
 *
 * The faults before quarantine and the stable-boot time go to the fault records. A new inactivity
 * timeout restarts a running inactivity timer. The quiesce timeout applies to the next quiesce.
 *
 * @param message Changed parameter.
 */
void application_state_machine_on_parameter_change(const struct parameter_change_message *message)
{
	switch (message->parameter) {
	case SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE:
	case SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME:
		application_platform_fault_parameters_set(
			settings_service_parameter_get(
				SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
			settings_service_parameter_get(
				SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME));
		break;
	case SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT:
		if (application_context.inactivity_running) {
			(void)module_runtime_delayable_work_cancel(&application_inactivity_work);
			application_context.inactivity_running = false;
		}
		application_state_machine_inactivity_update(false);
		break;
	default:
		break;
	}
}

/**
 * @brief Handle a message of nfc_event_channel: an RF event is an activity.
 *
 * @param message RF event.
 */
void application_state_machine_on_nfc_event(const struct nfc_event_message *message)
{
	ARG_UNUSED(message);
	application_state_machine_inactivity_update(true);
}

/**
 * @brief Name of a gesture action, for the log.
 *
 * @param action Gesture action.
 *
 * @return Name.
 */
static const char *application_state_machine_action_name(enum application_gesture_action action)
{
	switch (action) {
	case APPLICATION_GESTURE_ACTION_NONE:
		return "none";
	case APPLICATION_GESTURE_ACTION_CONFIRM:
		return "confirm";
	case APPLICATION_GESTURE_ACTION_REJECT:
		return "reject";
	case APPLICATION_GESTURE_ACTION_BLE_ADVERTISING_TOGGLE:
		return "BLE advertising on or off";
	case APPLICATION_GESTURE_ACTION_BLE_SCANNING_TOGGLE:
		return "BLE scanning on or off";
	case APPLICATION_GESTURE_ACTION_BOOTLOADER:
		return "bootloader";
	case APPLICATION_GESTURE_ACTION_DEEP_SLEEP:
		return "deep sleep";
	case APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0:
		return "type the password of slot 0";
	case APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_1:
		return "type the password of slot 1";
	case APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_2:
		return "type the password of slot 2";
	case APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_3:
		return "type the password of slot 3";
	default:
		return "unknown";
	}
}

/**
 * @brief Publish the outcome of a gesture on application_event_channel.
 *
 * @param type Accepted or refused.
 * @param action Action of the gesture.
 */
static void
application_state_machine_publish_gesture_outcome(enum application_event_type type,
						  enum application_gesture_action action)
{
	const struct application_event_message message = {
		.type = type,
		.action = action,
		.slot = APPLICATION_GESTURE_ACTION_TYPES_PASSWORD(action)
				? APPLICATION_GESTURE_ACTION_PASSWORD_SLOT(action)
				: 0U,
	};

	LOG_INF("Gesture %s: %s",
		(type == APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED) ? "accepted" : "refused",
		application_state_machine_action_name(action));

	application_state_machine_publish_event(&message);
}

/**
 * @brief Set the typing user mode, and publish the state if it changed.
 *
 * @param typing A password is being typed.
 */
static void application_state_machine_set_typing(bool typing)
{
	application_context.typing = typing;
	application_state_machine_publish();
}

/**
 * @brief Tell whether the USB device is configured by a host: not detached, attached or
 * suspended.
 *
 * @retval true  Configured, with or without a token session.
 * @retval false Not configured, or suspended.
 */
static bool application_state_machine_usb_configured(void)
{
	return (application_context.usb_state == USB_TRANSPORT_STATE_CONFIGURED) ||
	       (application_context.usb_state == USB_TRANSPORT_STATE_SESSION_OPEN);
}

/**
 * @brief Accept or refuse a password action, and start the typing user mode when accepted.
 *
 * The action is accepted when the host configured the USB device and the keyboard, and the
 * password keyboard service would type the slot. The outcome comes before the state, as for
 * the other actions.
 *
 * @param action Action that types a password.
 */
static void application_state_machine_type_password(enum application_gesture_action action)
{
	const uint8_t slot = APPLICATION_GESTURE_ACTION_PASSWORD_SLOT(action);

	if (!application_state_machine_usb_configured() ||
	    !application_context.password_keyboard_ready ||
	    ((application_context.password_typable_slots & BIT(slot)) == 0U)) {
		application_state_machine_publish_gesture_outcome(
			APPLICATION_EVENT_TYPE_GESTURE_REFUSED, action);
		return;
	}

	application_state_machine_publish_gesture_outcome(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
							  action);
	application_state_machine_set_typing(true);
}

/**
 * @brief Start an accepted deep sleep: now if the button of its gesture is released, otherwise at
 * the release of that button.
 *
 * System OFF arms the buttons as wake-up sources, so a button still held would wake the device at
 * once. The deep sleep waits for the release without blocking the application queue; a change of
 * the state or of the power source cancels it.
 *
 * @param button Button of the gesture.
 */
static void application_state_machine_start_deep_sleep(enum input_service_button button)
{
	if (application_context.buttons_held[button]) {
		application_context.deep_sleep_pending = true;
		application_context.deep_sleep_button = button;
		LOG_INF("Deep sleep at the release of the button");
		return;
	}

	application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_DEEP_SLEEP_REQUEST);
}

/**
 * @brief Run the action of a gesture and publish its outcome.
 *
 * The outcome comes first, so that LED shows "gesture accepted" before the state that follows.
 * Confirm and reject end the pending confirmation: its outcome is the outcome of the gesture. A
 * confirmed erase of the user data starts. The actions of the BLE switches are not available yet:
 * their gestures are refused.
 *
 * @param button Button of the gesture, valid for every action other than
 *               APPLICATION_GESTURE_ACTION_NONE.
 * @param action Action of the gesture.
 */
static void application_state_machine_run_gesture_action(enum input_service_button button,
							 enum application_gesture_action action)
{
	const bool erase_pending = (application_context.confirmation_request ==
				    APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE);

	switch (action) {
	case APPLICATION_GESTURE_ACTION_NONE:
		break;
	case APPLICATION_GESTURE_ACTION_CONFIRM:
		application_state_machine_end_confirmation(
			APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED, action);
		if (erase_pending) {
			application_state_machine_run_event(
				APPLICATION_STATE_MACHINE_EVENT_ERASE_REQUEST);
		} else {
			application_state_machine_publish();
		}
		break;
	case APPLICATION_GESTURE_ACTION_REJECT:
		application_state_machine_end_confirmation(
			APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED, action);
		application_state_machine_publish();
		break;
	case APPLICATION_GESTURE_ACTION_BOOTLOADER:
		application_state_machine_publish_gesture_outcome(
			APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED, action);
		application_state_machine_run_event(
			APPLICATION_STATE_MACHINE_EVENT_BOOTLOADER_REQUEST);
		break;
	case APPLICATION_GESTURE_ACTION_DEEP_SLEEP:
		application_state_machine_publish_gesture_outcome(
			APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED, action);
		application_state_machine_start_deep_sleep(button);
		break;
	case APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0:
	case APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_1:
	case APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_2:
	case APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_3:
		application_state_machine_type_password(action);
		break;
	default:
		application_state_machine_publish_gesture_outcome(
			APPLICATION_EVENT_TYPE_GESTURE_REFUSED, action);
		break;
	}
}

/**
 * @brief Follow a press phase of a button: whether the button is held, and the deep sleep that
 * waits for its release.
 *
 * @param button Button.
 * @param phase  Press phase.
 */
static void application_state_machine_on_press_phase(enum input_service_button button,
						     enum input_service_press_phase phase)
{
	if ((unsigned int)button >= (unsigned int)INPUT_SERVICE_BUTTON_COUNT) {
		return;
	}

	if (phase == INPUT_SERVICE_PRESS_PHASE_PRESSED) {
		application_context.buttons_held[button] = true;
	} else if (phase == INPUT_SERVICE_PRESS_PHASE_RELEASED) {
		application_context.buttons_held[button] = false;
		if (application_context.deep_sleep_pending &&
		    (application_context.deep_sleep_button == button)) {
			application_context.deep_sleep_pending = false;
			application_state_machine_run_event(
				APPLICATION_STATE_MACHINE_EVENT_DEEP_SLEEP_REQUEST);
		}
	} else {
		/* Long, discarded, extra-long: the button stays held. */
	}
}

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
	const struct input_service_event_message *message)
{
	struct application_gesture_map_context gesture_context;

	application_state_machine_inactivity_update(true);

	if (message->type == INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE) {
		application_state_machine_on_press_phase(message->button, message->phase);
		return;
	}

	gesture_context = (struct application_gesture_map_context){
		.power_source = application_context.power_source,
		.lifecycle_state = application_context.lifecycle_state,
		.confirmation_pending = (application_context.confirmation_requester !=
					 APPLICATION_CONFIRMATION_REQUESTER_NONE),
		.typing = application_context.typing,
	};

	application_state_machine_run_gesture_action(
		message->button,
		application_gesture_map(message->button, message->gesture, &gesture_context));
}

/**
 * @brief Handle the request that a requester announces in its state channel.
 *
 * Only a change of the announced request counts, so a requester announces
 * APPLICATION_CONFIRMATION_REQUEST_NONE after each outcome before it asks again. A new request
 * becomes the pending confirmation when none is pending and the application is in Run; outside
 * Run it is cancelled at once. While the request of another requester is pending it is answered
 * as busy: requesters check the pending confirmation before they announce, so only a request
 * announced in the meantime arrives here. A requester that withdraws its pending request ends it
 * without an outcome, and a requester that announces another request withdraws the previous one.
 *
 * @param requester Requester.
 * @param request   Announced request, APPLICATION_CONFIRMATION_REQUEST_NONE for none.
 */
static void
application_state_machine_on_announced_request(enum application_confirmation_requester requester,
					       enum application_confirmation_request request)
{
	if (request == application_context.announced_requests[requester]) {
		return;
	}

	application_context.announced_requests[requester] = request;

	if (application_context.confirmation_requester == requester) {
		LOG_INF("Confirmation withdrawn: %s",
			application_state_machine_request_name(
				application_context.confirmation_request));
		application_state_machine_clear_confirmation();
	}

	if (request == APPLICATION_CONFIRMATION_REQUEST_NONE) {
		application_state_machine_publish();
		return;
	}

	if (application_context.confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_NONE) {
		application_state_machine_publish_outcome(requester, request,
							  APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
							  APPLICATION_GESTURE_ACTION_NONE);
		return;
	}

	if (application_context.lifecycle_state != APPLICATION_LIFECYCLE_STATE_RUN) {
		application_state_machine_publish_outcome(
			requester, request, APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
			APPLICATION_GESTURE_ACTION_NONE);
		return;
	}

	application_context.confirmation_requester = requester;
	application_context.confirmation_request = request;
	(void)module_runtime_delayable_work_reschedule(
		&application_confirmation_work,
		K_SECONDS(CONFIG_TESSERA_APPLICATION_CONFIRMATION_TIMEOUT_S));
	LOG_INF("Confirmation pending: %s", application_state_machine_request_name(request));
	application_state_machine_publish();
}

/**
 * @brief Handle a message of usb_transport_state_channel.
 *
 * The typing user mode ends when the USB device is no longer configured. The request of the
 * management interface that waits for a confirmation is announced here.
 *
 * @param message State of the USB device.
 */
void application_state_machine_on_usb_transport_state(
	const struct usb_transport_state_message *message)
{
	application_context.usb_state = message->state;

	if (application_context.typing && !application_state_machine_usb_configured()) {
		application_state_machine_set_typing(false);
	}

	application_state_machine_on_announced_request(
		APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT, message->confirmation_request);
}

/**
 * @brief Handle a message of security_key_state_channel: the user presence request of the
 * security key is announced here, and a fault of its credentials gives its error code.
 *
 * @param message State of the security key service.
 */
void application_state_machine_on_security_key_state(
	const struct security_key_state_message *message)
{
	application_state_machine_on_announced_request(
		APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY, message->confirmation_request);
	application_state_machine_on_service_state(APPLICATION_SERVICE_SECURITY_KEY,
						   message->healthy, false, false);
	application_state_machine_on_erase_result(APPLICATION_SERVICE_SECURITY_KEY,
						  message->erase_result);
}

/**
 * @brief Handle a message of token_state_channel: the request of the token that waits for the
 * user is announced here, and a fault of the token gives its error code.
 *
 * The token is not essential: Run goes on degraded, and the other services keep using the secure
 * element.
 *
 * @param message State of the token service.
 */
void application_state_machine_on_token_state(const struct token_state_message *message)
{
	application_state_machine_on_announced_request(APPLICATION_CONFIRMATION_REQUESTER_TOKEN,
						       message->confirmation_request);
	application_state_machine_on_service_state(APPLICATION_SERVICE_TOKEN, message->healthy,
						   false, false);
	application_state_machine_on_erase_result(APPLICATION_SERVICE_TOKEN, message->erase_result);
}

/**
 * @brief Handle a message of password_state_channel.
 *
 * Keeps whether the keyboard is ready and which slots a password gesture would type. A fault of
 * the password area gives its error code: the service is not essential, so Run goes on degraded,
 * and the other services keep using the secure element.
 *
 * @param message State of the password keyboard service.
 */
void application_state_machine_on_password_state(const struct password_state_message *message)
{
	application_context.password_keyboard_ready = message->keyboard_ready;
	application_context.password_typable_slots = message->typable_slots;
	application_state_machine_on_service_state(APPLICATION_SERVICE_PASSWORD, message->healthy,
						   false, false);
	application_state_machine_on_erase_result(APPLICATION_SERVICE_PASSWORD,
						  message->erase_result);
}

/**
 * @brief Handle a message of password_event_channel: the typing user mode ends.
 *
 * @param message Outcome of a password gesture.
 */
void application_state_machine_on_password_event(const struct password_event_message *message)
{
	if (message->type == PASSWORD_EVENT_TYPE_TYPED) {
		LOG_INF("Password of slot %u typed", message->slot);
	} else {
		LOG_WRN("Password of slot %u not typed (%d)", message->slot, message->result);
	}

	if (application_context.typing) {
		application_state_machine_set_typing(false);
	}
}

/**
 * @brief Handle a message of management_request_channel.
 *
 * @param message Request of the management interface.
 */
void application_state_machine_on_management_request(
	const struct management_request_message *message)
{
	switch (message->request) {
	case MANAGEMENT_REQUEST_ENTER_BOOTLOADER:
		application_state_machine_run_event(
			APPLICATION_STATE_MACHINE_EVENT_BOOTLOADER_REQUEST);
		break;
	case MANAGEMENT_REQUEST_REBOOT:
		application_state_machine_run_event(APPLICATION_STATE_MACHINE_EVENT_REBOOT_REQUEST);
		break;
	case MANAGEMENT_REQUEST_UPLOAD_COMPLETED:
		application_state_machine_record_upload();
		application_state_machine_close_upload_window("upload completed");
		application_state_machine_publish();
		break;
	case MANAGEMENT_REQUEST_ACCESS_WINDOW_CLOSE:
		application_state_machine_close_access_window("closed by the host");
		application_state_machine_publish();
		break;
	default:
		break;
	}
}
