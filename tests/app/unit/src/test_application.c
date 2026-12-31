/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the application: start-up sequence, state machine and its zbus wiring.
 *
 * The suite builds the application sources with the platform hooks replaced by fakes, and
 * defines empty modules with the names of the services, so that their health and quiesce state
 * count. The runtime parameters keep their defaults unless a test changes the values in use of
 * the settings service. Each test acts as the services: it publishes on
 * their channels and checks the application states published on application_state_channel.
 *
 * The suite setup runs the real start-up sequence once. Each test then restarts the state
 * machine with the start-up result it needs.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/fff.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/ble_transport.h>
#include <tessera/crypto.h>
#include <tessera/fault.h>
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
#include <tessera/user_data_erase.h>

#include "application_platform.h"
#include "application_state_machine.h"
#include "application_update.h"
#include "settings_service_internal.h"

#define TEST_SERVICE_QUEUE_PRIORITY    6
#define TEST_SERVICE_QUEUE_STACK_SIZE  1024
#define TEST_SERVICE_JOB_TIME_LIMIT_MS 500
#define TEST_PUBLISH_TIMEOUT           K_MSEC(100)
#define TEST_RECORDED_STATES_MAX       16
#define TEST_RECORDED_EVENTS_MAX       8

/* Deep-sleep gesture of the gesture map on battery, and its button. */
#define TEST_DEEP_SLEEP_BUTTON  INPUT_SERVICE_BUTTON_USER
#define TEST_DEEP_SLEEP_GESTURE INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS
/* The button that does not make the deep-sleep gesture. */
#define TEST_OTHER_BUTTON       INPUT_SERVICE_BUTTON_BOOT

/* Past the quiesce timeout and the inactivity timeout of prj.conf. */
#define TEST_AFTER_QUIESCE_TIMEOUT K_MSEC(CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS + 100)
#define TEST_AFTER_INACTIVITY_TIMEOUT                                                              \
	K_MSEC((CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S * 1000) + 100)
#define TEST_BEFORE_INACTIVITY_TIMEOUT                                                             \
	K_MSEC((CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S * 1000) * 7 / 10)

/* Past the self-test timeout of an image in test mode of prj.conf. */
#define TEST_AFTER_SELF_TEST_TIMEOUT K_MSEC(CONFIG_TESSERA_APPLICATION_SELF_TEST_TIMEOUT_MS + 100)

/* Past the confirmation timeout and the upload window of prj.conf. */
#define TEST_AFTER_CONFIRMATION_TIMEOUT                                                            \
	K_MSEC((CONFIG_TESSERA_APPLICATION_CONFIRMATION_TIMEOUT_S * 1000) + 100)
#define TEST_AFTER_UPLOAD_WINDOW_TIMEOUT                                                           \
	K_MSEC((CONFIG_TESSERA_APPLICATION_UPLOAD_WINDOW_TIMEOUT_S * 1000) + 100)
#define TEST_AFTER_ACCESS_WINDOW_TIMEOUT                                                           \
	K_MSEC((CONFIG_TESSERA_APPLICATION_ACCESS_WINDOW_TIMEOUT_S * 1000) + 100)

/* Past the time limit of a step of the erase of the user data. */
#define TEST_AFTER_ERASE_STEP_TIMEOUT K_MSEC(CONFIG_TESSERA_APPLICATION_ERASE_STEP_TIMEOUT_MS + 100)

/* Past the completed step of the erase. */
#define TEST_AFTER_ERASE_COMPLETED K_MSEC(CONFIG_TESSERA_APPLICATION_ERASE_COMPLETED_TIME_MS + 100)

FAKE_VOID_FUNC(application_platform_take_update_report,
	       struct application_platform_update_report *);
FAKE_VALUE_FUNC(int, application_platform_self_test);
FAKE_VALUE_FUNC(bool, application_platform_image_is_confirmed);
FAKE_VALUE_FUNC(int, application_platform_image_confirm);
FAKE_VALUE_FUNC(uint32_t, application_platform_quarantined_modules);
FAKE_VALUE_FUNC(bool, application_platform_unattributable_faults_exceeded);
FAKE_VOID_FUNC(application_platform_run_state_set, bool);
FAKE_VOID_FUNC(application_platform_reboot, enum application_platform_reboot_target);
FAKE_VALUE_FUNC(int, application_platform_prepare_power_off);
FAKE_VOID_FUNC(application_platform_power_off);
FAKE_VOID_FUNC(application_platform_quiesce_failed);
FAKE_VOID_FUNC(application_platform_fault_parameters_set, uint32_t, uint32_t);
FAKE_VOID_FUNC(application_platform_fault_erase);
FAKE_VALUE_FUNC(uint32_t, application_platform_running_version);
FAKE_VALUE_FUNC(int, application_platform_secondary_image_version,
		struct application_image_version *);
FAKE_VOID_FUNC(application_platform_record_event, enum security_log_event_type, uint8_t, uint32_t,
	       uint32_t);
FAKE_VALUE_FUNC(int, application_platform_firmware_record_get, struct security_log_firmware *);
FAKE_VALUE_FUNC(int, application_platform_firmware_record_set,
		const struct security_log_firmware *);

/* Empty modules with the names of the services: crypto is essential, the others are not. */
MODULE_RUNTIME_DEFINE(crypto, 10, TEST_SERVICE_QUEUE_PRIORITY, TEST_SERVICE_QUEUE_STACK_SIZE, true,
		      NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(ble_transport, 20, TEST_SERVICE_QUEUE_PRIORITY, TEST_SERVICE_QUEUE_STACK_SIZE,
		      false, NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(nfc, 30, TEST_SERVICE_QUEUE_PRIORITY, TEST_SERVICE_QUEUE_STACK_SIZE, false,
		      NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(password, 40, TEST_SERVICE_QUEUE_PRIORITY, TEST_SERVICE_QUEUE_STACK_SIZE,
		      false, NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(security_key, 50, TEST_SERVICE_QUEUE_PRIORITY, TEST_SERVICE_QUEUE_STACK_SIZE,
		      false, NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(token, 60, TEST_SERVICE_QUEUE_PRIORITY, TEST_SERVICE_QUEUE_STACK_SIZE, false,
		      NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(settings_service, 70, TEST_SERVICE_QUEUE_PRIORITY,
		      TEST_SERVICE_QUEUE_STACK_SIZE, false, NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(led, 80, TEST_SERVICE_QUEUE_PRIORITY, TEST_SERVICE_QUEUE_STACK_SIZE, false,
		      NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(security_log, 90, TEST_SERVICE_QUEUE_PRIORITY, TEST_SERVICE_QUEUE_STACK_SIZE,
		      false, NULL, TEST_SERVICE_JOB_TIME_LIMIT_MS);

MODULE_RUNTIME_DECLARE(application);

/** Application states published since the last reset of the recorder. */
static struct application_state_message recorded_states[TEST_RECORDED_STATES_MAX];
static size_t recorded_state_count;

/** Application states published by the real start-up sequence of the suite setup. */
static struct application_state_message startup_states[TEST_RECORDED_STATES_MAX];
static size_t startup_state_count;

/** Calls of application_platform_take_update_report() by the real start-up sequence. */
static unsigned int startup_update_report_calls;

/** Calls of application_platform_fault_parameters_set() by the real start-up sequence. */
static unsigned int startup_fault_parameter_calls;

/** Calls of application_platform_firmware_record_get() by the real start-up sequence. */
static unsigned int startup_firmware_record_calls;

/** Version of the image in the secondary slot, as test_secondary_image_version() gives it. */
static const struct application_image_version test_secondary_version = {
	.major = 1U,
	.minor = 6U,
	.revision = 2U,
	.build_number = 9U,
};

/** Firmware record of the log, as test_firmware_record_get() gives it. */
static struct security_log_firmware test_firmware_record;

/** Last firmware record given to application_platform_firmware_record_set(). */
static struct security_log_firmware test_firmware_record_written;

/** Faults before quarantine and stable-boot time given by the real start-up sequence. */
static uint32_t startup_quarantine_faults;
static uint32_t startup_stable_boot_time_s;

/**
 * @brief Record each application state. Runs in the publisher context: the application queue.
 *
 * @param channel application_state_channel.
 */
static void test_on_application_state(const struct zbus_channel *channel)
{
	const struct application_state_message *message = zbus_chan_const_msg(channel);

	if (recorded_state_count < ARRAY_SIZE(recorded_states)) {
		recorded_states[recorded_state_count] = *message;
	}
	recorded_state_count++;
}

ZBUS_LISTENER_DEFINE(test_application_state_listener, test_on_application_state);
ZBUS_CHAN_ADD_OBS(application_state_channel, test_application_state_listener, 1);

/** Application events published since the last reset of the recorder. */
static struct application_event_message recorded_events[TEST_RECORDED_EVENTS_MAX];
static size_t recorded_event_count;

/**
 * @brief Record each application event. Runs in the publisher context: the application queue.
 *
 * @param channel application_event_channel.
 */
static void test_on_application_event(const struct zbus_channel *channel)
{
	const struct application_event_message *message = zbus_chan_const_msg(channel);

	if (recorded_event_count < ARRAY_SIZE(recorded_events)) {
		recorded_events[recorded_event_count] = *message;
	}
	recorded_event_count++;
}

ZBUS_LISTENER_DEFINE(test_application_event_listener, test_on_application_event);
ZBUS_CHAN_ADD_OBS(application_event_channel, test_application_event_listener, 1);

/** Work item that runs a test function on the application queue. */
struct test_application_call {
	struct module_runtime_work work;
	struct k_sem done;
	const struct application_startup_result *startup_result;
};

static struct test_application_call application_call;

/**
 * @brief Work handler: restart the state machine if a start-up result is given.
 *
 * @param work Work item of application_call.
 */
static void test_application_call_handler(struct module_runtime_work *work)
{
	struct test_application_call *call = CONTAINER_OF(work, struct test_application_call, work);

	if (call->startup_result != NULL) {
		application_state_machine_start(call->startup_result);
	}
	k_sem_give(&call->done);
}

/**
 * @brief Run a work item on the application queue and wait for it.
 *
 * Every message published before the call has been handled when it returns.
 *
 * @param startup_result Start-up result to restart the state machine with, or NULL to only
 *                       wait for the application queue.
 */
static void test_application_call(const struct application_startup_result *startup_result)
{
	application_call.startup_result = startup_result;
	zassert_true(module_runtime_work_submit(&application_call.work) >= 0);
	zassert_ok(k_sem_take(&application_call.done, K_SECONDS(1)));
}

/** @brief Wait until the application has handled every published message. */
static void test_application_drain(void)
{
	test_application_call(NULL);
}

/**
 * @brief Publish the state of a healthy crypto service that has looked for the marker of an erase
 * of the user data, and wait until the application handled it.
 *
 * @param marked The secure element holds the marker.
 */
static void test_publish_erase_marker(bool marked)
{
	const struct crypto_state_message message = {
		.activity = CRYPTO_ACTIVITY_IDLE,
		.healthy = true,
		.erase_marker_checked = true,
		.erase_marked = marked,
	};

	zassert_ok(zbus_chan_pub(&crypto_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Restart the state machine and clear the recorded states, without an answer of the crypto
 * service on the marker of an erase of the user data.
 *
 * @param startup_result Start-up result.
 */
static void
test_restart_without_the_marker_check(const struct application_startup_result *startup_result)
{
	test_application_drain();
	recorded_state_count = 0;
	recorded_event_count = 0;
	test_application_call(startup_result);
}

/**
 * @brief Restart the state machine and clear the recorded states. With a confirmed image the crypto
 * service finds no marker of an erase of the user data.
 *
 * @param startup_result Start-up result.
 */
static void test_restart(const struct application_startup_result *startup_result)
{
	test_restart_without_the_marker_check(startup_result);
	if (startup_result->image_confirmed) {
		test_publish_erase_marker(false);
	}
}

/**
 * @brief Check the only application event recorded since the last restart.
 *
 * @param type Expected type.
 * @param action Expected gesture action.
 */
static void test_assert_single_event(enum application_event_type type,
				     enum application_gesture_action action)
{
	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);
	zassert_equal(recorded_events[0].type, type, "event type %d, expected %d",
		      recorded_events[0].type, type);
	zassert_equal(recorded_events[0].action, action, "action %d, expected %d",
		      recorded_events[0].action, action);
}

/**
 * @brief Start-up result of a healthy start.
 *
 * @param power_source Power source at the end of the start-up.
 *
 * @return Start-up result.
 */
static struct application_startup_result test_healthy_startup(enum power_source power_source)
{
	return (struct application_startup_result){
		.self_test_result = 0,
		.image_confirmed = true,
		.power_source = power_source,
	};
}

/**
 * @brief Last recorded application state.
 *
 * @return Last recorded message.
 */
static const struct application_state_message *test_last_state(void)
{
	zassert_true(recorded_state_count > 0, "no application state published");
	zassert_true(recorded_state_count <= ARRAY_SIZE(recorded_states), "too many states");

	return &recorded_states[recorded_state_count - 1];
}

/**
 * @brief Check the lifecycle state and the Run substate of the last recorded state.
 *
 * @param lifecycle_state Expected lifecycle state.
 * @param run_substate    Expected Run substate.
 */
static void test_assert_state(enum application_lifecycle_state lifecycle_state,
			      enum application_run_substate run_substate)
{
	const struct application_state_message *state = test_last_state();

	zassert_equal(state->lifecycle_state, lifecycle_state, "lifecycle state %d, expected %d",
		      state->lifecycle_state, lifecycle_state);
	zassert_equal(state->run_substate, run_substate, "run substate %d, expected %d",
		      state->run_substate, run_substate);
}

/**
 * @brief Check that a lifecycle state was published since the last restart.
 *
 * For a transient state that may already be left, such as an aborted SystemOff.
 *
 * @param lifecycle_state Expected lifecycle state.
 */
static void test_assert_state_published(enum application_lifecycle_state lifecycle_state)
{
	const size_t count = MIN(recorded_state_count, ARRAY_SIZE(recorded_states));

	for (size_t index = 0; index < count; index++) {
		if (recorded_states[index].lifecycle_state == lifecycle_state) {
			return;
		}
	}

	zassert_unreachable("lifecycle state %d not published", lifecycle_state);
}

/**
 * @brief Publish the power source and wait until the application handled it.
 *
 * @param source Power source.
 */
static void test_publish_power_source(enum power_source source)
{
	const struct power_state_message message = {.source = source};

	zassert_ok(zbus_chan_pub(&power_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish a gesture of a button and wait until the application handled it.
 *
 * @param button Button.
 * @param gesture Gesture.
 */
static void test_publish_button_gesture(enum input_service_button button,
					enum input_service_gesture gesture)
{
	const struct input_service_event_message message = {
		.button = button,
		.type = INPUT_SERVICE_EVENT_TYPE_GESTURE,
		.gesture = gesture,
	};

	zassert_ok(zbus_chan_pub(&input_service_event_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish a BOOT gesture and wait until the application handled it.
 *
 * @param gesture Gesture.
 */
static void test_publish_gesture(enum input_service_gesture gesture)
{
	test_publish_button_gesture(INPUT_SERVICE_BUTTON_BOOT, gesture);
}

/**
 * @brief Publish the deep-sleep gesture of the gesture map, its button released, and wait until
 * the application handled it.
 */
static void test_publish_deep_sleep_gesture(void)
{
	test_publish_button_gesture(TEST_DEEP_SLEEP_BUTTON, TEST_DEEP_SLEEP_GESTURE);
}

/**
 * @brief Publish a phase of a press of a button and wait until the application handled it.
 *
 * @param button Button.
 * @param phase Press phase.
 */
static void test_publish_button_press_phase(enum input_service_button button,
					    enum input_service_press_phase phase)
{
	const struct input_service_event_message message = {
		.button = button,
		.type = INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE,
		.phase = phase,
	};

	zassert_ok(zbus_chan_pub(&input_service_event_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish a phase of a BOOT press and wait until the application handled it.
 *
 * @param phase Press phase.
 */
static void test_publish_press_phase(enum input_service_press_phase phase)
{
	test_publish_button_press_phase(INPUT_SERVICE_BUTTON_BOOT, phase);
}

/**
 * @brief Press the button of the deep-sleep gesture and make the gesture while it is held, as an
 * extra-long press does, then wait until the application handled it.
 */
static void test_hold_and_publish_deep_sleep_gesture(void)
{
	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON,
					INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG);
	test_publish_deep_sleep_gesture();
}

/**
 * @brief Publish a management request and wait until the application handled it.
 *
 * @param request Request.
 */
static void test_publish_management_request(enum management_request request)
{
	const struct management_request_message message = {.request = request};

	zassert_ok(zbus_chan_pub(&management_request_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the state of every service but the LED service, and wait until the application
 * handled them.
 *
 * @param healthy  Health of the services.
 * @param quiesced Quiesce state of the services.
 */
static void test_publish_services_except_led(bool healthy, bool quiesced)
{
	const struct crypto_state_message crypto = {
		.activity = CRYPTO_ACTIVITY_IDLE,
		.healthy = healthy,
		.quiesced = quiesced,
	};
	const struct ble_transport_state_message ble = {
		.state = BLE_TRANSPORT_STATE_ADVERTISING,
		.healthy = healthy,
		.quiesced = quiesced,
	};
	const struct nfc_state_message nfc = {.healthy = healthy, .quiesced = quiesced};
	const struct settings_state_message settings = {
		.healthy = healthy,
		.storage = SETTINGS_SERVICE_STORAGE_LOADED,
		.quiesced = quiesced,
	};
	const struct security_log_state_message security_log = {
		.healthy = healthy,
		.quiesced = quiesced,
	};

	zassert_ok(zbus_chan_pub(&crypto_state_channel, &crypto, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&ble_transport_state_channel, &ble, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&nfc_state_channel, &nfc, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&settings_state_channel, &settings, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&security_log_state_channel, &security_log, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the state of the LED service and wait until the application handled it.
 *
 * @param healthy  Health of the service.
 * @param quiesced The service is quiesced.
 */
static void test_publish_led_state(bool healthy, bool quiesced)
{
	const struct led_state_message message = {.healthy = healthy, .quiesced = quiesced};

	zassert_ok(zbus_chan_pub(&led_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the state of every service and wait until the application handled them.
 *
 * @param healthy  Health of every service.
 * @param quiesced Quiesce state of every service.
 */
static void test_publish_services(bool healthy, bool quiesced)
{
	test_publish_services_except_led(healthy, quiesced);
	test_publish_led_state(healthy, quiesced);
}

/**
 * @brief Publish the state of the settings service and wait until the application handled it.
 *
 * @param healthy        Health of the service.
 * @param quiesced       The service is quiesced.
 * @param self_test_done In Init, the self-test of the service has run: its result is the health.
 */
static void test_publish_settings_state(bool healthy, bool quiesced, bool self_test_done)
{
	const struct settings_state_message message = {
		.healthy = healthy,
		.storage = SETTINGS_SERVICE_STORAGE_LOADED,
		.quiesced = quiesced,
		.self_test_done = self_test_done,
	};

	zassert_ok(zbus_chan_pub(&settings_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Change the value in use of a parameter, publish the change and wait until the
 * application handled it, as the settings service does.
 *
 * @param parameter Parameter.
 * @param value New value.
 */
static void test_change_parameter(enum settings_service_parameter parameter, uint32_t value)
{
	struct settings_service_values values;
	const struct parameter_change_message message = {.parameter = parameter};

	settings_service_values_read(&values);
	values.values[parameter] = value;
	values.stored |= BIT(parameter);
	settings_service_values_apply(&values);

	zassert_ok(zbus_chan_pub(&parameter_change_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the BLE state and wait until the application handled it.
 *
 * @param state   BLE state.
 * @param healthy Health of the BLE transport.
 */
static void test_publish_ble_transport(enum ble_transport_state state, bool healthy)
{
	const struct ble_transport_state_message message = {
		.state = state,
		.healthy = healthy,
		.quiesced = false,
	};

	zassert_ok(zbus_chan_pub(&ble_transport_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the crypto state and wait until the application handled it.
 *
 * @param healthy Health of the crypto service.
 */
static void test_publish_crypto_health(bool healthy)
{
	const struct crypto_state_message message = {
		.activity = CRYPTO_ACTIVITY_IDLE,
		.healthy = healthy,
		.quiesced = false,
	};

	zassert_ok(zbus_chan_pub(&crypto_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the self-test of the crypto service in Init and wait until the application
 * handled it.
 *
 * @param passed The secure element answered: the crypto service is healthy.
 */
static void test_publish_crypto_self_test(bool passed)
{
	const struct crypto_state_message message = {
		.activity = CRYPTO_ACTIVITY_IDLE,
		.healthy = passed,
		.quiesced = false,
		.self_test_done = true,
	};

	zassert_ok(zbus_chan_pub(&crypto_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish an NFC event and wait until the application handled it.
 */
static void test_publish_nfc_event(void)
{
	const struct nfc_event_message message = {.event = NFC_EVENT_RF_FIELD_DETECTED};

	zassert_ok(zbus_chan_pub(&nfc_event_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Sleep, then wait until the application handled the expired timers.
 *
 * @param duration Time to sleep.
 */
static void test_sleep(k_timeout_t duration)
{
	k_sleep(duration);
	test_application_drain();
}

/** @brief Reset the platform fakes to a healthy, confirmed image. */
static void test_reset_platform_fakes(void)
{
	RESET_FAKE(application_platform_take_update_report);
	RESET_FAKE(application_platform_self_test);
	RESET_FAKE(application_platform_image_is_confirmed);
	RESET_FAKE(application_platform_image_confirm);
	RESET_FAKE(application_platform_quarantined_modules);
	RESET_FAKE(application_platform_unattributable_faults_exceeded);
	RESET_FAKE(application_platform_run_state_set);
	RESET_FAKE(application_platform_reboot);
	RESET_FAKE(application_platform_prepare_power_off);
	RESET_FAKE(application_platform_power_off);
	RESET_FAKE(application_platform_quiesce_failed);
	RESET_FAKE(application_platform_fault_parameters_set);
	RESET_FAKE(application_platform_fault_erase);
	RESET_FAKE(application_platform_running_version);
	RESET_FAKE(application_platform_secondary_image_version);
	RESET_FAKE(application_platform_record_event);
	RESET_FAKE(application_platform_firmware_record_get);
	RESET_FAKE(application_platform_firmware_record_set);
	application_platform_image_is_confirmed_fake.return_val = true;
	application_platform_secondary_image_version_fake.return_val = -ENOENT;
	application_platform_firmware_record_get_fake.return_val = -ENODEV;
}

/** @brief Give every parameter its default back in use. */
static void test_reset_parameters(void)
{
	struct settings_service_values defaults;

	settings_service_values_set_defaults(&defaults);
	settings_service_values_apply(&defaults);
}

/**
 * @brief Suite setup: start the application module, which runs the real start-up sequence.
 *
 * @return NULL: no suite fixture.
 */
/**
 * @brief Publish the state of the USB device and wait until the application handled it.
 *
 * @param state State of the USB device.
 */
static void test_publish_usb_state(enum usb_transport_state state)
{
	const struct usb_transport_state_message message = {.state = state};

	zassert_ok(zbus_chan_pub(&usb_transport_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the state of the password keyboard service and wait until the application
 * handled it.
 *
 * @param keyboard_ready The host configured the keyboard.
 * @param typable_slots Slots that a password gesture would type.
 */
static void test_publish_password_state(bool keyboard_ready, uint8_t typable_slots)
{
	const struct password_state_message message = {
		.healthy = true,
		.available = true,
		.keyboard_ready = keyboard_ready,
		.stored_slots = typable_slots,
		.typable_slots = typable_slots,
	};

	zassert_ok(zbus_chan_pub(&password_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish a fault of the password area, as the password keyboard service does, and wait
 * until the application handled it.
 */
static void test_publish_password_area_fault(void)
{
	const struct password_state_message message = {
		.healthy = false,
		.available = false,
		.keyboard_ready = true,
	};

	zassert_ok(zbus_chan_pub(&password_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the outcome of a password gesture and wait until the application handled it.
 *
 * @param slot Slot.
 * @param result 0 for a password typed.
 */
static void test_publish_password_outcome(uint8_t slot, int32_t result)
{
	const struct password_event_message message = {
		.type = (result == 0) ? PASSWORD_EVENT_TYPE_TYPED : PASSWORD_EVENT_TYPE_NOT_TYPED,
		.slot = slot,
		.result = result,
	};

	zassert_ok(zbus_chan_pub(&password_event_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Restart in Run on USB power, with a configured USB device and keyboard, and slots 0 and 1
 * to type.
 */
static void test_restart_ready_to_type(void)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_usb_state(USB_TRANSPORT_STATE_CONFIGURED);
	test_publish_password_state(true, BIT(0) | BIT(1));
}

/**
 * @brief Announce a request of the management interface that waits for a confirmation, as the
 * USB transport does, on a configured USB device, and wait until the application handled it.
 *
 * @param request Request, APPLICATION_CONFIRMATION_REQUEST_NONE to withdraw it.
 */
static void test_announce_usb_request(enum application_confirmation_request request)
{
	const struct usb_transport_state_message message = {
		.state = USB_TRANSPORT_STATE_CONFIGURED,
		.confirmation_request = request,
	};

	zassert_ok(zbus_chan_pub(&usb_transport_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Announce a request of the security key that waits for a confirmation, as the security
 * key service does, and wait until the application handled it.
 *
 * @param request Request, APPLICATION_CONFIRMATION_REQUEST_NONE to withdraw it.
 */
static void test_announce_security_key_request(enum application_confirmation_request request)
{
	const struct security_key_state_message message = {
		.healthy = true,
		.confirmation_request = request,
	};

	zassert_ok(zbus_chan_pub(&security_key_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish a state of the token, as the token service does, and wait until the
 * application handled it.
 *
 * @param healthy The token is healthy.
 * @param request Request that waits for the user, APPLICATION_CONFIRMATION_REQUEST_NONE for none.
 */
static void test_publish_token_state(bool healthy, enum application_confirmation_request request)
{
	const struct token_state_message message = {
		.available = true,
		.healthy = healthy,
		.confirmation_request = request,
	};

	zassert_ok(zbus_chan_pub(&token_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Check the confirmation outcome recorded at an index since the last restart.
 *
 * @param index     Index of the recorded event.
 * @param outcome   Expected event type.
 * @param requester Expected requester.
 * @param request   Expected request.
 */
static void test_assert_outcome(size_t index, enum application_event_type outcome,
				enum application_confirmation_requester requester,
				enum application_confirmation_request request)
{
	zassert_true(index < recorded_event_count, "%zu application events", recorded_event_count);
	zassert_equal(recorded_events[index].type, outcome, "event type %d, expected %d",
		      recorded_events[index].type, outcome);
	zassert_equal(recorded_events[index].confirmation_requester, requester);
	zassert_equal(recorded_events[index].confirmation_request, request);
}

/**
 * @brief Check the requester and the request of the pending confirmation in the last recorded
 * state.
 *
 * @param requester Expected requester.
 * @param request   Expected request.
 */
static void test_assert_pending_confirmation(enum application_confirmation_requester requester,
					     enum application_confirmation_request request)
{
	zassert_equal(test_last_state()->confirmation_requester, requester);
	zassert_equal(test_last_state()->confirmation_request, request);
}

/**
 * @brief Restart in Run on USB power with the upload window request of the USB transport pending.
 */
static void test_restart_with_upload_window_request(void)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
}

/**
 * @brief Check the only application event recorded since the last restart: a confirmation
 * outcome of the upload window request of the USB transport.
 *
 * @param outcome Expected event type.
 * @param action  Expected gesture action.
 */
static void test_assert_upload_window_outcome(enum application_event_type outcome,
					      enum application_gesture_action action)
{
	test_assert_single_event(outcome, action);
	zassert_equal(recorded_events[0].confirmation_requester,
		      APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT);
	zassert_equal(recorded_events[0].confirmation_request,
		      APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
}

/**
 * @brief Check that no confirmation is pending in the last recorded state.
 */
static void test_assert_no_pending_confirmation(void)
{
	zassert_equal(test_last_state()->confirmation_requester,
		      APPLICATION_CONFIRMATION_REQUESTER_NONE);
	zassert_equal(test_last_state()->confirmation_request,
		      APPLICATION_CONFIRMATION_REQUEST_NONE);
}

/**
 * @brief Restart with the upload window open: request confirmed by a short press.
 */
static void test_restart_with_upload_window_open(void)
{
	test_restart_with_upload_window_request();
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	zassert_true(test_last_state()->upload_window_open);
	recorded_event_count = 0;
}

static void *application_setup(void)
{
	test_reset_platform_fakes();
	k_sem_init(&application_call.done, 0, 1);
	module_runtime_work_init(&application_call.work, MODULE_RUNTIME_GET(application),
				 test_application_call_handler);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(application)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(application), K_SECONDS(2)));
	test_publish_erase_marker(false);

	startup_update_report_calls = application_platform_take_update_report_fake.call_count;
	startup_fault_parameter_calls = application_platform_fault_parameters_set_fake.call_count;
	startup_firmware_record_calls = application_platform_firmware_record_get_fake.call_count;
	startup_quarantine_faults = application_platform_fault_parameters_set_fake.arg0_val;
	startup_stable_boot_time_s = application_platform_fault_parameters_set_fake.arg1_val;
	startup_state_count = MIN(recorded_state_count, ARRAY_SIZE(startup_states));
	memcpy(startup_states, recorded_states, startup_state_count * sizeof(startup_states[0]));

	return NULL;
}

/**
 * @brief Before each test: healthy platform fakes, no recorded state and the default parameters.
 *
 * @param fixture Unused.
 */
static void application_before(void *fixture)
{
	ARG_UNUSED(fixture);
	test_reset_platform_fakes();
	test_reset_parameters();
}

ZTEST_SUITE(application, NULL, application_setup, application_before, NULL, NULL);

/** @verifies FW-13 */
ZTEST(application, test_startup_sequence_starts_modules_and_runs_on_battery)
{
	struct module_runtime_status status;

	zassert_equal(startup_state_count, 2);
	zassert_equal(startup_states[0].lifecycle_state, APPLICATION_LIFECYCLE_STATE_INIT);
	zassert_equal(startup_states[1].lifecycle_state, APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_equal(startup_states[1].run_substate, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(startup_states[1].error_code, APPLICATION_ERROR_CODE_NONE);
	zassert_false(startup_states[0].image_in_test_mode);
	zassert_equal(startup_update_report_calls, 1);
	zassert_equal(startup_firmware_record_calls, 1, "the updates checked once");

	module_runtime_status_get(MODULE_RUNTIME_GET(crypto), &status);
	zassert_true(status.initialised);
	module_runtime_status_get(MODULE_RUNTIME_GET(nfc), &status);
	zassert_true(status.initialised);
}

ZTEST(application, test_startup_with_vbus_runs_usb_powered)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);

	zassert_equal(recorded_states[0].lifecycle_state, APPLICATION_LIFECYCLE_STATE_INIT);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/** @verifies FW-13 */
ZTEST(application, test_image_in_test_mode_is_confirmed_when_the_self_tests_pass)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.image_confirmed = false;
	test_restart(&startup);

	/* Init waits for the self-tests of the crypto and settings services. */
	test_assert_state(APPLICATION_LIFECYCLE_STATE_INIT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_true(test_last_state()->image_in_test_mode);
	zassert_equal(application_platform_image_confirm_fake.call_count, 0);

	test_publish_crypto_self_test(true);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_INIT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(application_platform_image_confirm_fake.call_count, 0);

	test_publish_settings_state(true, false, true);

	zassert_equal(application_platform_image_confirm_fake.call_count, 1);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_false(test_last_state()->image_in_test_mode);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NONE);
}

/** @verifies FW-13 */
ZTEST(application, test_image_in_test_mode_failing_the_self_test_of_crypto_is_reverted)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.image_confirmed = false;
	test_restart(&startup);
	test_publish_crypto_self_test(false);
	test_publish_settings_state(true, false, true);

	zassert_equal(application_platform_image_confirm_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_REVERT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_CRYPTO);
}

/** @verifies FW-13 */
ZTEST(application, test_image_in_test_mode_without_a_self_test_report_is_reverted)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.image_confirmed = false;
	test_restart(&startup);
	test_sleep(TEST_AFTER_SELF_TEST_TIMEOUT);

	zassert_equal(application_platform_image_confirm_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_REVERT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_CRYPTO);
}

/** @verifies FW-13 */
ZTEST(application, test_image_in_test_mode_with_a_failed_module_is_reverted)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	/* A non-essential module: a confirmed image would run degraded. */
	startup.image_confirmed = false;
	startup.failed_modules = BIT(module_runtime_index(MODULE_RUNTIME_GET(nfc)));
	test_restart(&startup);

	zassert_equal(application_platform_image_confirm_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_REVERT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NFC);
}

ZTEST(application, test_image_in_test_mode_runs_when_its_confirmation_fails)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	application_platform_image_confirm_fake.return_val = -EIO;
	startup.image_confirmed = false;
	test_restart(&startup);
	test_publish_crypto_self_test(true);
	test_publish_settings_state(true, false, true);

	zassert_equal(application_platform_image_confirm_fake.call_count, 1);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
}

/** @verifies FW-13 */
ZTEST(application, test_confirmed_image_does_not_wait_for_the_self_tests)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);

	zassert_false(recorded_states[0].image_in_test_mode);
	zassert_equal(application_platform_image_confirm_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
}

/** @verifies FW-13 */
ZTEST(application, test_reverted_update_is_reported_in_init)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.update_report = (struct application_platform_update_report){
		.reverted = true,
		.version_known = true,
		.version = {.major = 0, .minor = 0, .revision = 1, .build_number = 0},
	};
	test_restart(&startup);

	test_assert_single_event(APPLICATION_EVENT_TYPE_UPDATE_REVERTED,
				 APPLICATION_GESTURE_ACTION_NONE);
	zassert_true(recorded_events[0].image_version_known);
	zassert_equal(recorded_events[0].image_version.revision, 1);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
}

ZTEST(application, test_reverted_update_of_unknown_version_is_reported)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.update_report.reverted = true;
	test_restart(&startup);

	test_assert_single_event(APPLICATION_EVENT_TYPE_UPDATE_REVERTED,
				 APPLICATION_GESTURE_ACTION_NONE);
	zassert_false(recorded_events[0].image_version_known);
}

ZTEST(application, test_start_without_a_revert_reports_nothing)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);

	zassert_equal(recorded_event_count, 0);
}

/** @verifies FW-13 */
ZTEST(application, test_image_in_test_mode_failing_the_self_test_is_reverted)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.image_confirmed = false;
	startup.self_test_result = -ENOTSUP;
	test_restart(&startup);

	zassert_equal(application_platform_image_confirm_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_REVERT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(application_platform_reboot_fake.call_count, 0, "rebooted before quiesce");

	test_publish_services(true, true);
	zassert_equal(application_platform_reboot_fake.call_count, 1);
	zassert_equal(application_platform_reboot_fake.arg0_val,
		      APPLICATION_PLATFORM_REBOOT_TARGET_APPLICATION);
}

ZTEST(application, test_confirmed_image_failing_the_self_test_goes_to_error)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.self_test_result = -ENOTSUP;
	test_restart(&startup);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_UNATTRIBUTABLE);
}

ZTEST(application, test_quarantined_essential_module_goes_to_error)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.quarantined_modules = BIT(module_runtime_index(MODULE_RUNTIME_GET(crypto)));
	test_restart(&startup);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_CRYPTO);
	zassert_equal(test_last_state()->quarantined_modules, startup.quarantined_modules);
}

/** @verifies FW-06 */
ZTEST(application, test_unattributable_faults_at_the_limit_keep_the_application_in_error)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.unattributable_faults_exceeded = true;
	test_restart(&startup);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_UNATTRIBUTABLE);
}

/** @verifies FW-06, FW-13 */
ZTEST(application, test_image_in_test_mode_at_the_unattributable_limit_is_reverted)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.image_confirmed = false;
	startup.unattributable_faults_exceeded = true;
	test_restart(&startup);

	zassert_equal(application_platform_image_confirm_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_REVERT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_UNATTRIBUTABLE);
}

/** @verifies FW-06 */
ZTEST(application, test_entry_into_run_and_exit_from_run_are_told_to_the_fault_records)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	zassert_equal(application_platform_run_state_set_fake.call_count, 1);
	zassert_true(application_platform_run_state_set_fake.arg0_val);

	/* A change of the power source stays in Run. */
	test_publish_power_source(POWER_SOURCE_USB);
	zassert_equal(application_platform_run_state_set_fake.call_count, 1);

	test_publish_management_request(MANAGEMENT_REQUEST_REBOOT);
	zassert_equal(application_platform_run_state_set_fake.call_count, 2);
	zassert_false(application_platform_run_state_set_fake.arg0_val);
}

ZTEST(application, test_failed_non_essential_module_runs_degraded)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.failed_modules = BIT(module_runtime_index(MODULE_RUNTIME_GET(nfc)));
	test_restart(&startup);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NFC);
}

ZTEST(application, test_highest_priority_fault_gives_the_error_code)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.failed_modules = BIT(module_runtime_index(MODULE_RUNTIME_GET(nfc)));
	test_restart(&startup);
	test_publish_ble_transport(BLE_TRANSPORT_STATE_OFF, false);

	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_BLE);
}

ZTEST(application, test_vbus_changes_switch_the_run_substate)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);

	test_publish_power_source(POWER_SOURCE_USB);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);

	test_publish_power_source(POWER_SOURCE_BATTERY);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(recorded_state_count, 4);
}

ZTEST(application, test_fault_of_an_essential_service_goes_to_error)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_crypto_health(false);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_CRYPTO);
}

ZTEST(application, test_fault_of_a_non_essential_service_runs_degraded)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);

	test_publish_ble_transport(BLE_TRANSPORT_STATE_OFF, false);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_BLE);

	test_publish_ble_transport(BLE_TRANSPORT_STATE_ADVERTISING, true);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NONE);
}

/** @verifies FW-08 */
ZTEST(application, test_fault_of_the_led_shows_no_error_code)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);

	/* LED-2 cannot show its own fault: Run goes on without an error code. */
	test_publish_led_state(false, false);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NONE);
}

/** @verifies FW-08 */
ZTEST(application, test_fault_of_the_led_hides_no_error_code)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	/* A module that failed at the start, a faulty service, then an essential faulty service. */
	startup.failed_modules = BIT(module_runtime_index(MODULE_RUNTIME_GET(nfc)));
	test_restart(&startup);
	test_publish_led_state(false, false);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NFC);

	test_publish_ble_transport(BLE_TRANSPORT_STATE_OFF, false);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_BLE);

	test_publish_crypto_health(false);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_CRYPTO);
}

/** @verifies FW-09, FR-09 */
ZTEST(application, test_bootloader_request_with_vbus_quiesces_then_enters_the_bootloader)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_management_request(MANAGEMENT_REQUEST_ENTER_BOOTLOADER);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
			  APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(application_platform_reboot_fake.call_count, 0, "rebooted before quiesce");

	test_publish_services(true, true);
	zassert_equal(application_platform_reboot_fake.call_count, 1);
	zassert_equal(application_platform_reboot_fake.arg0_val,
		      APPLICATION_PLATFORM_REBOOT_TARGET_BOOTLOADER);
}

/** @verifies FR-09, SW-10 */
ZTEST(application, test_extra_long_press_with_vbus_requests_the_bootloader)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_gesture(INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
			  APPLICATION_RUN_SUBSTATE_NONE);
	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
				 APPLICATION_GESTURE_ACTION_BOOTLOADER);
}

/** @verifies FR-09, SW-10 */
ZTEST(application, test_bootloader_request_on_battery_is_ignored)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_gesture(INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS);
	test_publish_management_request(MANAGEMENT_REQUEST_ENTER_BOOTLOADER);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(recorded_state_count, 2);
	zassert_equal(recorded_event_count, 0, "a gesture without action has an outcome");
}

ZTEST(application, test_other_gestures_do_not_change_the_state)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_publish_gesture(INPUT_SERVICE_GESTURE_LONG_PRESS);
	test_publish_gesture(INPUT_SERVICE_GESTURE_DOUBLE_PRESS);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_equal(recorded_state_count, 2);
}

/** @verifies SW-10 */
ZTEST(application, test_gesture_without_an_action_has_no_outcome)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	/* No confirmation is pending: short and multiple presses have nothing to act on. */
	test_restart(&startup);
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_publish_gesture(INPUT_SERVICE_GESTURE_MULTIPLE_PRESS);
	test_publish_gesture(INPUT_SERVICE_GESTURE_DOUBLE_PRESS);

	zassert_equal(recorded_event_count, 0, "%zu application events", recorded_event_count);
}

ZTEST(application, test_gesture_whose_action_is_not_available_is_refused)
{
	static const struct {
		enum input_service_gesture gesture;
		enum application_gesture_action action;
	} cases[] = {
		{INPUT_SERVICE_GESTURE_LONG_PRESS,
		 APPLICATION_GESTURE_ACTION_BLE_ADVERTISING_TOGGLE},
		{INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS,
		 APPLICATION_GESTURE_ACTION_BLE_SCANNING_TOGGLE},
		/* No keyboard configured by a host, no slot to type. */
		{INPUT_SERVICE_GESTURE_PASSWORD, APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0},
	};
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		test_restart(&startup);
		test_publish_gesture(cases[index].gesture);

		test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
					 cases[index].action);
		test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN,
				  APPLICATION_RUN_SUBSTATE_USB_POWERED);
	}
}

ZTEST(application, test_press_phases_do_not_change_the_state)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_press_phase(INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_publish_press_phase(INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG);
	test_publish_press_phase(INPUT_SERVICE_PRESS_PHASE_RELEASED);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_equal(recorded_state_count, 2);
}

/** @verifies FW-09 */
ZTEST(application, test_reboot_request_quiesces_then_reboots)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_management_request(MANAGEMENT_REQUEST_REBOOT);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_REBOOT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(application_platform_reboot_fake.call_count, 0, "rebooted before quiesce");

	test_publish_services(true, true);
	zassert_equal(application_platform_reboot_fake.call_count, 1);
	zassert_equal(application_platform_reboot_fake.arg0_val,
		      APPLICATION_PLATFORM_REBOOT_TARGET_APPLICATION);
}

/** @verifies FW-09 */
ZTEST(application, test_reboot_proceeds_when_the_services_do_not_quiesce)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_management_request(MANAGEMENT_REQUEST_REBOOT);
	test_sleep(TEST_AFTER_QUIESCE_TIMEOUT);

	zassert_equal(application_platform_reboot_fake.call_count, 1);
}

/** @verifies FW-09, FW-10 */
ZTEST(application, test_deep_sleep_gesture_on_battery_quiesces_then_powers_off)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_deep_sleep_gesture();

	test_assert_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF, APPLICATION_RUN_SUBSTATE_NONE);
	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
				 APPLICATION_GESTURE_ACTION_DEEP_SLEEP);
	zassert_equal(application_platform_power_off_fake.call_count, 0, "off before quiesce");

	test_publish_services(true, true);
	zassert_equal(application_platform_prepare_power_off_fake.call_count, 1);
	zassert_equal(application_platform_power_off_fake.call_count, 1);
	zassert_equal(application_platform_reboot_fake.call_count, 0);
}

/** @verifies FW-09, SW-11 */
ZTEST(application, test_system_off_waits_for_the_led_to_quiesce)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_deep_sleep_gesture();

	/* LED-2 still shows the accepted gesture. */
	test_publish_services_except_led(true, true);
	zassert_equal(application_platform_power_off_fake.call_count, 0, "off before LED-2");

	test_publish_led_state(true, true);
	zassert_equal(application_platform_power_off_fake.call_count, 1);
}

/** @verifies FW-10 */
ZTEST(application, test_system_off_is_aborted_when_a_wake_up_source_stays_active)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	application_platform_prepare_power_off_fake.return_val = -EBUSY;
	test_restart(&startup);
	test_publish_deep_sleep_gesture();
	test_publish_services(true, true);

	zassert_equal(application_platform_prepare_power_off_fake.call_count, 1);
	zassert_equal(application_platform_power_off_fake.call_count, 0);
	zassert_equal(application_platform_quiesce_failed_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);

	/* The next attempt, with the wake-up sources armed, powers off. */
	application_platform_prepare_power_off_fake.return_val = 0;
	test_publish_deep_sleep_gesture();
	test_publish_services(true, true);
	zassert_equal(application_platform_power_off_fake.call_count, 1);
}

/** @verifies FW-09 */
ZTEST(application, test_system_off_is_aborted_when_the_services_do_not_quiesce)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_deep_sleep_gesture();
	test_sleep(TEST_AFTER_QUIESCE_TIMEOUT);

	zassert_equal(application_platform_quiesce_failed_fake.call_count, 1);
	zassert_equal(application_platform_power_off_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
}

/** @verifies FW-10 */
ZTEST(application, test_deep_sleep_waits_for_the_release_of_its_button)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_button_press_phase(TEST_OTHER_BUTTON, INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_hold_and_publish_deep_sleep_gesture();

	/* Accepted at once, but the held button would wake the device as soon as it is armed. */
	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
				 APPLICATION_GESTURE_ACTION_DEEP_SLEEP);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);

	test_publish_button_press_phase(TEST_OTHER_BUTTON, INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);

	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF, APPLICATION_RUN_SUBSTATE_NONE);

	test_publish_services(true, true);
	zassert_equal(application_platform_power_off_fake.call_count, 1);
}

/** @verifies FW-10 */
ZTEST(application, test_deep_sleep_gesture_after_the_release_starts_at_once)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_LONG);
	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_publish_deep_sleep_gesture();

	test_assert_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF, APPLICATION_RUN_SUBSTATE_NONE);
}

/** @verifies FW-10 */
ZTEST(application, test_usb_power_cancels_the_deep_sleep_that_waits_for_the_release)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_hold_and_publish_deep_sleep_gesture();
	test_publish_power_source(POWER_SOURCE_USB);
	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_RELEASED);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);

	/* Back on battery, the release of an earlier press starts nothing either. */
	test_publish_power_source(POWER_SOURCE_BATTERY);
	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(application_platform_prepare_power_off_fake.call_count, 0);
}

/** @verifies FW-10 */
ZTEST(application, test_error_cancels_the_deep_sleep_that_waits_for_the_release)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_hold_and_publish_deep_sleep_gesture();
	test_publish_crypto_health(false);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);

	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
}

/** @verifies FW-10 */
ZTEST(application, test_deep_sleep_in_error_on_battery_waits_for_the_release)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.self_test_result = -EIO;
	test_restart(&startup);
	test_hold_and_publish_deep_sleep_gesture();
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);

	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_assert_state_published(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
}

/** @verifies FW-10 */
ZTEST(application, test_usb_power_in_error_cancels_the_deep_sleep_that_waits_for_the_release)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.self_test_result = -EIO;
	test_restart(&startup);
	test_hold_and_publish_deep_sleep_gesture();
	test_publish_power_source(POWER_SOURCE_USB);
	test_publish_power_source(POWER_SOURCE_BATTERY);
	test_publish_button_press_phase(TEST_DEEP_SLEEP_BUTTON, INPUT_SERVICE_PRESS_PHASE_RELEASED);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
}

ZTEST(application, test_press_phases_of_an_unknown_button_are_ignored)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_button_press_phase(INPUT_SERVICE_BUTTON_COUNT,
					INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_publish_deep_sleep_gesture();

	test_assert_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF, APPLICATION_RUN_SUBSTATE_NONE);
}

/** @verifies FW-10 */
ZTEST(application, test_inactivity_on_battery_enters_system_off)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);

	test_assert_state_published(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
}

/** @verifies FW-10 */
ZTEST(application, test_activity_restarts_the_inactivity_timer)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_sleep(TEST_BEFORE_INACTIVITY_TIMEOUT);
	test_publish_nfc_event();
	test_sleep(TEST_BEFORE_INACTIVITY_TIMEOUT);
	test_publish_press_phase(INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_sleep(TEST_BEFORE_INACTIVITY_TIMEOUT);
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_sleep(TEST_BEFORE_INACTIVITY_TIMEOUT);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(recorded_state_count, 2, "inactivity expired despite the activity");

	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);
	test_assert_state_published(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
}

ZTEST(application, test_ble_connection_holds_the_inactivity_timer)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_ble_transport(BLE_TRANSPORT_STATE_CONNECTED, true);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);

	test_publish_ble_transport(BLE_TRANSPORT_STATE_ADVERTISING, true);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);
	test_assert_state_published(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
}

ZTEST(application, test_inactivity_does_not_apply_on_usb_power)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_gesture(INPUT_SERVICE_GESTURE_DOUBLE_PRESS);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/** @verifies FW-07 */
ZTEST(application, test_error_is_left_only_by_a_request)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	startup.self_test_result = -EIO;
	test_restart(&startup);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);

	/* Healthy services, VBUS changes and gestures without meaning in Error: no exit. */
	test_publish_services(true, false);
	test_publish_power_source(POWER_SOURCE_BATTERY);
	test_publish_power_source(POWER_SOURCE_USB);
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_publish_gesture(INPUT_SERVICE_GESTURE_DOUBLE_PRESS);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);

	test_publish_gesture(INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
			  APPLICATION_RUN_SUBSTATE_NONE);
}

ZTEST(application, test_error_on_battery_enters_system_off_after_inactivity)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.self_test_result = -EIO;
	test_restart(&startup);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);

	test_assert_state_published(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);

	/* Not quiesced: System OFF is aborted and the device stays in Error. */
	test_sleep(TEST_AFTER_QUIESCE_TIMEOUT);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
}

ZTEST(application, test_error_stays_when_the_wake_up_sources_cannot_be_armed)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	application_platform_prepare_power_off_fake.return_val = -EBUSY;
	startup.self_test_result = -EIO;
	test_restart(&startup);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);
	test_assert_state_published(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);

	test_publish_services(true, true);

	zassert_equal(application_platform_power_off_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
}

ZTEST(application, test_reboot_request_in_error_reboots)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.self_test_result = -EIO;
	test_restart(&startup);
	test_publish_management_request(MANAGEMENT_REQUEST_REBOOT);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_REBOOT, APPLICATION_RUN_SUBSTATE_NONE);
}

/** @verifies FR-15 */
ZTEST(application, test_password_gesture_starts_the_typing_mode_until_the_outcome)
{
	test_restart_ready_to_type();

	test_publish_gesture(INPUT_SERVICE_GESTURE_PASSWORD);

	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
				 APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0);
	zassert_equal(recorded_events[0].slot, 0U);
	zassert_true(test_last_state()->typing);

	/* While typing, gestures are ignored. */
	test_publish_gesture(INPUT_SERVICE_GESTURE_SECOND_PASSWORD);
	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);

	test_publish_password_outcome(0U, 0);
	zassert_false(test_last_state()->typing);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/** @verifies FR-15 */
ZTEST(application, test_second_password_gesture_types_the_second_slot_of_the_button)
{
	test_restart_ready_to_type();

	test_publish_gesture(INPUT_SERVICE_GESTURE_SECOND_PASSWORD);

	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED,
				 APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_1);
	zassert_equal(recorded_events[0].slot, 1U);
	zassert_true(test_last_state()->typing);

	/* A password not typed ends the mode too. */
	test_publish_password_outcome(1U, -ETIMEDOUT);
	zassert_false(test_last_state()->typing);
}

/** @verifies FR-15 */
ZTEST(application, test_password_gesture_is_refused_when_nothing_would_be_typed)
{
	/* Slot 1 not typable: not stored, or typed only with the trusted phone. */
	test_restart_ready_to_type();
	test_publish_password_state(true, BIT(0));
	test_publish_gesture(INPUT_SERVICE_GESTURE_SECOND_PASSWORD);
	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
				 APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_1);
	zassert_equal(recorded_events[0].slot, 1U);

	/* Keyboard not configured by the host. */
	test_restart_ready_to_type();
	test_publish_password_state(false, BIT(0) | BIT(1));
	test_publish_gesture(INPUT_SERVICE_GESTURE_PASSWORD);
	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
				 APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0);

	/* Suspended bus. */
	test_restart_ready_to_type();
	test_publish_usb_state(USB_TRANSPORT_STATE_SUSPENDED);
	test_publish_gesture(INPUT_SERVICE_GESTURE_PASSWORD);
	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
				 APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0);

	zassert_false(test_last_state()->typing);
}

ZTEST(application, test_fault_of_the_password_area_runs_degraded)
{
	test_restart_ready_to_type();

	/* Not essential: Run goes on, and the gestures are refused, with nothing typable. */
	test_publish_password_area_fault();
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_PASSWORD);
	test_publish_gesture(INPUT_SERVICE_GESTURE_PASSWORD);
	test_assert_single_event(APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
				 APPLICATION_GESTURE_ACTION_TYPE_PASSWORD_SLOT_0);

	/* The lowest priority: a fault of another module shows its own code. */
	test_publish_ble_transport(BLE_TRANSPORT_STATE_OFF, false);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_BLE);
	test_publish_ble_transport(BLE_TRANSPORT_STATE_ADVERTISING, true);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_PASSWORD);

	/* The next successful access of the service clears the fault. */
	test_publish_password_state(true, BIT(0));
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NONE);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

ZTEST(application, test_fault_of_the_security_key_runs_degraded)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);
	struct security_key_state_message message = {
		.healthy = false,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
	};

	test_restart(&startup);

	/* Not essential: Run goes on with its error code. */
	zassert_ok(zbus_chan_pub(&security_key_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_SECURITY_KEY);

	/* The lowest priority: a fault of the password area shows its own code. */
	test_publish_password_area_fault();
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_PASSWORD);
	test_publish_password_state(true, BIT(0));
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_SECURITY_KEY);

	/* The next successful credential clears the fault. */
	message.healthy = true;
	zassert_ok(zbus_chan_pub(&security_key_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NONE);
}

ZTEST(application, test_fault_of_the_token_runs_degraded)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);

	/* Not essential: Run goes on with its error code. */
	test_publish_token_state(false, APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_TOKEN);

	/* The next successful access of the token clears the fault. */
	test_publish_token_state(true, APPLICATION_CONFIRMATION_REQUEST_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NONE);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/** @verifies REG-08 */
ZTEST(application, test_short_press_confirms_the_setup_of_the_token)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_publish_token_state(true, APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);
	test_assert_pending_confirmation(APPLICATION_CONFIRMATION_REQUESTER_TOKEN,
					 APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);

	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);

	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);
	test_assert_outcome(0, APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
			    APPLICATION_CONFIRMATION_REQUESTER_TOKEN,
			    APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);
	test_assert_no_pending_confirmation();

	/* Withdrawn after its outcome: a multiple press now rejects the next one. */
	test_publish_token_state(true, APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_publish_token_state(true, APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);
	test_publish_gesture(INPUT_SERVICE_GESTURE_MULTIPLE_PRESS);
	zassert_equal(recorded_event_count, 2, "%zu application events", recorded_event_count);
	test_assert_outcome(1, APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
			    APPLICATION_CONFIRMATION_REQUESTER_TOKEN,
			    APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);
}

ZTEST(application, test_typing_mode_ends_when_the_usb_device_is_not_configured)
{
	test_restart_ready_to_type();
	test_publish_gesture(INPUT_SERVICE_GESTURE_PASSWORD);
	zassert_true(test_last_state()->typing);

	test_publish_usb_state(USB_TRANSPORT_STATE_SUSPENDED);
	zassert_false(test_last_state()->typing);

	/* A resumed bus does not restart it. */
	test_publish_usb_state(USB_TRANSPORT_STATE_CONFIGURED);
	zassert_false(test_last_state()->typing);
}

ZTEST(application, test_typing_mode_ends_on_battery)
{
	test_restart_ready_to_type();
	test_publish_gesture(INPUT_SERVICE_GESTURE_PASSWORD);
	zassert_true(test_last_state()->typing);

	test_publish_power_source(POWER_SOURCE_BATTERY);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_false(test_last_state()->typing);
}

ZTEST(application, test_announced_request_becomes_the_pending_confirmation)
{
	test_restart_with_upload_window_request();

	zassert_equal(test_last_state()->confirmation_requester,
		      APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT);
	zassert_equal(test_last_state()->confirmation_request,
		      APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
	zassert_false(test_last_state()->upload_window_open);
	zassert_equal(recorded_event_count, 0, "%zu application events", recorded_event_count);
}

/** @verifies FW-15 */
ZTEST(application, test_short_press_confirms_the_request_and_opens_the_upload_window)
{
	test_restart_with_upload_window_request();

	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);

	test_assert_upload_window_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
					  APPLICATION_GESTURE_ACTION_CONFIRM);
	test_assert_no_pending_confirmation();
	zassert_true(test_last_state()->upload_window_open);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/** @verifies FW-15 */
ZTEST(application, test_multiple_press_rejects_the_request)
{
	test_restart_with_upload_window_request();

	test_publish_gesture(INPUT_SERVICE_GESTURE_MULTIPLE_PRESS);

	test_assert_upload_window_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
					  APPLICATION_GESTURE_ACTION_REJECT);
	test_assert_no_pending_confirmation();
	zassert_false(test_last_state()->upload_window_open);
}

/** @verifies FW-15 */
ZTEST(application, test_unanswered_request_times_out)
{
	test_restart_with_upload_window_request();

	test_sleep(TEST_AFTER_CONFIRMATION_TIMEOUT);

	test_assert_upload_window_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
					  APPLICATION_GESTURE_ACTION_NONE);
	test_assert_no_pending_confirmation();
	zassert_false(test_last_state()->upload_window_open);

	/* A short press after the timeout has nothing to confirm. */
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);
}

ZTEST(application, test_pending_confirmation_ignores_the_other_gestures)
{
	test_restart_ready_to_type();
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);

	test_publish_gesture(INPUT_SERVICE_GESTURE_PASSWORD);
	test_publish_gesture(INPUT_SERVICE_GESTURE_LONG_PRESS);

	zassert_equal(recorded_event_count, 0, "%zu application events", recorded_event_count);
	zassert_false(test_last_state()->typing);
	zassert_equal(test_last_state()->confirmation_request,
		      APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
}

ZTEST(application, test_withdrawn_request_ends_without_an_outcome)
{
	test_restart_with_upload_window_request();

	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_NONE);

	test_assert_no_pending_confirmation();
	zassert_equal(recorded_event_count, 0, "%zu application events", recorded_event_count);

	/* Nothing left to confirm, and no outcome comes later. */
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_sleep(TEST_AFTER_CONFIRMATION_TIMEOUT);
	zassert_equal(recorded_event_count, 0, "%zu application events", recorded_event_count);
	zassert_false(test_last_state()->upload_window_open);
}

ZTEST(application, test_request_is_pending_again_only_after_it_is_withdrawn)
{
	test_restart_with_upload_window_request();
	test_publish_gesture(INPUT_SERVICE_GESTURE_MULTIPLE_PRESS);

	/* Announced again without being withdrawn: not a new request. */
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
	test_assert_no_pending_confirmation();

	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
	zassert_equal(test_last_state()->confirmation_request,
		      APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
}

/** @verifies FW-15 */
ZTEST(application, test_request_outside_run_is_cancelled)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	startup.self_test_result = -EIO;
	test_restart(&startup);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);

	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);

	test_assert_upload_window_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
					  APPLICATION_GESTURE_ACTION_NONE);
	test_assert_no_pending_confirmation();
	zassert_false(test_last_state()->upload_window_open);
}

ZTEST(application, test_change_of_power_source_cancels_the_pending_confirmation)
{
	test_restart_with_upload_window_request();

	test_publish_power_source(POWER_SOURCE_BATTERY);

	test_assert_upload_window_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
					  APPLICATION_GESTURE_ACTION_NONE);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	test_assert_no_pending_confirmation();
}

/** @verifies FW-15 */
ZTEST(application, test_upload_window_closes_after_its_timeout)
{
	test_restart_with_upload_window_open();

	test_sleep(K_MSEC(CONFIG_TESSERA_APPLICATION_UPLOAD_WINDOW_TIMEOUT_S * 1000 / 2));
	zassert_true(test_last_state()->upload_window_open);

	test_sleep(TEST_AFTER_UPLOAD_WINDOW_TIMEOUT);
	zassert_false(test_last_state()->upload_window_open);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/** @verifies FW-15 */
ZTEST(application, test_completed_upload_closes_the_upload_window)
{
	test_restart_with_upload_window_open();

	test_publish_management_request(MANAGEMENT_REQUEST_UPLOAD_COMPLETED);

	zassert_false(test_last_state()->upload_window_open);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

ZTEST(application, test_change_of_power_source_closes_the_upload_window)
{
	test_restart_with_upload_window_open();

	test_publish_power_source(POWER_SOURCE_BATTERY);

	zassert_false(test_last_state()->upload_window_open);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
}

ZTEST(application, test_error_cancels_the_confirmation_and_closes_the_upload_window)
{
	test_restart_with_upload_window_open();
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);

	test_publish_crypto_health(false);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
	test_assert_upload_window_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
					  APPLICATION_GESTURE_ACTION_NONE);
	test_assert_no_pending_confirmation();
	zassert_false(test_last_state()->upload_window_open);
}

ZTEST(application, test_confirmed_request_restarts_an_open_upload_window)
{
	test_restart_with_upload_window_open();
	test_sleep(K_MSEC(CONFIG_TESSERA_APPLICATION_UPLOAD_WINDOW_TIMEOUT_S * 1000 * 3 / 4));

	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);

	/* Past the first timeout, within the second. */
	test_sleep(K_MSEC(CONFIG_TESSERA_APPLICATION_UPLOAD_WINDOW_TIMEOUT_S * 1000 / 2));
	zassert_true(test_last_state()->upload_window_open);
}

/** @verifies FR-14 */
ZTEST(application, test_short_press_confirms_the_user_presence_of_the_security_key)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_announce_security_key_request(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	test_assert_pending_confirmation(APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
					 APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);

	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);

	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);
	test_assert_outcome(0, APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
			    APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
			    APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	zassert_equal(recorded_events[0].action, APPLICATION_GESTURE_ACTION_CONFIRM);
	test_assert_no_pending_confirmation();
	/* The upload window belongs to the upload window request only. */
	zassert_false(test_last_state()->upload_window_open);
}

/** @verifies FR-14 */
ZTEST(application, test_multiple_press_rejects_the_user_presence_of_the_security_key)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_announce_security_key_request(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);

	test_publish_gesture(INPUT_SERVICE_GESTURE_MULTIPLE_PRESS);

	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);
	test_assert_outcome(0, APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
			    APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
			    APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	test_assert_no_pending_confirmation();
}

ZTEST(application, test_request_announced_while_another_is_pending_is_busy)
{
	test_restart_with_upload_window_request();

	test_announce_security_key_request(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);

	/* Answered at once, and the pending request stays. */
	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);
	test_assert_outcome(0, APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
			    APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
			    APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	zassert_equal(recorded_events[0].action, APPLICATION_GESTURE_ACTION_NONE);
	test_assert_pending_confirmation(APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
					 APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);

	/* The busy request is withdrawn without another outcome. */
	test_announce_security_key_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);
	test_assert_pending_confirmation(APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
					 APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);

	/* The short press confirms the pending request, not the busy one. */
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	zassert_equal(recorded_event_count, 2, "%zu application events", recorded_event_count);
	test_assert_outcome(1, APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
			    APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
			    APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
	zassert_true(test_last_state()->upload_window_open);

	/* Once nothing is pending, the security key asks again. */
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_announce_security_key_request(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	test_assert_pending_confirmation(APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
					 APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
}

ZTEST(application, test_upload_window_request_during_the_user_presence_is_busy)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_announce_security_key_request(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);

	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);

	zassert_equal(recorded_event_count, 1, "%zu application events", recorded_event_count);
	test_assert_outcome(0, APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY,
			    APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
			    APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW);
	test_assert_pending_confirmation(APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
					 APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	zassert_false(test_last_state()->upload_window_open);

	/* The pending request still times out for its own requester. */
	test_sleep(TEST_AFTER_CONFIRMATION_TIMEOUT);
	zassert_equal(recorded_event_count, 2, "%zu application events", recorded_event_count);
	test_assert_outcome(1, APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT,
			    APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
			    APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
}

/** @verifies FW-06, FW-12 */
ZTEST(application, test_startup_gives_the_fault_records_the_stored_k_and_t)
{
	zassert_equal(startup_fault_parameter_calls, 1U);
	zassert_equal(startup_quarantine_faults,
		      CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE);
	zassert_equal(startup_stable_boot_time_s,
		      CONFIG_TESSERA_SETTINGS_SERVICE_STABLE_BOOT_TIME_S);
}

/** @verifies FW-06, FW-12 */
ZTEST(application, test_change_of_k_or_t_goes_to_the_fault_records)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);

	test_change_parameter(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 5U);
	zassert_equal(application_platform_fault_parameters_set_fake.call_count, 1);
	zassert_equal(application_platform_fault_parameters_set_fake.arg0_val, 5U);
	zassert_equal(application_platform_fault_parameters_set_fake.arg1_val,
		      CONFIG_TESSERA_SETTINGS_SERVICE_STABLE_BOOT_TIME_S);

	test_change_parameter(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME, 120U);
	zassert_equal(application_platform_fault_parameters_set_fake.call_count, 2);
	zassert_equal(application_platform_fault_parameters_set_fake.arg0_val, 5U);
	zassert_equal(application_platform_fault_parameters_set_fake.arg1_val, 120U);

	/* The other parameters do not concern the fault records. */
	test_change_parameter(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT, 1000U);
	zassert_equal(application_platform_fault_parameters_set_fake.call_count, 2);
}

ZTEST(application, test_ranges_of_k_and_t_are_the_ones_of_the_fault_records)
{
	const struct settings_service_parameter_information *faults =
		settings_service_parameter_information(
			SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE);
	const struct settings_service_parameter_information *time =
		settings_service_parameter_information(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME);

	zassert_equal(faults->minimum, FAULT_QUARANTINE_FAULTS_MINIMUM);
	zassert_equal(faults->maximum, FAULT_QUARANTINE_FAULTS_MAXIMUM);
	zassert_equal(time->minimum, FAULT_STABLE_BOOT_TIME_MINIMUM_S);
	zassert_equal(time->maximum, FAULT_STABLE_BOOT_TIME_MAXIMUM_S);
}

/** @verifies FW-10, FW-12 */
ZTEST(application, test_new_inactivity_timeout_restarts_the_timer)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_sleep(TEST_BEFORE_INACTIVITY_TIMEOUT);

	/* Three times the timeout of prj.conf, from the change. */
	test_change_parameter(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
			      CONFIG_TESSERA_SETTINGS_SERVICE_INACTIVITY_TIMEOUT_S * 3U);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);

	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);
	test_assert_state_published(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
}

/** @verifies FW-12 */
ZTEST(application, test_inactivity_timeout_of_zero_disables_deep_sleep)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_change_parameter(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT, 0U);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);
	test_sleep(TEST_AFTER_INACTIVITY_TIMEOUT);

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(recorded_state_count, 2, "deep sleep despite the disabled timeout");
}

/** @verifies FW-12 */
ZTEST(application, test_quiesce_timeout_comes_from_the_settings)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_change_parameter(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT,
			      CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS * 3U);
	test_publish_management_request(MANAGEMENT_REQUEST_REBOOT);

	test_sleep(TEST_AFTER_QUIESCE_TIMEOUT);
	zassert_equal(application_platform_reboot_fake.call_count, 0, "the default timeout used");

	test_sleep(TEST_AFTER_QUIESCE_TIMEOUT);
	test_sleep(TEST_AFTER_QUIESCE_TIMEOUT);
	zassert_equal(application_platform_reboot_fake.call_count, 1);
}

ZTEST(application, test_reboot_waits_for_the_settings_to_quiesce)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);
	const struct crypto_state_message crypto = {.healthy = true, .quiesced = true};
	const struct ble_transport_state_message ble = {
		.state = BLE_TRANSPORT_STATE_OFF,
		.healthy = true,
		.quiesced = true,
	};
	const struct nfc_state_message nfc = {.healthy = true, .quiesced = true};
	const struct security_log_state_message security_log = {.healthy = true, .quiesced = true};

	test_restart(&startup);
	test_publish_management_request(MANAGEMENT_REQUEST_REBOOT);
	zassert_ok(zbus_chan_pub(&crypto_state_channel, &crypto, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&ble_transport_state_channel, &ble, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&nfc_state_channel, &nfc, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&security_log_state_channel, &security_log, TEST_PUBLISH_TIMEOUT));
	test_publish_led_state(true, true);
	zassert_equal(application_platform_reboot_fake.call_count, 0, "settings not quiesced");

	test_publish_settings_state(true, true, false);
	zassert_equal(application_platform_reboot_fake.call_count, 1);
}

/** @verifies FW-13 */
ZTEST(application, test_image_in_test_mode_failing_the_self_test_of_settings_is_reverted)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_BATTERY);

	startup.image_confirmed = false;
	test_restart(&startup);
	test_publish_crypto_self_test(true);
	test_publish_settings_state(false, false, true);

	zassert_equal(application_platform_image_confirm_fake.call_count, 0);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_REVERT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_SETTINGS);
}

ZTEST(application, test_fault_of_the_settings_runs_degraded_with_the_lowest_priority)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart(&startup);
	test_publish_settings_state(false, false, false);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_SETTINGS);

	/* A fault of any other module shows its own code. */
	test_publish_ble_transport(BLE_TRANSPORT_STATE_OFF, false);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_BLE);
	test_publish_ble_transport(BLE_TRANSPORT_STATE_ADVERTISING, true);

	test_publish_settings_state(true, false, false);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NONE);
}

/**
 * @brief Give the version of the image in the secondary slot. Custom fake of
 * application_platform_secondary_image_version().
 *
 * @param[out] version test_secondary_version.
 *
 * @retval 0 Always: the slot holds an image.
 */
static int test_secondary_image_version(struct application_image_version *version)
{
	*version = test_secondary_version;
	return 0;
}

/**
 * @brief Give the firmware record of the log. Custom fake of
 * application_platform_firmware_record_get().
 *
 * @param[out] record test_firmware_record.
 *
 * @retval 0 Always.
 */
static int test_firmware_record_get(struct security_log_firmware *record)
{
	*record = test_firmware_record;
	return 0;
}

/**
 * @brief Keep the firmware record given to the log. Custom fake of
 * application_platform_firmware_record_set().
 *
 * @param record Record, copied to test_firmware_record_written.
 *
 * @retval 0 Always.
 */
static int test_firmware_record_set(const struct security_log_firmware *record)
{
	test_firmware_record_written = *record;
	return 0;
}

/**
 * @brief Check the last event recorded in the security event log.
 *
 * @param type Expected type.
 * @param detail Expected detail.
 * @param value Expected first value.
 * @param value2 Expected second value.
 */
static void test_assert_recorded(enum security_log_event_type type, uint8_t detail, uint32_t value,
				 uint32_t value2)
{
	zassert_true(application_platform_record_event_fake.call_count > 0U, "nothing recorded");
	zassert_equal(application_platform_record_event_fake.arg0_val, type);
	zassert_equal(application_platform_record_event_fake.arg1_val, detail);
	zassert_equal(application_platform_record_event_fake.arg2_val, value);
	zassert_equal(application_platform_record_event_fake.arg3_val, value2);
}

/** @verifies FW-25 */
ZTEST(application, test_upload_window_outcomes_are_recorded_in_the_security_log)
{
	test_restart_with_upload_window_request();
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	zassert_equal(application_platform_record_event_fake.call_count, 1U);
	test_assert_recorded(SECURITY_LOG_EVENT_UPLOAD_WINDOW, SECURITY_LOG_OUTCOME_SUCCEEDED, 0U,
			     0U);

	RESET_FAKE(application_platform_record_event);
	test_restart_with_upload_window_request();
	test_publish_gesture(INPUT_SERVICE_GESTURE_MULTIPLE_PRESS);
	test_assert_recorded(SECURITY_LOG_EVENT_UPLOAD_WINDOW, SECURITY_LOG_OUTCOME_REJECTED, 0U,
			     0U);

	RESET_FAKE(application_platform_record_event);
	test_restart_with_upload_window_request();
	test_sleep(TEST_AFTER_CONFIRMATION_TIMEOUT);
	test_assert_recorded(SECURITY_LOG_EVENT_UPLOAD_WINDOW, SECURITY_LOG_OUTCOME_TIMED_OUT, 0U,
			     0U);

	/* A cancelled request is not an attempt of the host: nothing is recorded. */
	RESET_FAKE(application_platform_record_event);
	test_restart_with_upload_window_request();
	test_publish_power_source(POWER_SOURCE_BATTERY);
	zassert_equal(application_platform_record_event_fake.call_count, 0U);
}

/** @verifies FW-25 */
ZTEST(application, test_accepted_bootloader_request_is_recorded_in_the_security_log)
{
	const struct application_startup_result on_battery =
		test_healthy_startup(POWER_SOURCE_BATTERY);
	const struct application_startup_result on_usb = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&on_battery);
	test_publish_management_request(MANAGEMENT_REQUEST_ENTER_BOOTLOADER);
	zassert_equal(application_platform_record_event_fake.call_count, 0U, "refused request");

	test_restart(&on_usb);
	test_publish_management_request(MANAGEMENT_REQUEST_ENTER_BOOTLOADER);
	zassert_equal(application_platform_record_event_fake.call_count, 1U);
	test_assert_recorded(SECURITY_LOG_EVENT_BOOTLOADER_REQUEST, 0U, 0U, 0U);
}

/** @verifies FW-25 */
ZTEST(application, test_completed_upload_records_the_version_of_the_uploaded_image)
{
	test_restart_with_upload_window_open();
	RESET_FAKE(application_platform_record_event);
	application_platform_secondary_image_version_fake.custom_fake =
		test_secondary_image_version;

	test_publish_management_request(MANAGEMENT_REQUEST_UPLOAD_COMPLETED);

	zassert_equal(application_platform_record_event_fake.call_count, 1U);
	test_assert_recorded(SECURITY_LOG_EVENT_IMAGE_UPLOADED, 0U, SECURITY_LOG_VERSION(1, 6, 2),
			     0U);

	/* A header that cannot be read gives the version 0.0.0. */
	application_platform_secondary_image_version_fake.custom_fake = NULL;
	test_restart_with_upload_window_open();
	RESET_FAKE(application_platform_record_event);
	test_publish_management_request(MANAGEMENT_REQUEST_UPLOAD_COMPLETED);
	test_assert_recorded(SECURITY_LOG_EVENT_IMAGE_UPLOADED, 0U, 0U, 0U);
}

ZTEST(application, test_reboot_waits_for_the_security_log_to_quiesce)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);
	const struct security_log_state_message quiesced = {.healthy = true, .quiesced = true};
	const struct security_log_state_message writing = {
		.healthy = true,
		.writes_pending = true,
	};

	test_restart(&startup);
	zassert_ok(zbus_chan_pub(&security_log_state_channel, &writing, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
	test_publish_management_request(MANAGEMENT_REQUEST_REBOOT);
	test_publish_services_except_led(true, true);
	zassert_ok(zbus_chan_pub(&security_log_state_channel, &writing, TEST_PUBLISH_TIMEOUT));
	test_publish_led_state(true, true);
	zassert_equal(application_platform_reboot_fake.call_count, 0, "log not quiesced");

	zassert_ok(zbus_chan_pub(&security_log_state_channel, &quiesced, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
	zassert_equal(application_platform_reboot_fake.call_count, 1);
}

ZTEST(application, test_fault_of_the_security_log_shows_no_error_code)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);
	const struct security_log_state_message faulty = {.healthy = false};

	test_restart(&startup);
	zassert_ok(zbus_chan_pub(&security_log_state_channel, &faulty, TEST_PUBLISH_TIMEOUT));
	test_application_drain();

	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
	zassert_equal(test_last_state()->error_code, APPLICATION_ERROR_CODE_NONE);
}

/** @verifies FW-25 */
ZTEST(application, test_update_check_without_the_log_records_nothing)
{
	const struct application_platform_update_report report = {.reverted = true};

	application_update_check(&report, true);

	zassert_equal(application_platform_firmware_record_get_fake.call_count, 1U);
	zassert_equal(application_platform_record_event_fake.call_count, 0U);
	zassert_equal(application_platform_firmware_record_set_fake.call_count, 0U);
}

/** @verifies FW-25 */
ZTEST(application, test_update_check_records_a_refused_upload_and_clears_it)
{
	const struct application_platform_update_report report = {0};

	test_firmware_record = (struct security_log_firmware){
		.running_known = true,
		.running = SECURITY_LOG_VERSION(1, 5, 0),
		.pending = true,
		.pending_version = SECURITY_LOG_VERSION(1, 4, 0),
	};
	application_platform_firmware_record_get_fake.custom_fake = test_firmware_record_get;
	application_platform_firmware_record_set_fake.custom_fake = test_firmware_record_set;
	application_platform_running_version_fake.return_val = SECURITY_LOG_VERSION(1, 5, 0);

	application_update_check(&report, true);

	zassert_equal(application_platform_record_event_fake.call_count, 1U);
	test_assert_recorded(SECURITY_LOG_EVENT_UPDATE_REFUSED, 0U, SECURITY_LOG_VERSION(1, 4, 0),
			     SECURITY_LOG_VERSION(1, 5, 0));
	zassert_equal(application_platform_firmware_record_set_fake.call_count, 1U);
	zassert_false(test_firmware_record_written.pending);
	zassert_equal(test_firmware_record_written.running, SECURITY_LOG_VERSION(1, 5, 0));
}

/** @verifies FW-25 */
ZTEST(application, test_update_check_records_a_revert_with_the_reverted_version)
{
	const struct application_platform_update_report report = {
		.reverted = true,
		.version_known = true,
		.version = {.major = 2U, .minor = 0U, .revision = 1U, .build_number = 4U},
	};

	test_firmware_record = (struct security_log_firmware){
		.running_known = true,
		.running = SECURITY_LOG_VERSION(1, 5, 0),
		.pending = true,
		.pending_version = SECURITY_LOG_VERSION(2, 0, 1),
	};
	application_platform_firmware_record_get_fake.custom_fake = test_firmware_record_get;
	application_platform_firmware_record_set_fake.custom_fake = test_firmware_record_set;
	application_platform_running_version_fake.return_val = SECURITY_LOG_VERSION(1, 5, 0);
	application_platform_secondary_image_version_fake.custom_fake =
		test_secondary_image_version;

	application_update_check(&report, true);

	zassert_equal(application_platform_record_event_fake.call_count, 1U);
	test_assert_recorded(SECURITY_LOG_EVENT_UPDATE_REVERTED, 1U, SECURITY_LOG_VERSION(2, 0, 1),
			     SECURITY_LOG_VERSION(1, 5, 0));
	zassert_false(test_firmware_record_written.pending);
}

/** @verifies FW-25, FW-11 */
ZTEST(application, test_update_check_writes_the_record_only_when_it_changes)
{
	const struct application_platform_update_report report = {0};

	test_firmware_record = (struct security_log_firmware){
		.running_known = true,
		.running = SECURITY_LOG_VERSION(1, 5, 0),
	};
	application_platform_firmware_record_get_fake.custom_fake = test_firmware_record_get;
	application_platform_running_version_fake.return_val = SECURITY_LOG_VERSION(1, 5, 0);

	application_update_check(&report, true);

	zassert_equal(application_platform_record_event_fake.call_count, 0U);
	zassert_equal(application_platform_firmware_record_set_fake.call_count, 0U);

	/* A record that cannot be written is reported only. */
	application_platform_running_version_fake.return_val = SECURITY_LOG_VERSION(1, 6, 0);
	application_platform_firmware_record_set_fake.return_val = -EIO;
	application_update_check(&report, true);
	test_assert_recorded(SECURITY_LOG_EVENT_FIRMWARE_INSTALLED,
			     SECURITY_LOG_INSTALLATION_NEW_VERSION, SECURITY_LOG_VERSION(1, 6, 0),
			     SECURITY_LOG_VERSION(1, 5, 0));
	zassert_equal(application_platform_firmware_record_set_fake.call_count, 1U);
}

/**
 * @brief Restart in Run on USB power with the access request of the USB transport pending.
 */
static void test_restart_with_access_request(void)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS);
}

/**
 * @brief Restart with the access window open: request confirmed by a short press.
 */
static void test_restart_with_access_window_open(void)
{
	test_restart_with_access_request();
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	zassert_true(test_last_state()->management_access_open);
	recorded_event_count = 0;
	RESET_FAKE(application_platform_record_event);
}

/** @verifies FW-25 */
ZTEST(application, test_short_press_confirms_the_access_request_and_opens_the_access_window)
{
	test_restart_with_access_request();
	test_assert_pending_confirmation(APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
					 APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS);

	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);

	test_assert_single_event(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
				 APPLICATION_GESTURE_ACTION_CONFIRM);
	zassert_equal(recorded_events[0].confirmation_request,
		      APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS);
	test_assert_no_pending_confirmation();
	zassert_true(test_last_state()->management_access_open);
	zassert_false(test_last_state()->upload_window_open, "only the access window opens");
	test_assert_recorded(SECURITY_LOG_EVENT_ACCESS_WINDOW, SECURITY_LOG_OUTCOME_SUCCEEDED, 0U,
			     0U);
}

/** @verifies FW-25 */
ZTEST(application, test_refused_access_requests_are_recorded_and_open_nothing)
{
	test_restart_with_access_request();
	test_publish_gesture(INPUT_SERVICE_GESTURE_MULTIPLE_PRESS);
	zassert_false(test_last_state()->management_access_open);
	test_assert_recorded(SECURITY_LOG_EVENT_ACCESS_WINDOW, SECURITY_LOG_OUTCOME_REJECTED, 0U,
			     0U);

	test_restart_with_access_request();
	test_sleep(TEST_AFTER_CONFIRMATION_TIMEOUT);
	zassert_false(test_last_state()->management_access_open);
	test_assert_recorded(SECURITY_LOG_EVENT_ACCESS_WINDOW, SECURITY_LOG_OUTCOME_TIMED_OUT, 0U,
			     0U);
}

/** @verifies FW-25 */
ZTEST(application, test_access_window_closes_after_its_timeout)
{
	test_restart_with_access_window_open();

	test_sleep(TEST_AFTER_ACCESS_WINDOW_TIMEOUT);

	zassert_false(test_last_state()->management_access_open);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/** @verifies FW-25 */
ZTEST(application, test_host_closes_the_access_window)
{
	test_restart_with_access_window_open();

	test_publish_management_request(MANAGEMENT_REQUEST_ACCESS_WINDOW_CLOSE);
	zassert_false(test_last_state()->management_access_open);

	/* A close without an open window changes nothing. */
	test_publish_management_request(MANAGEMENT_REQUEST_ACCESS_WINDOW_CLOSE);
	zassert_false(test_last_state()->management_access_open);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
}

/** @verifies FW-25 */
ZTEST(application, test_change_of_power_source_or_error_closes_the_access_window)
{
	test_restart_with_access_window_open();
	test_publish_power_source(POWER_SOURCE_BATTERY);
	zassert_false(test_last_state()->management_access_open);

	test_restart_with_access_window_open();
	test_publish_crypto_health(false);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_false(test_last_state()->management_access_open);
}

ZTEST(application, test_confirmed_access_request_restarts_an_open_access_window)
{
	test_restart_with_access_window_open();
	test_sleep(K_MSEC(CONFIG_TESSERA_APPLICATION_ACCESS_WINDOW_TIMEOUT_S * 1000 / 2));

	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS);
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_sleep(K_MSEC(CONFIG_TESSERA_APPLICATION_ACCESS_WINDOW_TIMEOUT_S * 1000 * 3 / 4));

	zassert_true(test_last_state()->management_access_open, "the timeout started again");
}

/**
 * @brief Publish the state of the crypto service in a step of the erase of the user data, and wait
 * until the application handled it.
 *
 * @param step   Step of the result.
 * @param result Result.
 * @param marked The secure element holds the marker.
 */
static void test_publish_crypto_erase(enum user_data_erase_step step,
				      enum user_data_erase_result result, bool marked)
{
	const struct crypto_state_message message = {
		.activity = CRYPTO_ACTIVITY_IDLE,
		.healthy = true,
		.erase_marker_checked = true,
		.erase_marked = marked,
		.erase_step = step,
		.erase_result = result,
	};

	zassert_ok(zbus_chan_pub(&crypto_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the result of the NFC content service in the erase, and wait until the application
 * handled it.
 *
 * @param result Result.
 */
static void test_publish_nfc_erase(enum user_data_erase_result result)
{
	const struct nfc_state_message message = {.healthy = true, .erase_result = result};

	zassert_ok(zbus_chan_pub(&nfc_state_channel, &message, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the results of the password, security key and token services in the erase, and
 * wait until the application handled them.
 *
 * @param result Result of the three services.
 */
static void test_publish_secure_element_services_erase(enum user_data_erase_result result)
{
	const struct password_state_message password = {.healthy = true, .erase_result = result};
	const struct security_key_state_message security_key = {.healthy = true,
								.erase_result = result};
	const struct token_state_message token = {.healthy = true, .erase_result = result};

	zassert_ok(zbus_chan_pub(&password_state_channel, &password, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&security_key_state_channel, &security_key, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&token_state_channel, &token, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Publish the results of the settings service and of the security event log in the erase,
 * and wait until the application handled them.
 *
 * @param result Result of both.
 */
static void test_publish_storage_erase(enum user_data_erase_result result)
{
	const struct settings_state_message settings = {
		.healthy = true,
		.storage = SETTINGS_SERVICE_STORAGE_LOADED,
		.erase_result = result,
	};
	const struct security_log_state_message security_log = {.healthy = true,
								.erase_result = result};

	zassert_ok(zbus_chan_pub(&settings_state_channel, &settings, TEST_PUBLISH_TIMEOUT));
	zassert_ok(zbus_chan_pub(&security_log_state_channel, &security_log, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
}

/**
 * @brief Check that the application is in Erase, and the step that it published.
 *
 * @param step Expected step.
 */
static void test_assert_erase_step(enum user_data_erase_step step)
{
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERASE, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->user_data_erase_step, step, "step %d, expected %d",
		      test_last_state()->user_data_erase_step, step);
}

/**
 * @brief Check that the application is back in Run on USB power after an erase that failed.
 *
 * @param failed_parts Expected mask of the failed parts.
 */
static void test_assert_erase_failed(uint8_t failed_parts)
{
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_equal(test_last_state()->user_data_erase_step, USER_DATA_ERASE_STEP_NONE);
	zassert_equal(test_last_state()->user_data_erase_failed_parts, failed_parts,
		      "failed parts 0x%02x, expected 0x%02x",
		      test_last_state()->user_data_erase_failed_parts, failed_parts);
	zassert_equal(application_platform_reboot_fake.call_count, 0U);
}

/**
 * @brief Give every service that takes part in the erase a state without a result, as they publish
 * outside Erase.
 */
static void test_clear_erase_results(void)
{
	test_publish_nfc_erase(USER_DATA_ERASE_RESULT_NONE);
	test_publish_secure_element_services_erase(USER_DATA_ERASE_RESULT_NONE);
	test_publish_storage_erase(USER_DATA_ERASE_RESULT_NONE);
}

/**
 * @brief Request the erase of the user data in Run on USB power, and confirm it with a short press.
 */
static void test_confirm_erase(void)
{
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE);
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
}

/**
 * @brief Restart in Run on USB power and start an erase that the user confirmed.
 */
static void test_restart_with_erase(void)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_confirm_erase();
	test_assert_erase_step(USER_DATA_ERASE_STEP_BEGIN);
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_confirmed_erase_goes_through_its_steps_and_reboots)
{
	test_restart_with_erase();
	test_assert_single_event(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED,
				 APPLICATION_GESTURE_ACTION_CONFIRM);
	test_assert_no_pending_confirmation();

	/* The marker is written, and the step goes on. */
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_NONE, true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_BEGIN);
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_DONE, true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_SERVICES);

	/* The step waits for every service. */
	test_publish_secure_element_services_erase(USER_DATA_ERASE_RESULT_DONE);
	test_assert_erase_step(USER_DATA_ERASE_STEP_SERVICES);
	test_publish_nfc_erase(USER_DATA_ERASE_RESULT_DONE);
	test_assert_erase_step(USER_DATA_ERASE_STEP_STORAGE);
	zassert_equal(application_platform_fault_erase_fake.call_count, 0U);

	test_publish_storage_erase(USER_DATA_ERASE_RESULT_DONE);
	test_assert_erase_step(USER_DATA_ERASE_STEP_END);
	zassert_equal(application_platform_fault_erase_fake.call_count, 1U);

	/* The result of the first step is not one of the last step. */
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_DONE, true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_END);
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_END, USER_DATA_ERASE_RESULT_DONE, false);
	test_assert_erase_step(USER_DATA_ERASE_STEP_COMPLETED);
	zassert_equal(test_last_state()->user_data_erase_failed_parts, 0U);
	zassert_equal(application_platform_reboot_fake.call_count, 0U);

	test_sleep(TEST_AFTER_ERASE_COMPLETED);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_REBOOT, APPLICATION_RUN_SUBSTATE_NONE);
	test_publish_services(true, true);
	zassert_equal(application_platform_reboot_fake.call_count, 1U);
	zassert_equal(application_platform_reboot_fake.arg0_val,
		      APPLICATION_PLATFORM_REBOOT_TARGET_APPLICATION);
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_erase_that_the_user_does_not_confirm_does_not_start)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart(&startup);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE);
	test_publish_gesture(INPUT_SERVICE_GESTURE_MULTIPLE_PRESS);
	test_assert_single_event(APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED,
				 APPLICATION_GESTURE_ACTION_REJECT);
	test_assert_erase_failed(0U);

	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_NONE);
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_USER_DATA_ERASE);
	test_sleep(TEST_AFTER_CONFIRMATION_TIMEOUT);
	test_assert_erase_failed(0U);

	/* A confirmation of another request starts no erase. */
	test_announce_usb_request(APPLICATION_CONFIRMATION_REQUEST_MANAGEMENT_ACCESS);
	test_publish_gesture(INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_assert_erase_failed(0U);
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_failed_part_does_not_stop_the_erase_and_the_host_can_read_it)
{
	test_restart_with_erase();
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_FAILED, true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_SERVICES);
	test_publish_nfc_erase(USER_DATA_ERASE_RESULT_FAILED);
	test_publish_secure_element_services_erase(USER_DATA_ERASE_RESULT_DONE);
	test_assert_erase_step(USER_DATA_ERASE_STEP_STORAGE);
	zassert_equal(test_last_state()->user_data_erase_failed_parts,
		      BIT(USER_DATA_ERASE_PART_KEY_RECORDS) | BIT(USER_DATA_ERASE_PART_VCARD),
		      "the log records the parts of the previous steps");
	test_publish_storage_erase(USER_DATA_ERASE_RESULT_DONE);
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_END, USER_DATA_ERASE_RESULT_DONE, false);

	test_assert_erase_failed(BIT(USER_DATA_ERASE_PART_KEY_RECORDS) |
				 BIT(USER_DATA_ERASE_PART_VCARD));

	/* A second erase starts without the failures and the results of the first one. */
	test_clear_erase_results();
	test_confirm_erase();
	test_assert_erase_step(USER_DATA_ERASE_STEP_BEGIN);
	zassert_equal(test_last_state()->user_data_erase_failed_parts, 0U);
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_DONE, true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_SERVICES);
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_services_that_do_not_answer_fail_at_the_time_limit_of_the_step)
{
	test_restart_with_erase();
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_DONE, true);
	test_publish_nfc_erase(USER_DATA_ERASE_RESULT_DONE);
	test_sleep(TEST_AFTER_ERASE_STEP_TIMEOUT);
	test_assert_erase_step(USER_DATA_ERASE_STEP_STORAGE);

	test_sleep(TEST_AFTER_ERASE_STEP_TIMEOUT);
	test_assert_erase_step(USER_DATA_ERASE_STEP_END);

	test_sleep(TEST_AFTER_ERASE_STEP_TIMEOUT);
	test_assert_erase_failed(
		BIT(USER_DATA_ERASE_PART_PASSWORDS) | BIT(USER_DATA_ERASE_PART_SECURITY_KEY) |
		BIT(USER_DATA_ERASE_PART_TOKEN) | BIT(USER_DATA_ERASE_PART_STORAGE) |
		BIT(USER_DATA_ERASE_PART_LOG_RECORD) | BIT(USER_DATA_ERASE_PART_MARKER));
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_erase_without_the_marker_erases_nothing)
{
	test_restart_with_erase();

	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_FAILED, false);

	test_assert_erase_failed(USER_DATA_ERASE_PARTS_ALL);
	zassert_equal(application_platform_fault_erase_fake.call_count, 0U);
	for (size_t index = 0; index < recorded_state_count; index++) {
		zassert_true(recorded_states[index].user_data_erase_step <=
				     USER_DATA_ERASE_STEP_BEGIN,
			     "a service was told to erase");
	}
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_marker_that_cannot_be_removed_does_not_start_another_erase)
{
	test_restart_with_erase();
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_DONE, true);
	test_publish_nfc_erase(USER_DATA_ERASE_RESULT_DONE);
	test_publish_secure_element_services_erase(USER_DATA_ERASE_RESULT_DONE);
	test_publish_storage_erase(USER_DATA_ERASE_RESULT_DONE);
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_END, USER_DATA_ERASE_RESULT_FAILED, true);
	test_assert_erase_failed(BIT(USER_DATA_ERASE_PART_MARKER));

	/* The crypto service leaves the erase: the marker is not new. */
	test_publish_erase_marker(true);
	test_assert_erase_failed(BIT(USER_DATA_ERASE_PART_MARKER));
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_start_up_with_the_marker_completes_the_erase_before_run)
{
	const struct application_startup_result startup =
		test_healthy_startup(POWER_SOURCE_BATTERY);

	test_restart_without_the_marker_check(&startup);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_INIT, APPLICATION_RUN_SUBSTATE_NONE);

	test_publish_erase_marker(true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_BEGIN);
	for (size_t index = 0; index < recorded_state_count; index++) {
		zassert_not_equal(recorded_states[index].lifecycle_state,
				  APPLICATION_LIFECYCLE_STATE_RUN);
	}

	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_DONE, true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_SERVICES);
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_start_up_goes_on_without_the_marker_check_and_erases_when_it_comes)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	test_restart_without_the_marker_check(&startup);
	test_sleep(TEST_AFTER_SELF_TEST_TIMEOUT);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);

	test_publish_erase_marker(true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_BEGIN);
}

/** @verifies REG-08, FW-26, FW-13 */
ZTEST(application, test_image_in_test_mode_completes_the_erase_once_confirmed)
{
	struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);

	startup.image_confirmed = false;
	test_restart(&startup);
	test_publish_settings_state(true, false, true);
	test_publish_crypto_self_test(true);
	zassert_equal(application_platform_image_confirm_fake.call_count, 1U);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_USB_POWERED);

	test_publish_erase_marker(true);
	test_assert_erase_step(USER_DATA_ERASE_STEP_BEGIN);
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_requests_and_gestures_do_not_interrupt_the_erase)
{
	test_restart_with_erase();
	recorded_event_count = 0;

	test_publish_management_request(MANAGEMENT_REQUEST_REBOOT);
	test_publish_management_request(MANAGEMENT_REQUEST_ENTER_BOOTLOADER);
	test_publish_gesture(INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS);
	test_publish_power_source(POWER_SOURCE_BATTERY);
	test_publish_deep_sleep_gesture();
	test_assert_erase_step(USER_DATA_ERASE_STEP_BEGIN);
	zassert_equal(recorded_event_count, 0U, "a gesture had an action");

	test_announce_security_key_request(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	test_assert_no_pending_confirmation();
	test_assert_outcome(0, APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED,
			    APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
			    APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	test_announce_security_key_request(APPLICATION_CONFIRMATION_REQUEST_NONE);

	/* The power source of the end counts. */
	test_publish_crypto_erase(USER_DATA_ERASE_STEP_BEGIN, USER_DATA_ERASE_RESULT_FAILED, false);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_RUN_SUBSTATE_BATTERY);
}

/** @verifies REG-08, FW-26 */
ZTEST(application, test_essential_fault_reported_in_init_or_erase_goes_to_error_at_its_end)
{
	const struct application_startup_result startup = test_healthy_startup(POWER_SOURCE_USB);
	const struct crypto_state_message faulty = {
		.activity = CRYPTO_ACTIVITY_IDLE,
		.healthy = false,
		.erase_marker_checked = true,
		.erase_step = USER_DATA_ERASE_STEP_BEGIN,
		.erase_result = USER_DATA_ERASE_RESULT_FAILED,
	};

	test_restart_without_the_marker_check(&startup);
	test_publish_crypto_health(false);
	test_assert_state(APPLICATION_LIFECYCLE_STATE_INIT, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_ok(zbus_chan_pub(&crypto_state_channel, &faulty, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);

	test_restart_with_erase();
	zassert_ok(zbus_chan_pub(&crypto_state_channel, &faulty, TEST_PUBLISH_TIMEOUT));
	test_application_drain();
	test_assert_state(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_RUN_SUBSTATE_NONE);
	zassert_equal(test_last_state()->user_data_erase_failed_parts, USER_DATA_ERASE_PARTS_ALL);
}
