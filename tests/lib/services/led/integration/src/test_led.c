/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the LED service: the module drives LED-2 on the GPIO emulator, at the pin
 * of the board (app.overlay), from the messages that the tests publish on the observed channels.
 *
 * A callback of the GPIO emulator records every change of the output with its uptime, so that the
 * tests check the edges of LED-2 to the millisecond. The tick rate is that of the badge: each
 * deadline is rounded up to a tick, whose uptime in milliseconds is the deadline itself.
 *
 * The suite setup publishes a charge in progress, starts the module while the application is in
 * Init, then enters Run: the edges after the start show the facts that the module read at its
 * start. Before each test the facts return to a running application with nothing to show, and
 * LED-2 is off.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/kernel.h>
#include <zephyr/spinlock.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/ble_transport.h>
#include <tessera/crypto.h>
#include <tessera/input_service.h>
#include <tessera/led.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>
#include <tessera/power.h>

#define TEST_EDGES_MAX 64

/** Longest wait to publish or read a zbus message. */
#define TEST_CHANNEL_TIMEOUT K_MSEC(100)

/** Time for every one-shot and for the end of the crypto pattern to pass. */
#define TEST_SETTLE_MS 2000

/** Time recorded after the entry into Run in the suite setup. */
#define TEST_AFTER_START_MS 2500

/** BLE connected: period, and the edges of one period. */
#define TEST_BLE_CONNECTED_PERIOD_MS 2000
#define TEST_BLE_CONNECTED_PERIODS   10

/** Error-code pattern: burst, pause, code steps and final pause. */
#define TEST_ERROR_BURST_STEP_MS  100
#define TEST_ERROR_BURST_BLINKS   10
#define TEST_ERROR_BURST_PAUSE_MS 1000
#define TEST_ERROR_CODE_STEP_MS   300
#define TEST_ERROR_FINAL_PAUSE_MS 2000

/** Idle time in which the LED queue must not run. */
#define TEST_IDLE_MS 60000

MODULE_RUNTIME_DECLARE(led);

/** An edge of LED-2: its time and the new level. */
struct test_edge {
	int64_t time_ms;
	bool on;
};

/** LED-2. */
static const struct gpio_dt_spec test_led = GPIO_DT_SPEC_GET(DT_NODELABEL(sys_led), gpios);

/** Callback of the GPIO emulator on the writes of LED-2. */
static struct gpio_callback test_led_callback;

/** Lock of the recorded edges: written on the LED queue, read by the tests. */
static struct k_spinlock test_lock;

/** Edges recorded since the last clear. */
static struct test_edge test_edges[TEST_EDGES_MAX];

/** Number of edges recorded. */
static size_t test_edge_count;

/** More edges than the record holds. */
static bool test_edges_overflow;

/** Level of LED-2 at the last write. */
static bool test_level;

/** Copy of the recorded edges, compared by the tests. */
static struct test_edge test_snapshot[TEST_EDGES_MAX];

/** Expected edges built by a test. */
static struct test_edge test_expected[TEST_EDGES_MAX];

/** Application state published by the tests. */
static struct application_state_message test_application_state;

/** LED-2 was on right after the start of the module. */
static bool test_on_at_start;

/** State on led_state_channel right after the start of the module. */
static struct led_state_message test_state_at_start;

/** Uptime of the entry into Run in the suite setup. */
static int64_t test_run_entry_ms;

/** Edges recorded after the entry into Run in the suite setup. */
static struct test_edge test_edges_after_start[TEST_EDGES_MAX];

/** Number of edges recorded after the entry into Run. */
static size_t test_edge_count_after_start;

/**
 * @brief Record a write of LED-2 that changed its level. Runs on the LED queue.
 *
 * @param port GPIO port (unused).
 * @param callback Callback (unused).
 * @param pins Pins written (unused: the callback is on LED-2 only).
 */
static void test_on_led_write(const struct device *port, struct gpio_callback *callback,
			      gpio_port_pins_t pins)
{
	const bool on = (gpio_emul_output_get_dt(&test_led) == 1);
	k_spinlock_key_t key;

	ARG_UNUSED(port);
	ARG_UNUSED(callback);
	ARG_UNUSED(pins);

	key = k_spin_lock(&test_lock);
	if (on != test_level) {
		if (test_edge_count < ARRAY_SIZE(test_edges)) {
			test_edges[test_edge_count].time_ms = k_uptime_get();
			test_edges[test_edge_count].on = on;
			test_edge_count++;
		} else {
			test_edges_overflow = true;
		}
		test_level = on;
	}
	k_spin_unlock(&test_lock, key);
}

/** @brief Forget the recorded edges, keeping the level. */
static void test_clear_edges(void)
{
	k_spinlock_key_t key = k_spin_lock(&test_lock);

	test_edge_count = 0U;
	test_edges_overflow = false;
	k_spin_unlock(&test_lock, key);
}

/**
 * @brief Copy the recorded edges.
 *
 * @param[out] copy Copy, TEST_EDGES_MAX edges.
 *
 * @return Number of edges copied.
 */
static size_t test_take_edges(struct test_edge *copy)
{
	k_spinlock_key_t key = k_spin_lock(&test_lock);
	const size_t count = test_edge_count;
	const bool overflow = test_edges_overflow;

	(void)memcpy(copy, test_edges, count * sizeof(test_edges[0]));
	k_spin_unlock(&test_lock, key);

	zassert_false(overflow, "more than %d edges", TEST_EDGES_MAX);

	return count;
}

/**
 * @brief Compare edges with the expected ones.
 *
 * @param recorded Recorded edges.
 * @param recorded_count Number of recorded edges.
 * @param expected Expected edges, times relative to the base.
 * @param count Number of expected edges.
 * @param base_ms Base of the expected times.
 */
static void test_compare_edges(const struct test_edge *recorded, size_t recorded_count,
			       const struct test_edge *expected, size_t count, int64_t base_ms)
{
	zassert_equal(recorded_count, count, "%zu edges, expected %zu", recorded_count, count);

	for (size_t index = 0; index < count; index++) {
		zassert_equal(recorded[index].time_ms - base_ms, expected[index].time_ms,
			      "edge %zu at +%lld, expected +%lld", index,
			      (long long)(recorded[index].time_ms - base_ms),
			      (long long)expected[index].time_ms);
		zassert_equal(recorded[index].on, expected[index].on, "edge %zu level", index);
	}
}

/**
 * @brief Check the edges recorded since the last clear.
 *
 * @param expected Expected edges, times relative to the base.
 * @param count Number of expected edges.
 * @param base_ms Base of the expected times.
 */
static void test_assert_edges(const struct test_edge *expected, size_t count, int64_t base_ms)
{
	const size_t recorded_count = test_take_edges(test_snapshot);

	test_compare_edges(test_snapshot, recorded_count, expected, count, base_ms);
}

/**
 * @brief Add an expected edge to test_expected.
 *
 * @param count Number of expected edges so far, incremented.
 * @param time_ms Time of the edge, relative to the base.
 * @param on New level.
 */
static void test_expect(size_t *count, int64_t time_ms, bool on)
{
	zassert_true(*count < ARRAY_SIZE(test_expected), "too many expected edges");
	test_expected[*count].time_ms = time_ms;
	test_expected[*count].on = on;
	(*count)++;
}

/**
 * @brief Sleep until an uptime.
 *
 * @param base_ms Base uptime.
 * @param offset_ms Time after the base.
 */
static void test_sleep_until(int64_t base_ms, int64_t offset_ms)
{
	(void)k_sleep(K_TIMEOUT_ABS_MS(base_ms + offset_ms));
}

/**
 * @brief Publish a message.
 *
 * @param channel Channel.
 * @param message Message.
 */
static void test_publish(const struct zbus_channel *channel, const void *message)
{
	zassert_ok(zbus_chan_pub(channel, message, TEST_CHANNEL_TIMEOUT));
}

/**
 * @brief Publish the application state with a lifecycle state and an error code.
 *
 * @param lifecycle_state Lifecycle state.
 * @param error_code Error code.
 */
static void test_set_lifecycle(enum application_lifecycle_state lifecycle_state,
			       enum application_error_code error_code)
{
	test_application_state.lifecycle_state = lifecycle_state;
	test_application_state.error_code = error_code;
	test_publish(&application_state_channel, &test_application_state);
}

/**
 * @brief Publish an application event.
 *
 * @param type Type of the event.
 */
static void test_send_application_event(enum application_event_type type)
{
	const struct application_event_message message = {.type = type};

	test_publish(&application_event_channel, &message);
}

/**
 * @brief Publish a press phase of the BOOT button.
 *
 * @param phase Press phase.
 */
static void test_send_press_phase(enum input_service_press_phase phase)
{
	const struct input_service_event_message message = {
		.button = INPUT_SERVICE_BUTTON_BOOT,
		.type = INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE,
		.phase = phase,
	};

	test_publish(&input_service_event_channel, &message);
}

/**
 * @brief Publish the power state: on USB with a charger state, on battery without one.
 *
 * @param charge Charger state.
 */
static void test_set_charge(enum power_charge_state charge)
{
	const struct power_state_message message = {
		.source = (charge == POWER_CHARGE_STATE_NONE) ? POWER_SOURCE_BATTERY
							      : POWER_SOURCE_USB,
		.charge = charge,
	};

	test_publish(&power_state_channel, &message);
}

/**
 * @brief Publish the crypto state.
 *
 * @param activity Activity of the crypto service.
 */
static void test_set_crypto(enum crypto_activity activity)
{
	const struct crypto_state_message message = {
		.activity = activity,
		.healthy = true,
		.quiesced = (activity == CRYPTO_ACTIVITY_IDLE),
	};

	test_publish(&crypto_state_channel, &message);
}

/**
 * @brief Publish the BLE transport state.
 *
 * @param state State of BLE.
 */
static void test_set_ble(enum ble_transport_state state)
{
	const struct ble_transport_state_message message = {.state = state, .healthy = true};

	test_publish(&ble_transport_state_channel, &message);
}

/**
 * @brief Publish an NFC event.
 */
static void test_send_nfc_event(void)
{
	const struct nfc_event_message message = {.event = NFC_EVENT_NDEF_READ};

	test_publish(&nfc_event_channel, &message);
}

/**
 * @brief Read led_state_channel.
 *
 * @return Current state.
 */
static struct led_state_message test_read_state(void)
{
	struct led_state_message state;

	zassert_ok(zbus_chan_read(&led_state_channel, &state, TEST_CHANNEL_TIMEOUT));

	return state;
}

/**
 * @brief Suite setup: publish a charge in progress, start the module in Init, enter Run and record
 * the edges that follow.
 *
 * @return No fixture.
 */
static void *test_setup(void)
{
	test_application_state = (struct application_state_message){
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.error_code = APPLICATION_ERROR_CODE_NONE,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
	};

	gpio_init_callback(&test_led_callback, test_on_led_write, BIT(test_led.pin));
	zassert_ok(gpio_add_callback_dt(&test_led, &test_led_callback));

	/* Published before the start of the module, which reads it. */
	test_set_charge(POWER_CHARGE_STATE_CHARGING);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(led)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(led), K_SECONDS(1)));

	test_on_at_start = (gpio_emul_output_get_dt(&test_led) == 1);
	test_state_at_start = test_read_state();

	test_run_entry_ms = k_uptime_get();
	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_ERROR_CODE_NONE);
	test_sleep_until(test_run_entry_ms, TEST_AFTER_START_MS);
	test_edge_count_after_start = test_take_edges(test_edges_after_start);

	return NULL;
}

/**
 * @brief Before each test: a running application with nothing to show, LED-2 off, no edge.
 *
 * @param fixture No fixture.
 */
static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_ERROR_CODE_NONE);
	test_set_charge(POWER_CHARGE_STATE_NONE);
	test_set_crypto(CRYPTO_ACTIVITY_IDLE);
	test_set_ble(BLE_TRANSPORT_STATE_OFF);
	test_send_press_phase(INPUT_SERVICE_PRESS_PHASE_RELEASED);
	k_sleep(K_MSEC(TEST_SETTLE_MS));

	zassert_equal(gpio_emul_output_get_dt(&test_led), 0, "LED-2 on before the test");
	test_clear_edges();
}

ZTEST_SUITE(led_integration, NULL, test_setup, test_before, NULL, NULL);

/** @verifies SW-11, FR-07 */
ZTEST(led_integration, test_start_reads_the_state_channels)
{
	/* The application start, then the charge that the module read at its start. */
	static const struct test_edge expected[] = {
		{0, true},   {50, false},  {250, true}, {300, false},
		{500, true}, {550, false}, {750, true}, {1750, false},
	};

	zassert_false(test_on_at_start, "LED-2 on in Init");
	zassert_true(test_state_at_start.healthy, "unhealthy at the start");
	zassert_false(test_state_at_start.quiesced, "quiesced at the start");
	test_compare_edges(test_edges_after_start, test_edge_count_after_start, expected,
			   ARRAY_SIZE(expected), test_run_entry_ms);
}

/** @verifies SW-11 */
ZTEST(led_integration, test_application_start_then_update_reverted)
{
	static const struct test_edge expected[] = {
		{0, true},    {50, false}, {250, true},  {300, false}, {500, true},
		{550, false}, {750, true}, {850, false}, {950, true},  {1050, false},
	};
	int64_t base_ms;

	/* The bootloader reverted the update: reported in Init, which shows nothing. */
	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_INIT, APPLICATION_ERROR_CODE_NONE);
	test_send_application_event(APPLICATION_EVENT_TYPE_UPDATE_REVERTED);
	k_sleep(K_MSEC(100));
	test_assert_edges(NULL, 0U, 0);

	base_ms = k_uptime_get();
	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_ERROR_CODE_NONE);
	test_sleep_until(base_ms, TEST_SETTLE_MS);

	test_assert_edges(expected, ARRAY_SIZE(expected), base_ms);
}

/** @verifies SW-11, FR-07 */
ZTEST(led_integration, test_steps_keep_their_times)
{
	size_t count = 0U;
	int64_t base_ms = k_uptime_get();

	test_set_ble(BLE_TRANSPORT_STATE_CONNECTED);
	test_sleep_until(base_ms, (TEST_BLE_CONNECTED_PERIODS * TEST_BLE_CONNECTED_PERIOD_MS) - 1);

	/* 20 ms on, 200 ms off, 20 ms on, 1760 ms off: every edge on the grid of the start. */
	for (int64_t period = 0; period < TEST_BLE_CONNECTED_PERIODS; period++) {
		const int64_t start_ms = period * TEST_BLE_CONNECTED_PERIOD_MS;

		test_expect(&count, start_ms, true);
		test_expect(&count, start_ms + 20, false);
		test_expect(&count, start_ms + 220, true);
		test_expect(&count, start_ms + 240, false);
	}

	test_assert_edges(test_expected, count, base_ms);
}

/** @verifies FW-08, SW-11 */
ZTEST(led_integration, test_error_code_pattern)
{
	const int64_t code = APPLICATION_ERROR_CODE_TOKEN;
	const int64_t code_start_ms = (2 * TEST_ERROR_BURST_BLINKS * TEST_ERROR_BURST_STEP_MS) +
				      TEST_ERROR_BURST_PAUSE_MS;
	const int64_t cycle_ms =
		code_start_ms + (2 * code * TEST_ERROR_CODE_STEP_MS) + TEST_ERROR_FINAL_PAUSE_MS;
	size_t count = 0U;
	int64_t base_ms = k_uptime_get();

	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_ERROR, APPLICATION_ERROR_CODE_TOKEN);
	test_sleep_until(base_ms, cycle_ms + TEST_ERROR_BURST_STEP_MS - 1);

	for (int64_t blink = 0; blink < TEST_ERROR_BURST_BLINKS; blink++) {
		test_expect(&count, 2 * blink * TEST_ERROR_BURST_STEP_MS, true);
		test_expect(&count, ((2 * blink) + 1) * TEST_ERROR_BURST_STEP_MS, false);
	}
	for (int64_t blink = 0; blink < code; blink++) {
		test_expect(&count, code_start_ms + (2 * blink * TEST_ERROR_CODE_STEP_MS), true);
		test_expect(&count, code_start_ms + (((2 * blink) + 1) * TEST_ERROR_CODE_STEP_MS),
			    false);
	}
	test_expect(&count, cycle_ms, true);

	test_assert_edges(test_expected, count, base_ms);
}

/** @verifies SW-11 */
ZTEST(led_integration, test_button_held_shows_from_long_to_discarded)
{
	static const struct test_edge expected[] = {{1000, true}, {3000, false}};
	int64_t base_ms = k_uptime_get();

	test_send_press_phase(INPUT_SERVICE_PRESS_PHASE_PRESSED);
	test_sleep_until(base_ms, 1000);
	test_send_press_phase(INPUT_SERVICE_PRESS_PHASE_LONG);
	test_sleep_until(base_ms, 3000);
	test_send_press_phase(INPUT_SERVICE_PRESS_PHASE_DISCARDED);
	test_sleep_until(base_ms, 3500);
	test_send_press_phase(INPUT_SERVICE_PRESS_PHASE_RELEASED);
	test_sleep_until(base_ms, 4000);

	test_assert_edges(expected, ARRAY_SIZE(expected), base_ms);
}

/** @verifies FR-06 */
ZTEST(led_integration, test_nfc_event_shows_its_one_shot)
{
	static const struct test_edge expected[] = {
		{0, true},    {50, false}, {100, true},  {150, false}, {200, true},
		{250, false}, {300, true}, {350, false}, {400, true},  {450, false},
	};
	int64_t base_ms = k_uptime_get();

	test_send_nfc_event();
	test_sleep_until(base_ms, 1000);

	test_assert_edges(expected, ARRAY_SIZE(expected), base_ms);
}

/** @verifies FR-07 */
ZTEST(led_integration, test_charger_fault)
{
	static const struct test_edge expected[] = {
		{0, true},
		{500, false},
		{1000, true},
		{1500, false},
	};
	int64_t base_ms = k_uptime_get();

	test_set_charge(POWER_CHARGE_STATE_FAULT);
	test_sleep_until(base_ms, 1999);

	test_assert_edges(expected, ARRAY_SIZE(expected), base_ms);
}

/** @verifies FR-07 */
ZTEST(led_integration, test_crypto_ends_its_period)
{
	/* Idle at +500 ms: the pattern ends with its period at +800 ms, LED-2 already off. */
	static const struct test_edge expected[] = {
		{0, true},
		{200, false},
		{400, true},
		{600, false},
	};
	int64_t base_ms = k_uptime_get();

	test_set_crypto(CRYPTO_ACTIVITY_BUSY);
	test_sleep_until(base_ms, 500);
	test_set_crypto(CRYPTO_ACTIVITY_IDLE);
	test_sleep_until(base_ms, TEST_SETTLE_MS);

	test_assert_edges(expected, ARRAY_SIZE(expected), base_ms);
}

/** @verifies SW-11 */
ZTEST(led_integration, test_idle_leaves_no_wake_up)
{
	static const struct test_edge expected[] = {{0, true}, {500, false}};
	struct module_runtime_status before;
	struct module_runtime_status after;
	int64_t base_ms = k_uptime_get();

	test_send_application_event(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED);
	test_sleep_until(base_ms, 1000);
	test_assert_edges(expected, ARRAY_SIZE(expected), base_ms);

	/* Nothing to show: no work item of the LED queue runs, so no timer is left. */
	module_runtime_status_get(MODULE_RUNTIME_GET(led), &before);
	k_sleep(K_MSEC(TEST_IDLE_MS));
	module_runtime_status_get(MODULE_RUNTIME_GET(led), &after);

	zassert_equal(after.last_activity_time, before.last_activity_time,
		      "the LED queue ran while idle");
	test_assert_edges(expected, ARRAY_SIZE(expected), base_ms);
}

/** @verifies SW-11 */
ZTEST(led_integration, test_transient_state_quiesces_after_the_outcome)
{
	static const struct test_edge expected[] = {{0, true}, {500, false}};
	struct led_state_message state;
	int64_t base_ms = k_uptime_get();

	/* A double press on battery: accepted, then System OFF. */
	test_send_application_event(APPLICATION_EVENT_TYPE_GESTURE_ACCEPTED);
	test_sleep_until(base_ms, 100);
	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF, APPLICATION_ERROR_CODE_NONE);

	test_sleep_until(base_ms, 400);
	state = test_read_state();
	zassert_false(state.quiesced, "quiesced while accepted shows");

	test_sleep_until(base_ms, 600);
	state = test_read_state();
	zassert_true(state.quiesced, "not quiesced after accepted");
	zassert_true(state.healthy, "unhealthy");
	test_assert_edges(expected, ARRAY_SIZE(expected), base_ms);

	/* Out of the transient state, the service is no longer quiesced. */
	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN, APPLICATION_ERROR_CODE_NONE);
	k_sleep(K_MSEC(10));
	zassert_false(test_read_state().quiesced, "quiesced in Run");
}
