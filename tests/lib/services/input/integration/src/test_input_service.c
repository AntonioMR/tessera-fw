/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the input service: the module with the gpio-keys driver on the GPIO
 * emulator, BOOT on pin 25 and USER on pin 26 (app.overlay).
 *
 * The tests drive the pins and record every message of input_service_event_channel with its
 * uptime. Timings: the gpio-keys debounce of the overlay and the Kconfig thresholds of the
 * service, the defaults.
 *
 * The suite setup presses BOOT before the module starts, then releases it: the press that is
 * already active when the service starts gives no event.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/dt-bindings/input/input-event-codes.h>
#include <zephyr/input/input.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/input_service.h>
#include <tessera/module_runtime.h>

#define TEST_BOOT_PIN 25
#define TEST_USER_PIN 26

#define TEST_DEBOUNCE_MS   DT_PROP(DT_PARENT(DT_NODELABEL(boot_button)), debounce_interval_ms)
#define TEST_EXTRA_LONG_MS CONFIG_TESSERA_INPUT_SERVICE_EXTRA_LONG_PRESS_MS
#define TEST_GAP_MS        CONFIG_TESSERA_INPUT_SERVICE_SEQUENCE_GAP_MS
#define TEST_PAUSE_MS      CONFIG_TESSERA_INPUT_SERVICE_PASSWORD_PAUSE_MS

/* A short press, a bounce shorter than the debounce, and a quiet time that ends every sequence. */
#define TEST_SHORT_HELD_MS 100
#define TEST_BOUNCE_MS     5
#define TEST_QUIET_MS      (TEST_PAUSE_MS + 200)

/* Margin on the time of an event: the ticks of the debounce and of the deadlines. */
#define TEST_TIME_MARGIN_MS 3

#define TEST_RECORDED_EVENTS_MAX 32

MODULE_RUNTIME_DECLARE(input_service);

/** A message of input_service_event_channel and its uptime. */
struct test_recorded_event {
	int64_t time_ms;
	struct input_service_event_message message;
};

static const struct device *const test_gpio = DEVICE_DT_GET(DT_NODELABEL(gpio0));

static struct test_recorded_event recorded_events[TEST_RECORDED_EVENTS_MAX];
static size_t recorded_event_count;

/* Events recorded from the start of the module to the end of the suite setup. */
static size_t startup_event_count;

/**
 * @brief Record each input event. Runs in the publisher context: the module queue.
 *
 * @param channel input_service_event_channel.
 */
static void test_on_input_event(const struct zbus_channel *channel)
{
	const struct input_service_event_message *message = zbus_chan_const_msg(channel);

	if (recorded_event_count < ARRAY_SIZE(recorded_events)) {
		recorded_events[recorded_event_count].time_ms = k_uptime_get();
		recorded_events[recorded_event_count].message = *message;
	}
	recorded_event_count++;
}

ZBUS_LISTENER_DEFINE(test_input_listener, test_on_input_event);
ZBUS_CHAN_ADD_OBS(input_service_event_channel, test_input_listener, 1);

/**
 * @brief Set the level of a button pin.
 *
 * @param pin Pin of the button.
 * @param pressed The button is pressed.
 */
static void test_set_pin(gpio_pin_t pin, bool pressed)
{
	zassert_ok(gpio_emul_input_set(test_gpio, pin, pressed ? 1 : 0));
}

/**
 * @brief Press a button pin, hold it, release it.
 *
 * @param pin Pin of the button.
 * @param held_ms Time from the press to the release.
 *
 * @return Uptime of the release.
 */
static int64_t test_click(gpio_pin_t pin, int32_t held_ms)
{
	test_set_pin(pin, true);
	k_msleep(held_ms);
	test_set_pin(pin, false);

	return k_uptime_get();
}

/**
 * @brief Number of recorded gestures.
 *
 * @return Gesture count.
 */
static size_t test_gesture_count(void)
{
	size_t count = 0;

	zassert_true(recorded_event_count <= ARRAY_SIZE(recorded_events), "too many events");
	for (size_t index = 0; index < recorded_event_count; index++) {
		if (recorded_events[index].message.type == INPUT_SERVICE_EVENT_TYPE_GESTURE) {
			count++;
		}
	}

	return count;
}

/**
 * @brief Find a recorded gesture.
 *
 * @param position Position among the gestures, from 0.
 *
 * @return The recorded event.
 */
static const struct test_recorded_event *test_gesture_event(size_t position)
{
	size_t found = 0;

	for (size_t index = 0; index < MIN(recorded_event_count, ARRAY_SIZE(recorded_events));
	     index++) {
		if (recorded_events[index].message.type != INPUT_SERVICE_EVENT_TYPE_GESTURE) {
			continue;
		}
		if (found == position) {
			return &recorded_events[index];
		}
		found++;
	}

	zassert_unreachable("gesture %zu not recorded", position);

	return NULL;
}

/**
 * @brief Check a recorded gesture.
 *
 * @param position Position among the gestures, from 0.
 * @param button Expected button.
 * @param gesture Expected gesture.
 */
static void test_assert_gesture(size_t position, enum input_service_button button,
				enum input_service_gesture gesture)
{
	const struct test_recorded_event *event = test_gesture_event(position);

	zassert_equal(event->message.button, button, "gesture %zu on button %d, expected %d",
		      position, event->message.button, button);
	zassert_equal(event->message.gesture, gesture, "gesture %zu is %d, expected %d", position,
		      event->message.gesture, gesture);
}

/**
 * @brief Check the time of a recorded event.
 *
 * @param event Recorded event.
 * @param expected_ms Expected uptime, the earliest.
 */
static void test_assert_time(const struct test_recorded_event *event, int64_t expected_ms)
{
	zassert_between_inclusive(event->time_ms, expected_ms, expected_ms + TEST_TIME_MARGIN_MS,
				  "event at %lld, expected %lld", (long long)event->time_ms,
				  (long long)expected_ms);
}

/**
 * @brief Count the recorded press phases of a type.
 *
 * @param phase Press phase.
 *
 * @return Number of such phases.
 */
static size_t test_phase_count(enum input_service_press_phase phase)
{
	size_t count = 0;

	for (size_t index = 0; index < MIN(recorded_event_count, ARRAY_SIZE(recorded_events));
	     index++) {
		const struct input_service_event_message *message = &recorded_events[index].message;

		if ((message->type == INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE) &&
		    (message->phase == phase)) {
			count++;
		}
	}

	return count;
}

/**
 * @brief Suite setup: start the module while BOOT is held, then release BOOT.
 *
 * @return NULL: no suite fixture.
 */
static void *input_service_setup(void)
{
	zassert_true(device_is_ready(test_gpio));

	/* gpio-keys is suspended: the press reports nothing until the module resumes it. */
	test_set_pin(TEST_BOOT_PIN, true);
	k_msleep(TEST_DEBOUNCE_MS * 2);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(input_service)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(input_service), K_SECONDS(1)));

	k_msleep(TEST_SHORT_HELD_MS);
	test_set_pin(TEST_BOOT_PIN, false);
	k_msleep(TEST_QUIET_MS);
	startup_event_count = recorded_event_count;

	return NULL;
}

/**
 * @brief Before each test: buttons released, every sequence ended, no recorded event.
 *
 * @param fixture Unused.
 */
static void input_service_before(void *fixture)
{
	ARG_UNUSED(fixture);

	test_set_pin(TEST_BOOT_PIN, false);
	test_set_pin(TEST_USER_PIN, false);
	k_msleep(TEST_QUIET_MS);
	recorded_event_count = 0;
}

ZTEST_SUITE(input_service, NULL, input_service_setup, input_service_before, NULL, NULL);

ZTEST(input_service, test_press_active_at_start_is_ignored_until_its_release)
{
	zassert_equal(startup_event_count, 0, "%zu events from the press held at start",
		      startup_event_count);
}

/** @verifies SW-10 */
ZTEST(input_service, test_short_press_is_recognised_at_the_end_of_the_sequence)
{
	const int64_t release_ms = test_click(TEST_BOOT_PIN, TEST_SHORT_HELD_MS);

	k_msleep(TEST_QUIET_MS);

	zassert_equal(test_phase_count(INPUT_SERVICE_PRESS_PHASE_PRESSED), 1);
	zassert_equal(test_phase_count(INPUT_SERVICE_PRESS_PHASE_RELEASED), 1);
	zassert_equal(test_gesture_count(), 1);
	test_assert_gesture(0, INPUT_SERVICE_BUTTON_BOOT, INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_assert_time(test_gesture_event(0), release_ms + TEST_DEBOUNCE_MS + TEST_GAP_MS + 1);
}

/** @verifies SW-10 */
ZTEST(input_service, test_double_press_waits_for_the_password_pause)
{
	int64_t release_ms = test_click(TEST_BOOT_PIN, TEST_SHORT_HELD_MS);

	k_msleep(TEST_GAP_MS / 2);
	release_ms = test_click(TEST_BOOT_PIN, TEST_SHORT_HELD_MS);
	k_msleep(TEST_QUIET_MS);

	zassert_equal(test_gesture_count(), 1);
	test_assert_gesture(0, INPUT_SERVICE_BUTTON_BOOT, INPUT_SERVICE_GESTURE_DOUBLE_PRESS);
	test_assert_time(test_gesture_event(0), release_ms + TEST_DEBOUNCE_MS + TEST_PAUSE_MS + 1);
}

/** @verifies SW-10 */
ZTEST(input_service, test_bounces_shorter_than_the_debounce_are_filtered)
{
	/* A glitch: no event at all. */
	test_set_pin(TEST_BOOT_PIN, true);
	k_msleep(TEST_BOUNCE_MS);
	test_set_pin(TEST_BOOT_PIN, false);
	k_msleep(TEST_QUIET_MS);
	zassert_equal(recorded_event_count, 0, "%zu events from a glitch", recorded_event_count);

	/* A bouncing press: one press. */
	test_set_pin(TEST_BOOT_PIN, true);
	k_msleep(TEST_BOUNCE_MS);
	test_set_pin(TEST_BOOT_PIN, false);
	k_msleep(TEST_BOUNCE_MS);
	(void)test_click(TEST_BOOT_PIN, TEST_SHORT_HELD_MS);
	k_msleep(TEST_QUIET_MS);

	zassert_equal(test_phase_count(INPUT_SERVICE_PRESS_PHASE_PRESSED), 1);
	zassert_equal(test_gesture_count(), 1);
	test_assert_gesture(0, INPUT_SERVICE_BUTTON_BOOT, INPUT_SERVICE_GESTURE_SHORT_PRESS);
}

/** @verifies SW-10 */
ZTEST(input_service, test_extra_long_press_is_recognised_while_held)
{
	int64_t press_ms;

	test_set_pin(TEST_BOOT_PIN, true);
	press_ms = k_uptime_get();
	k_msleep(TEST_EXTRA_LONG_MS + TEST_DEBOUNCE_MS + 100);

	zassert_equal(test_gesture_count(), 1, "extra-long press not recognised while held");
	test_assert_gesture(0, INPUT_SERVICE_BUTTON_BOOT, INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS);
	test_assert_time(test_gesture_event(0), press_ms + TEST_DEBOUNCE_MS + TEST_EXTRA_LONG_MS);
	zassert_equal(test_phase_count(INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG), 1);

	test_set_pin(TEST_BOOT_PIN, false);
	k_msleep(TEST_QUIET_MS);
	zassert_equal(test_gesture_count(), 1);
	zassert_equal(test_phase_count(INPUT_SERVICE_PRESS_PHASE_RELEASED), 1);
}

/** @verifies SW-10 */
ZTEST(input_service, test_each_button_has_its_own_sequence)
{
	/* Interleaved presses of BOOT and USER: one short press on each, never a double press. */
	test_set_pin(TEST_BOOT_PIN, true);
	k_msleep(50);
	test_set_pin(TEST_USER_PIN, true);
	k_msleep(50);
	test_set_pin(TEST_BOOT_PIN, false);
	k_msleep(50);
	test_set_pin(TEST_USER_PIN, false);
	k_msleep(TEST_QUIET_MS);

	zassert_equal(test_gesture_count(), 2);
	test_assert_gesture(0, INPUT_SERVICE_BUTTON_BOOT, INPUT_SERVICE_GESTURE_SHORT_PRESS);
	test_assert_gesture(1, INPUT_SERVICE_BUTTON_USER, INPUT_SERVICE_GESTURE_SHORT_PRESS);
}

ZTEST(input_service, test_key_events_without_a_device_press_the_button_of_their_code)
{
	/* As the `input report` shell command: a key event of no device. */
	zassert_ok(input_report_key(NULL, INPUT_KEY_0, 1, true, K_FOREVER));
	k_msleep(TEST_SHORT_HELD_MS);
	zassert_ok(input_report_key(NULL, INPUT_KEY_0, 0, true, K_FOREVER));
	k_msleep(TEST_QUIET_MS);

	zassert_equal(test_gesture_count(), 1);
	test_assert_gesture(0, INPUT_SERVICE_BUTTON_BOOT, INPUT_SERVICE_GESTURE_SHORT_PRESS);

	/* Other key codes and other event types are not buttons. */
	recorded_event_count = 0;
	zassert_ok(input_report_key(NULL, INPUT_KEY_2, 1, true, K_FOREVER));
	zassert_ok(input_report_abs(NULL, INPUT_ABS_X, 1, true, K_FOREVER));
	zassert_ok(input_report_key(NULL, INPUT_KEY_2, 0, true, K_FOREVER));
	k_msleep(TEST_QUIET_MS);
	zassert_equal(recorded_event_count, 0);
}
