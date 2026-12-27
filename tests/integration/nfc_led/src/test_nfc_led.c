/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC field events shown on LED-2: the field of a reader at the ST25DV
 * emulator pulses the GPO line, the NFC content service publishes the event on nfc_event_channel
 * and the LED service drives LED-2 on the GPIO emulator.
 *
 * A callback of the GPIO emulator records every change of LED-2 with its uptime. The tick rate is
 * that of the badge, so the edges fall on the millisecond of their deadlines.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/kernel.h>
#include <zephyr/spinlock.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>

/** Edges of LED-2 that the record holds. */
#define TEST_EDGES_MAX 32

/** Longest wait to publish a zbus message. */
#define TEST_CHANNEL_TIMEOUT K_MSEC(100)

/** Time for the one-shots of LED-2 and for the quiet time of the NFC events to pass. */
#define TEST_SETTLE_MS 2000

BUILD_ASSERT(TEST_SETTLE_MS > CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS,
	     "the settle time must cover the quiet time of the NFC events");

/** Time recorded after the field of a reader: the one-shot lasts 500 ms. */
#define TEST_RECORD_MS 1000

/** Interval between the fields of a burst, shorter than the quiet time. */
#define TEST_BURST_INTERVAL_MS 300

/** Fields of a burst. */
#define TEST_BURST_FIELDS 3

BUILD_ASSERT(TEST_BURST_INTERVAL_MS < CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS,
	     "the fields of a burst must be closer than the quiet time");

MODULE_RUNTIME_DECLARE(nfc);
MODULE_RUNTIME_DECLARE(led);

/** An edge of LED-2: its time and the new level. */
struct test_edge {
	/** Uptime of the edge, in milliseconds. */
	int64_t time_ms;
	/** New level. */
	bool on;
};

/** The NFC one-shot of LED-2: 5 x (50 ms ON, 50 ms OFF), times relative to the event. */
static const struct test_edge test_nfc_one_shot[] = {
	{0, true},    {50, false}, {100, true},  {150, false}, {200, true},
	{250, false}, {300, true}, {350, false}, {400, true},  {450, false},
};

/** LED-2. */
static const struct gpio_dt_spec test_led = GPIO_DT_SPEC_GET(DT_NODELABEL(sys_led), gpios);

/** Emulator of the ST25DV. */
static const struct emul *const test_emulator = EMUL_DT_GET(DT_NODELABEL(st25dv));

/** Callback of the GPIO emulator on the writes of LED-2. */
static struct gpio_callback test_led_callback;

/** Lock of the record: written on the LED queue, read by the tests. */
static struct k_spinlock test_lock;

/** Edges of LED-2 since the last clear. */
static struct test_edge test_edges[TEST_EDGES_MAX];

/** Number of edges recorded. */
static size_t test_edge_count;

/** More edges than the record holds. */
static bool test_overflow;

/** Level of LED-2 at its last write. */
static bool test_level;

/** Copy of the recorded edges, compared by the tests. */
static struct test_edge test_snapshot[TEST_EDGES_MAX];

/**
 * @brief Record a write of LED-2 that changed its level. Runs on the LED queue.
 *
 * @param port GPIO port (unused).
 * @param callback Callback of LED-2 (unused).
 * @param pins Pins written (unused: the callback is on the pin of LED-2 only).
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
			test_overflow = true;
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
	test_overflow = false;
	k_spin_unlock(&test_lock, key);
}

/**
 * @brief Check the edges of LED-2 recorded since the last clear.
 *
 * @param expected Expected edges, times relative to the base.
 * @param count Number of expected edges.
 * @param base_ms Base of the expected times.
 */
static void test_assert_edges(const struct test_edge *expected, size_t count, int64_t base_ms)
{
	k_spinlock_key_t key = k_spin_lock(&test_lock);
	const size_t recorded_count = test_edge_count;
	const bool overflow = test_overflow;

	(void)memcpy(test_snapshot, test_edges, recorded_count * sizeof(test_edges[0]));
	k_spin_unlock(&test_lock, key);

	zassert_false(overflow, "more than %d edges", TEST_EDGES_MAX);
	zassert_equal(recorded_count, count, "%zu edges, expected %zu", recorded_count, count);

	for (size_t index = 0; index < count; index++) {
		zassert_equal(test_snapshot[index].time_ms - base_ms, expected[index].time_ms,
			      "edge %zu at +%lld, expected +%lld", index,
			      (long long)(test_snapshot[index].time_ms - base_ms),
			      (long long)expected[index].time_ms);
		zassert_equal(test_snapshot[index].on, expected[index].on, "edge %zu level", index);
	}
}

/**
 * @brief Publish an application lifecycle state, as the application does.
 *
 * @param lifecycle_state Lifecycle state. Run comes with the battery substate.
 */
static void test_set_lifecycle(enum application_lifecycle_state lifecycle_state)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_BATTERY
					: APPLICATION_RUN_SUBSTATE_NONE,
		.error_code = APPLICATION_ERROR_CODE_NONE,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, TEST_CHANNEL_TIMEOUT));
}

/**
 * @brief A reader passes near the badge: its field appears and disappears.
 *
 * In low power down the tag pulses its GPO when the field appears only.
 */
static void test_reader_passes(void)
{
	st25dv_emulator_set_rf_field(test_emulator, true);
	st25dv_emulator_set_rf_field(test_emulator, false);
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
 * @brief Suite setup: record LED-2, start the LED service then the NFC content service, which
 * meets a factory tag, and enter Run.
 *
 * @return No fixture.
 */
static void *test_setup(void)
{
	gpio_init_callback(&test_led_callback, test_on_led_write, BIT(test_led.pin));
	zassert_ok(gpio_add_callback_dt(&test_led, &test_led_callback));

	st25dv_emulator_reset(test_emulator, ST25DV_EMULATOR_VARIANT_64KC);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(led)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(led), K_SECONDS(1)));
	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(nfc)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(nfc), K_SECONDS(1)));

	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN);

	return NULL;
}

/**
 * @brief Before each test: the application in Run, the start one-shot, earlier events and their
 * quiet time over, LED-2 off, no edge.
 *
 * @param fixture No fixture.
 */
static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN);
	k_sleep(K_MSEC(TEST_SETTLE_MS));

	zassert_equal(gpio_emul_output_get_dt(&test_led), 0, "LED-2 on before the test");
	test_clear_edges();
}

ZTEST_SUITE(nfc_led, NULL, test_setup, test_before, NULL, NULL);

/** @verifies FR-06, SW-08 */
ZTEST(nfc_led, test_reader_field_shows_the_nfc_one_shot)
{
	const int64_t base_ms = k_uptime_get();

	test_reader_passes();
	test_sleep_until(base_ms, TEST_RECORD_MS);

	test_assert_edges(test_nfc_one_shot, ARRAY_SIZE(test_nfc_one_shot), base_ms);
}

/** @verifies FR-06, SW-08 */
ZTEST(nfc_led, test_burst_of_reader_fields_shows_one_one_shot)
{
	const int64_t base_ms = k_uptime_get();

	for (int field = 0; field < TEST_BURST_FIELDS; field++) {
		test_sleep_until(base_ms, (int64_t)field * TEST_BURST_INTERVAL_MS);
		test_reader_passes();
	}
	test_sleep_until(base_ms, ((TEST_BURST_FIELDS - 1) * TEST_BURST_INTERVAL_MS) +
					  CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS);

	test_assert_edges(test_nfc_one_shot, ARRAY_SIZE(test_nfc_one_shot), base_ms);
}

ZTEST(nfc_led, test_reader_field_while_quiesced_shows_nothing)
{
	const int64_t base_ms = k_uptime_get();

	test_set_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	test_sleep_until(base_ms, 100);
	test_clear_edges();

	test_reader_passes();
	test_sleep_until(base_ms, TEST_RECORD_MS);

	test_assert_edges(NULL, 0, base_ms);
}
