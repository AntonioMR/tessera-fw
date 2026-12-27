/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC content service: RF field events from the GPO of the tag.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/nfc.h>

#include "nfc_test.h"

/** Notification priority of the event listener of the tests. */
#define NFC_TEST_OBSERVER_PRIORITY 1

/** Events the listener keeps for a test. */
#define NFC_TEST_EVENT_COUNT_MAX 8

/** Longest wait for the event of a pulse: the event work item runs on the module queue. */
#define NFC_TEST_EVENT_TIMEOUT K_MSEC(100)

/**
 * Interval between the pulses of a burst: shorter than the quiet time, while the burst lasts
 * longer than it.
 */
#define NFC_TEST_BURST_INTERVAL_MS 600

/** Pulses of a burst. */
#define NFC_TEST_BURST_PULSES 3

BUILD_ASSERT(NFC_TEST_BURST_INTERVAL_MS < CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS,
	     "the pulses of a burst must be closer than the quiet time");
BUILD_ASSERT(((NFC_TEST_BURST_PULSES - 1) * NFC_TEST_BURST_INTERVAL_MS) >
		     CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS,
	     "the burst must last longer than the quiet time");

/** Delay between the start of a vCard write and the field of a reader. */
#define NFC_TEST_FIELD_DURING_WRITE_DELAY K_MSEC(20)

/** An event received by the listener. */
struct nfc_test_event {
	/** Event. */
	enum nfc_event event;
	/** Uptime of the publication, in ticks. */
	int64_t ticks;
};

K_MSGQ_DEFINE(nfc_test_events, sizeof(struct nfc_test_event), NFC_TEST_EVENT_COUNT_MAX, 8);

/** Uptime when the delayed reader of a test brought its field, in ticks. */
static int64_t nfc_test_field_ticks;

/**
 * @brief Listener of nfc_event_channel: queue each event for the test.
 *
 * Runs in the context of the publisher, the queue of the module.
 *
 * @param channel nfc_event_channel.
 */
static void nfc_test_on_event(const struct zbus_channel *channel)
{
	const struct nfc_event_message *message = zbus_chan_const_msg(channel);
	const struct nfc_test_event event = {
		.event = message->event,
		.ticks = k_uptime_ticks(),
	};

	(void)k_msgq_put(&nfc_test_events, &event, K_NO_WAIT);
}

ZBUS_LISTENER_DEFINE(nfc_test_event_listener, nfc_test_on_event);

ZBUS_CHAN_ADD_OBS(nfc_event_channel, nfc_test_event_listener, NFC_TEST_OBSERVER_PRIORITY);

/**
 * @brief A reader passes near the badge: its field appears and disappears.
 *
 * In low power down the tag pulses its GPO when the field appears only.
 */
static void nfc_test_reader_passes(void)
{
	st25dv_emulator_set_rf_field(nfc_test_emulator, true);
	st25dv_emulator_set_rf_field(nfc_test_emulator, false);
}

/**
 * @brief Bring the field of a reader. Handler of the delayed reader.
 *
 * @param work Unused.
 */
static void nfc_test_bring_reader(struct k_work *work)
{
	ARG_UNUSED(work);

	nfc_test_field_ticks = k_uptime_ticks();
	st25dv_emulator_set_rf_field(nfc_test_emulator, true);
}

/** A reader brought on the system work queue while the test waits for a request. */
static K_WORK_DELAYABLE_DEFINE(nfc_test_delayed_reader, nfc_test_bring_reader);

/**
 * @brief Wait for the next event of the service.
 *
 * @param[out] event Event received.
 *
 * @retval true  An event arrived.
 * @retval false No event within NFC_TEST_EVENT_TIMEOUT.
 */
static bool nfc_test_wait_for_event(struct nfc_test_event *event)
{
	return k_msgq_get(&nfc_test_events, event, NFC_TEST_EVENT_TIMEOUT) == 0;
}

/**
 * @brief Read the emulator counters.
 *
 * @return Counters since the reset of the emulator.
 */
static struct st25dv_emulator_statistics nfc_test_statistics(void)
{
	struct st25dv_emulator_statistics statistics;

	st25dv_emulator_get_statistics(nfc_test_emulator, &statistics);

	return statistics;
}

/**
 * @brief Suite setup before each test: a factory tag, which pulses its GPO on the RF field, the
 * pulses of earlier tests older than the quiet time, and no event received.
 *
 * @param fixture Unused.
 */
static void nfc_test_before_events(void *fixture)
{
	nfc_test_reset(fixture);

	k_sleep(K_MSEC(CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS));
	k_msgq_purge(&nfc_test_events);
}

/**
 * @brief Suite teardown after each test: no reader near, the application back in Run.
 *
 * @param fixture Unused.
 */
static void nfc_test_after_events(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)k_work_cancel_delayable(&nfc_test_delayed_reader);
	st25dv_emulator_set_rf_field(nfc_test_emulator, false);

	nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_true(nfc_test_wait_for_quiesced(false));
}

ZTEST_SUITE(nfc_events, NULL, nfc_test_start_module, nfc_test_before_events, nfc_test_after_events,
	    NULL);

/** @verifies SW-08 */
ZTEST(nfc_events, test_reader_field_gives_an_event_without_i2c)
{
	struct st25dv_emulator_statistics before;
	struct st25dv_emulator_statistics after;
	struct nfc_test_event event;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	before = nfc_test_statistics();

	nfc_test_reader_passes();

	zassert_true(nfc_test_wait_for_event(&event));
	zassert_equal(event.event, NFC_EVENT_RF_FIELD_DETECTED);
	zassert_false(nfc_test_wait_for_event(&event), "more than one event");

	/* The event leaves the tag to the reader: no I2C transfer, the tag in low power down. */
	after = nfc_test_statistics();
	zassert_equal(after.gpo_pulses, before.gpo_pulses + 1U);
	zassert_equal(after.read_transfers, before.read_transfers);
	zassert_equal(after.write_transfers, before.write_transfers);
	zassert_equal(after.refused_transfers, before.refused_transfers);
	zassert_true(st25dv_emulator_is_low_power_down(nfc_test_emulator));
}

/** @verifies SW-08 */
ZTEST(nfc_events, test_burst_of_pulses_gives_one_event)
{
	struct nfc_test_event event;

	for (int pulse = 0; pulse < NFC_TEST_BURST_PULSES; pulse++) {
		if (pulse > 0) {
			k_sleep(K_MSEC(NFC_TEST_BURST_INTERVAL_MS));
		}
		nfc_test_reader_passes();
	}

	zassert_equal(nfc_test_statistics().gpo_pulses, NFC_TEST_BURST_PULSES);
	zassert_true(nfc_test_wait_for_event(&event));
	zassert_false(nfc_test_wait_for_event(&event), "more than one event");
}

/** @verifies SW-08 */
ZTEST(nfc_events, test_pulse_after_the_quiet_time_gives_a_new_event)
{
	struct nfc_test_event event;

	nfc_test_reader_passes();
	zassert_true(nfc_test_wait_for_event(&event));

	k_sleep(K_MSEC(CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS));
	nfc_test_reader_passes();

	zassert_true(nfc_test_wait_for_event(&event));
	zassert_equal(event.event, NFC_EVENT_RF_FIELD_DETECTED);
}

ZTEST(nfc_events, test_quiesced_service_publishes_no_event)
{
	struct nfc_test_event event;

	nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(nfc_test_wait_for_quiesced(true));

	nfc_test_reader_passes();

	zassert_equal(nfc_test_statistics().gpo_pulses, 1);
	zassert_false(nfc_test_wait_for_event(&event), "event while quiesced");
}

ZTEST(nfc_events, test_field_during_a_vcard_write_is_published_after_it)
{
	struct nfc_test_event event;
	int64_t write_end_ticks;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	nfc_test_field_ticks = 0;

	(void)k_work_schedule(&nfc_test_delayed_reader, NFC_TEST_FIELD_DURING_WRITE_DELAY);
	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));
	write_end_ticks = k_uptime_ticks();

	zassert_true((nfc_test_field_ticks > 0) && (nfc_test_field_ticks < write_end_ticks),
		     "the field did not appear during the write");
	zassert_true(nfc_test_wait_for_event(&event));
	zassert_true(event.ticks >= write_end_ticks, "event published during the write");
}
