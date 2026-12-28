/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security event log with an image in test mode: its events and its
 * firmware record wait for the confirmation of the image, and are dropped if it is reverted.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/security_log.h>

#include "security_log_internal.h"
#include "security_log_test.h"

#if defined(CONFIG_SECURITY_LOG_TEST_TEST_MODE) || defined(CONFIG_SECURITY_LOG_TEST_REVERTED)

/** Firmware record that the image in test mode sets. */
static const struct security_log_firmware test_firmware = {
	.running_known = true,
	.running = SECURITY_LOG_VERSION(2, 0, 0),
};

/**
 * @brief Record an event and set the firmware record as an image in test mode, and check that
 * nothing is written.
 *
 * @param latest Latest sequence number before the event.
 */
static void test_record_in_test_mode(uint32_t latest)
{
	struct security_log_firmware stored;
	struct security_log_event event;

	zassert_ok(security_log_firmware_set(&test_firmware, SECURITY_LOG_TEST_TIMEOUT));
	security_log_test_record(SECURITY_LOG_EVENT_FIRMWARE_INSTALLED,
				 SECURITY_LOG_INSTALLATION_TEST_CONFIRMED, test_firmware.running,
				 SECURITY_LOG_VERSION(1, 9, 0));

	zassert_equal(security_log_test_stored_event(latest + 1U, &event), -ENOENT);
	zassert_ok(security_log_test_read_event(latest + 1U, &event), "the event waits in RAM");
	zassert_ok(security_log_storage_read_firmware(&stored));
	zassert_false(stored.running_known, "the record waits for the confirmation");
	zassert_true(security_log_test_read_state().writes_pending);
}

#endif

#if defined(CONFIG_SECURITY_LOG_TEST_TEST_MODE)

/** @verifies FW-25 */
ZTEST(security_log, test_events_of_an_image_in_test_mode_wait_for_its_confirmation)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_firmware stored;
	struct security_log_event event;

	test_record_in_test_mode(latest);

	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);

	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.type, SECURITY_LOG_EVENT_FIRMWARE_INSTALLED);
	zassert_ok(security_log_storage_read_firmware(&stored));
	security_log_test_assert_firmware(&stored, &test_firmware);
	zassert_false(security_log_test_read_state().writes_pending);
}

#endif /* CONFIG_SECURITY_LOG_TEST_TEST_MODE */

#if defined(CONFIG_SECURITY_LOG_TEST_REVERTED)

/** @verifies FW-25 */
ZTEST(security_log, test_events_of_a_reverted_image_are_dropped)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_firmware firmware;
	struct security_log_state_message state;

	test_record_in_test_mode(latest);

	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_REVERT, false);

	state = security_log_test_read_state();
	zassert_true(state.quiesced);
	zassert_false(state.writes_pending);
	zassert_equal(security_log_test_latest(), latest, "the event is dropped");
	zassert_ok(security_log_firmware_get(&firmware, SECURITY_LOG_TEST_TIMEOUT));
	zassert_false(firmware.running_known, "the record of the reverted image is dropped");
	zassert_ok(security_log_storage_read_firmware(&firmware));
	zassert_false(firmware.running_known);
}

#endif /* CONFIG_SECURITY_LOG_TEST_REVERTED */
