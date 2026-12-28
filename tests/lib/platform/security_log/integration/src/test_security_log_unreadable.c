/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security event log with an unreadable settings storage: the events
 * wait until the settings service recovers the storage in Run, then are written.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/security_log.h>

#include "security_log_internal.h"
#include "security_log_test.h"

#if defined(CONFIG_SECURITY_LOG_TEST_UNREADABLE)

/** @verifies FW-25 */
ZTEST(security_log, test_events_wait_for_the_recovery_of_an_unreadable_storage)
{
	const uint32_t latest = security_log_test_latest();
	struct security_log_event event;

	zassert_equal(latest, 0U, "no event read from an unreadable storage");

	security_log_test_record(SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_TOKEN_USER, 2U, 0U);
	zassert_ok(security_log_test_read_event(1U, &event), "the event waits in RAM");
	zassert_true(security_log_test_read_state().writes_pending);

	/* In Run the settings service erases the unreadable storage: the log writes again. */
	security_log_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN, false);
	k_sleep(SECURITY_LOG_TEST_HANDLING_TIME);

	zassert_ok(security_log_test_stored_event(1U, &event));
	zassert_equal(event.type, SECURITY_LOG_EVENT_PIN_WRONG);
	zassert_equal(event.boot, 1U);
	zassert_false(security_log_test_read_state().writes_pending);
}

#endif /* CONFIG_SECURITY_LOG_TEST_UNREADABLE */
