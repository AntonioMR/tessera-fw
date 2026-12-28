/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security event log with a bucket of 4 writes: the events wait for
 * their tokens, and the events that no entry can keep are counted in one event.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/security_log.h>

#include "security_log_internal.h"
#include "security_log_test.h"

#if defined(CONFIG_SECURITY_LOG_TEST_BUCKET)

/** Events recorded at once in the first step: two more than the tokens of the bucket. */
#define TEST_FIRST_EVENTS (CONFIG_TESSERA_SECURITY_LOG_BUCKET_CAPACITY + 2U)

/** Events recorded with an empty bucket that no entry can keep. */
#define TEST_SUPPRESSED_EVENTS 3U

/** Period of the checks of a write, in milliseconds. */
#define TEST_POLL_MS 10U

BUILD_ASSERT(((SECURITY_LOG_RECENT_EVENTS + TEST_SUPPRESSED_EVENTS) *
	      SECURITY_LOG_TEST_HANDLING_MS) +
			     TEST_POLL_MS <
		     CONFIG_TESSERA_SECURITY_LOG_BUCKET_REFILL_MS,
	     "the events of the empty bucket take longer than a refill time");

/**
 * @brief Record events of the password type, each of its own detail, so that none merges.
 *
 * @param first Detail of the first event.
 * @param count Number of events.
 */
static void test_record_distinct(uint32_t first, uint32_t count)
{
	for (uint32_t index = 0U; index < count; index++) {
		security_log_test_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED,
					 (uint8_t)(first + index), SECURITY_LOG_CHANGE_WRITTEN, 0U);
	}
}

/** @verifies FW-25 */
ZTEST(security_log, test_bucket_lets_events_wait_and_counts_those_it_cannot_keep)
{
	const uint32_t start = security_log_test_latest();
	struct security_log_event event;
	uint32_t latest;

	/* The tokens of the bucket write the first events at once; the next ones wait. */
	test_record_distinct(0U, TEST_FIRST_EVENTS);

	for (uint32_t sequence = start + 1U;
	     sequence <= (start + CONFIG_TESSERA_SECURITY_LOG_BUCKET_CAPACITY); sequence++) {
		zassert_ok(security_log_test_stored_event(sequence, &event), "event %u", sequence);
	}
	for (uint32_t sequence = start + CONFIG_TESSERA_SECURITY_LOG_BUCKET_CAPACITY + 1U;
	     sequence <= (start + TEST_FIRST_EVENTS); sequence++) {
		zassert_equal(security_log_test_stored_event(sequence, &event), -ENOENT,
			      "event %u written without a token", sequence);
		zassert_ok(security_log_test_read_event(sequence, &event), "event %u waits",
			   sequence);
	}
	zassert_true(security_log_test_read_state().writes_pending);

	/*
	 * One token each refill time: the two waiting events are written. The test goes on as soon
	 * as the last one is written, right after a token came: the next one is a refill time away.
	 */
	for (uint32_t waited = 0U;
	     (waited < (3U * CONFIG_TESSERA_SECURITY_LOG_BUCKET_REFILL_MS)) &&
	     (security_log_test_stored_event(start + TEST_FIRST_EVENTS, &event) != 0);
	     waited += TEST_POLL_MS) {
		k_sleep(K_MSEC(TEST_POLL_MS));
	}
	zassert_ok(security_log_test_stored_event(start + TEST_FIRST_EVENTS, &event));
	zassert_false(security_log_test_read_state().writes_pending);

	/* With an empty bucket every entry ends up waiting: the next events are counted. */
	test_record_distinct(TEST_FIRST_EVENTS,
			     SECURITY_LOG_RECENT_EVENTS + TEST_SUPPRESSED_EVENTS);
	latest = security_log_test_latest();
	zassert_equal(latest, start + TEST_FIRST_EVENTS + SECURITY_LOG_RECENT_EVENTS);

	k_sleep(K_MSEC((SECURITY_LOG_RECENT_EVENTS + 2U) *
		       (CONFIG_TESSERA_SECURITY_LOG_BUCKET_REFILL_MS + 50U)));

	zassert_ok(security_log_test_stored_event(latest, &event));
	zassert_ok(security_log_test_stored_event(latest + 1U, &event));
	zassert_equal(event.type, SECURITY_LOG_EVENT_EVENTS_SUPPRESSED);
	zassert_equal(event.value, TEST_SUPPRESSED_EVENTS);
	zassert_equal(event.value2, 0U, "no report lost");
	zassert_false(security_log_test_read_state().writes_pending);
}

#endif /* CONFIG_SECURITY_LOG_TEST_BUCKET */
