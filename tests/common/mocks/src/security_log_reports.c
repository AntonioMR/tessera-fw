/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Spy of the security event log: see <tessera/test/security_log_reports.h>.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/spinlock.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/test/security_log_reports.h>

#include "security_log_internal.h"

/** Notification priority of the spy on the report channel. */
#define TEST_SECURITY_LOG_REPORTS_PRIORITY 3

/** Guards the reports: the listener runs in the thread of the service that records. */
static struct k_spinlock test_security_log_reports_lock;

/** Reports kept, in order. */
static struct test_security_log_report test_security_log_reports[TEST_SECURITY_LOG_REPORTS_MAX];

/** Number of reports since the last reset. */
static size_t test_security_log_reports_total;

/**
 * @brief Keep a report. Listener of the report channel of the log.
 *
 * @param channel The report channel.
 */
static void test_security_log_reports_on_report(const struct zbus_channel *channel)
{
	const struct security_log_report_message *message = zbus_chan_const_msg(channel);
	const k_spinlock_key_t key = k_spin_lock(&test_security_log_reports_lock);

	if (test_security_log_reports_total < ARRAY_SIZE(test_security_log_reports)) {
		test_security_log_reports[test_security_log_reports_total] =
			(struct test_security_log_report){
				.type = message->type,
				.detail = message->detail,
				.value = message->value,
				.value2 = message->value2,
			};
	}
	test_security_log_reports_total++;
	k_spin_unlock(&test_security_log_reports_lock, key);
}

ZBUS_LISTENER_DEFINE(test_security_log_reports_listener, test_security_log_reports_on_report);
ZBUS_CHAN_ADD_OBS(security_log_report_channel, test_security_log_reports_listener,
		  TEST_SECURITY_LOG_REPORTS_PRIORITY);

void test_security_log_reports_reset(void)
{
	const k_spinlock_key_t key = k_spin_lock(&test_security_log_reports_lock);

	test_security_log_reports_total = 0U;
	k_spin_unlock(&test_security_log_reports_lock, key);
}

size_t test_security_log_reports_count(void)
{
	const k_spinlock_key_t key = k_spin_lock(&test_security_log_reports_lock);
	const size_t total = test_security_log_reports_total;

	k_spin_unlock(&test_security_log_reports_lock, key);

	return total;
}

size_t test_security_log_reports_count_of(uint8_t type, uint8_t detail)
{
	const k_spinlock_key_t key = k_spin_lock(&test_security_log_reports_lock);
	const size_t kept =
		MIN(test_security_log_reports_total, ARRAY_SIZE(test_security_log_reports));
	size_t count = 0U;

	for (size_t index = 0U; index < kept; index++) {
		if ((test_security_log_reports[index].type == type) &&
		    (test_security_log_reports[index].detail == detail)) {
			count++;
		}
	}
	k_spin_unlock(&test_security_log_reports_lock, key);

	return count;
}

bool test_security_log_reports_last_of(uint8_t type, uint8_t detail,
				       struct test_security_log_report *report)
{
	const k_spinlock_key_t key = k_spin_lock(&test_security_log_reports_lock);
	size_t index = MIN(test_security_log_reports_total, ARRAY_SIZE(test_security_log_reports));
	bool found = false;

	while ((index > 0U) && !found) {
		index--;
		if ((test_security_log_reports[index].type == type) &&
		    (test_security_log_reports[index].detail == detail)) {
			*report = test_security_log_reports[index];
			found = true;
		}
	}
	k_spin_unlock(&test_security_log_reports_lock, key);

	return found;
}
