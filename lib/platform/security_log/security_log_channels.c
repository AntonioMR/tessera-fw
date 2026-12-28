/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_log
 * @brief Security event log: zbus channels and the reports of the events.
 *
 * See <tessera/security_log.h>. security_log_record() is part of the library, with or without
 * the module: a service records its events the same way, and a test observes the reports on the
 * report channel without the module.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/security_log.h>

#include "security_log_internal.h"

/** Longest wait to publish a report. */
#define SECURITY_LOG_CHANNELS_REPORT_TIMEOUT K_MSEC(100)

BUILD_ASSERT(sizeof(struct security_log_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "security_log_state_message larger than a zbus message buffer");

/** State of the security event log. Published by the log only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(security_log_state_channel, struct security_log_state_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.healthy = true, .writes_pending = false, .quiesced = false));

BUILD_ASSERT(sizeof(struct security_log_report_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "security_log_report_message larger than a zbus message buffer");

/**
 * Reports of security_log_record(): published by the library of the log, observed by its module
 * only, so not declared in the public header. Without the module the reports reach no one.
 * Nothing reads the initial value.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(security_log_report_channel, struct security_log_report_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY, ZBUS_MSG_INIT(.value = 0U));

atomic_t security_log_lost_reports;

/**
 * @brief Record an event.
 *
 * Hands the event to the queue of the log, with the uptime of the call, without waiting for its
 * write. Callable from any thread. An event that cannot reach the log is counted, and the count
 * is recorded later.
 *
 * @param type Type: an enum security_log_event_type.
 * @param detail Detail, by type.
 * @param value First value, by type.
 * @param value2 Second value, by type.
 */
void security_log_record(enum security_log_event_type type, uint8_t detail, uint32_t value,
			 uint32_t value2)
{
	const struct security_log_report_message report = {
		.value = value,
		.value2 = value2,
		.uptime = k_uptime_get_32() / MSEC_PER_SEC,
		.type = (uint8_t)type,
		.detail = detail,
	};

	if (zbus_chan_pub(&security_log_report_channel, &report,
			  SECURITY_LOG_CHANNELS_REPORT_TIMEOUT) != 0) {
		(void)atomic_inc(&security_log_lost_reports);
	}
}
