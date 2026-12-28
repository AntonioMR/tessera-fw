/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Spy of the security event log for the suites of the services (L1, L2).
 *
 * A listener of the report channel of the log keeps every event that a service records with
 * security_log_record(), in order, without the module of the log. The reports are cleared before
 * each test.
 */

#ifndef TESSERA_TEST_SECURITY_LOG_REPORTS_H_
#define TESSERA_TEST_SECURITY_LOG_REPORTS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Most reports kept: the later ones are counted only. */
#define TEST_SECURITY_LOG_REPORTS_MAX 32U

/** A recorded event. */
struct test_security_log_report {
	/** Type: an enum security_log_event_type. */
	uint8_t type;
	/** Detail. */
	uint8_t detail;
	/** First value. */
	uint32_t value;
	/** Second value. */
	uint32_t value2;
};

/**
 * @brief Clear the reports.
 */
void test_security_log_reports_reset(void);

/**
 * @brief Number of reports since the last reset, the ones beyond the most kept included.
 *
 * @return Number of reports.
 */
size_t test_security_log_reports_count(void);

/**
 * @brief Number of reports of a type and a detail.
 *
 * @param type Type.
 * @param detail Detail.
 *
 * @return Number of the reports kept with them.
 */
size_t test_security_log_reports_count_of(uint8_t type, uint8_t detail);

/**
 * @brief Get the last report of a type and a detail.
 *
 * @param type Type.
 * @param detail Detail.
 * @param[out] report The report.
 *
 * @retval true  Found.
 * @retval false No report kept has them.
 */
bool test_security_log_reports_last_of(uint8_t type, uint8_t detail,
				       struct test_security_log_report *report);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_TEST_SECURITY_LOG_REPORTS_H_ */
