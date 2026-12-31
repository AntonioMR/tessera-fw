/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the record of the fault service: its check, and its processing at start-up over
 * several simulated start-ups of a record of the test.
 */

#include <stddef.h>
#include <string.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/sys/crc.h>
#include <zephyr/ztest.h>

#include <tessera/fault.h>

#include "fault_internal.h"

/** Start order of the module that causes the faults of the tests. */
#define TEST_MODULE_ORDER       200U
/** Start order of another module. */
#define TEST_OTHER_MODULE_ORDER 210U
/** Reason of the fatal errors of the tests: a kernel oops. */
#define TEST_REASON             K_ERR_KERNEL_OOPS
/** Byte that fills a record of random content. */
#define TEST_GARBAGE            0xA5
/** More faults than a counter can hold. */
#define TEST_MANY_FAULTS        300U
/** A layout that the service does not write. */
#define TEST_OTHER_LAYOUT       (FAULT_RECORD_LAYOUT + 1U)

/** Record of the tests. */
static struct fault_record test_record;

/** Image of the tests, and another image. */
static const struct fault_image_identity test_image = {
	.major = 1, .minor = 2, .revision = 3, .build_number = 4, .size = 200000};
static const struct fault_image_identity test_other_image = {
	.major = 1, .minor = 2, .revision = 4, .build_number = 0, .size = 200016};

/**
 * @brief Simulate a start-up of the test image.
 *
 * @param reset_cause Reset reason of the start-up.
 *
 * @return Result of the processing.
 */
static struct fault_record_boot_result test_boot(uint32_t reset_cause)
{
	struct fault_record_boot_result result;

	fault_record_boot(&test_record, reset_cause, &test_image, &result);

	return result;
}

/**
 * @brief Store the report of a fatal error of a module, then simulate the reboot.
 *
 * @param module_order Start order of the module, or FAULT_MODULE_UNATTRIBUTABLE.
 *
 * @return Result of the processing of the next start-up.
 */
static struct fault_record_boot_result test_fault_and_reboot(uint32_t module_order)
{
	const struct fault_report report = {
		.kind = FAULT_KIND_FATAL_ERROR,
		.module_order = module_order,
		.reason = TEST_REASON,
		.image = test_image,
	};

	fault_record_store_report(&test_record, &report);

	return test_boot(RESET_SOFTWARE);
}

/**
 * @brief Before each test: a record of random content, then a first start-up.
 *
 * @param fixture Unused.
 */
static void fault_record_before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&test_record, TEST_GARBAGE, sizeof(test_record));
	(void)test_boot(0U);
}

/**
 * @brief Seal the record of the test after a change, as the service does.
 */
static void test_seal(void)
{
	test_record.check =
		crc32_ieee((const uint8_t *)&test_record, offsetof(struct fault_record, check));
}

ZTEST_SUITE(fault_record, NULL, NULL, fault_record_before, NULL, NULL);

/** @verifies FW-05 */
ZTEST(fault_record, test_record_not_valid_is_created_empty)
{
	struct fault_record_boot_result result;

	(void)memset(&test_record, TEST_GARBAGE, sizeof(test_record));
	result = test_boot(0U);

	zassert_true(result.record_created);
	zassert_false(result.fault_caused_reset);
	zassert_true(fault_record_is_valid(&test_record));
	zassert_equal(test_record.boot_count, 1U);
	zassert_equal(test_record.report_valid, 0U);
	zassert_equal(test_record.unattributable_faults, 0U);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_power_on_reset_creates_the_record_again)
{
	(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 1U);

	zassert_true(test_boot(RESET_POR).record_created);
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 0U);
	zassert_equal(test_record.report_valid, 0U);
	zassert_equal(test_record.boot_count, 1U);
}

/** @verifies FW-05 */
ZTEST(fault_record, test_pending_report_is_counted_against_its_module)
{
	struct fault_record_boot_result result = test_fault_and_reboot(TEST_MODULE_ORDER);

	zassert_true(result.fault_caused_reset);
	zassert_false(result.record_created);
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 1U);
	zassert_equal(fault_record_module_faults(&test_record, TEST_OTHER_MODULE_ORDER), 0U);
	zassert_equal(test_record.report_valid, 1U);
	zassert_equal(test_record.report.kind, FAULT_KIND_FATAL_ERROR);
	zassert_equal(test_record.report.module_order, TEST_MODULE_ORDER);
	zassert_equal(test_record.report.reason, TEST_REASON);

	/* Counted once: the next planned reset counts nothing and keeps the report. */
	result = test_boot(RESET_SOFTWARE);
	zassert_false(result.fault_caused_reset);
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 1U);
	zassert_equal(test_record.report_valid, 1U);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_faults_in_consecutive_boots_accumulate_per_module)
{
	(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	(void)test_fault_and_reboot(TEST_OTHER_MODULE_ORDER);
	(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	(void)test_fault_and_reboot(TEST_MODULE_ORDER);

	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 3U);
	zassert_equal(fault_record_module_faults(&test_record, TEST_OTHER_MODULE_ORDER), 1U);
	zassert_equal(test_record.unattributable_faults, 0U);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_unattributable_fault_has_a_counter_of_its_own)
{
	(void)test_fault_and_reboot(FAULT_MODULE_UNATTRIBUTABLE);

	zassert_equal(test_record.unattributable_faults, 1U);
	zassert_equal(fault_record_module_faults(&test_record, FAULT_MODULE_UNATTRIBUTABLE), 0U);
}

/** @verifies FW-05 */
ZTEST(fault_record, test_watchdog_reset_without_report_is_an_unattributable_fault)
{
	struct fault_record_boot_result result;

	result = test_boot(RESET_WATCHDOG);

	zassert_true(result.fault_caused_reset);
	zassert_equal(test_record.report_valid, 1U);
	zassert_equal(test_record.report.kind, FAULT_KIND_WATCHDOG_EXPIRY);
	zassert_equal(test_record.report.module_order, FAULT_MODULE_UNATTRIBUTABLE);
	zassert_equal(test_record.report.uptime, 0U);
	zassert_mem_equal(&test_record.report.image, &test_image, sizeof(test_image));
	zassert_equal(test_record.unattributable_faults, 1U);
}

/** @verifies FW-05 */
ZTEST(fault_record, test_cpu_lockup_is_an_unattributable_fault)
{
	zassert_true(test_boot(RESET_CPU_LOCKUP).fault_caused_reset);
	zassert_equal(test_record.report.kind, FAULT_KIND_CPU_LOCKUP);
	zassert_equal(test_record.unattributable_faults, 1U);
}

/** @verifies FW-05 */
ZTEST(fault_record, test_pending_report_wins_over_the_watchdog_reset)
{
	const struct fault_report report = {
		.kind = FAULT_KIND_FATAL_ERROR,
		.module_order = TEST_MODULE_ORDER,
		.reason = TEST_REASON,
	};

	/* A handler halted for a debug probe: the watchdog resets the device afterwards. */
	fault_record_store_report(&test_record, &report);
	zassert_true(test_boot(RESET_WATCHDOG).fault_caused_reset);

	zassert_equal(test_record.report.kind, FAULT_KIND_FATAL_ERROR);
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 1U);
	zassert_equal(test_record.unattributable_faults, 0U);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_pin_reset_clears_the_counters_and_keeps_the_report)
{
	struct fault_record_boot_result result;

	(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	(void)test_fault_and_reboot(FAULT_MODULE_UNATTRIBUTABLE);

	result = test_boot(RESET_PIN);

	zassert_true(result.counters_cleared);
	zassert_false(result.fault_caused_reset);
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 0U);
	zassert_equal(test_record.unattributable_faults, 0U);
	zassert_equal(test_record.report_valid, 1U);
	zassert_equal(test_record.report.module_order, FAULT_MODULE_UNATTRIBUTABLE);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_another_image_clears_the_counters)
{
	struct fault_record_boot_result result;

	(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	(void)test_fault_and_reboot(TEST_MODULE_ORDER);

	fault_record_boot(&test_record, RESET_SOFTWARE, &test_other_image, &result);

	zassert_true(result.counters_cleared);
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 0U);
	zassert_mem_equal(&test_record.image, &test_other_image, sizeof(test_other_image));
	/* The report keeps the image that faulted. */
	zassert_mem_equal(&test_record.report.image, &test_image, sizeof(test_image));
}

/** @verifies FW-06 */
ZTEST(fault_record, test_planned_resets_count_nothing)
{
	const uint32_t planned_causes[] = {0U, RESET_SOFTWARE, RESET_LOW_POWER_WAKE};
	const uint32_t boot_count = test_record.boot_count;

	(void)test_fault_and_reboot(TEST_MODULE_ORDER);

	for (size_t index = 0U; index < ARRAY_SIZE(planned_causes); index++) {
		struct fault_record_boot_result result = test_boot(planned_causes[index]);

		zassert_false(result.fault_caused_reset, "cause 0x%x", planned_causes[index]);
		zassert_false(result.counters_cleared, "cause 0x%x", planned_causes[index]);
	}

	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 1U);
	zassert_equal(test_record.unattributable_faults, 0U);
	zassert_equal(test_record.boot_count, boot_count + 1U + ARRAY_SIZE(planned_causes));
}

/** @verifies FW-05 */
ZTEST(fault_record, test_corrupted_record_is_created_again)
{
	(void)test_fault_and_reboot(TEST_MODULE_ORDER);

	/* One bit of a counter changes: the check fails. */
	test_record.counter_faults[0] ^= 0x10U;
	zassert_false(fault_record_is_valid(&test_record));

	zassert_true(test_boot(RESET_SOFTWARE).record_created);
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 0U);
}

ZTEST(fault_record, test_counter_stays_at_its_highest_value)
{
	for (unsigned int fault = 0U; fault < TEST_MANY_FAULTS; fault++) {
		(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	}

	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER),
		      FAULT_RECORD_FAULTS_MAX);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_cleared_counters_keep_the_report)
{
	(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	(void)test_fault_and_reboot(FAULT_MODULE_UNATTRIBUTABLE);

	fault_record_clear_counters(&test_record);

	zassert_true(fault_record_is_valid(&test_record));
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 0U);
	zassert_equal(test_record.unattributable_faults, 0U);
	zassert_equal(test_record.report_valid, 1U);
}

/** @verifies REG-08, FW-26 */
ZTEST(fault_record, test_erased_record_holds_no_fault_and_knows_its_image)
{
	struct fault_record_boot_result result;
	const struct fault_report no_report = {0};

	(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	(void)test_fault_and_reboot(FAULT_MODULE_UNATTRIBUTABLE);
	fault_record_set_quarantine_faults(&test_record, FAULT_QUARANTINE_FAULTS_MAXIMUM);

	fault_record_erase(&test_record);

	zassert_true(fault_record_is_valid(&test_record));
	zassert_equal(test_record.report_valid, 0U);
	zassert_mem_equal(&test_record.report, &no_report, sizeof(no_report));
	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 0U);
	zassert_equal(test_record.unattributable_faults, 0U);
	zassert_equal(test_record.boot_count, 1U);
	zassert_equal(test_record.quarantine_faults, CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS);

	/* The next start-up neither creates the record again nor sees another image. */
	result = test_boot(RESET_SOFTWARE);
	zassert_false(result.record_created);
	zassert_false(result.counters_cleared);
	zassert_false(result.fault_caused_reset);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_module_beyond_a_full_table_counts_as_unattributable)
{
	/* One more module than there are counters: not reachable with the defined modules. */
	for (uint32_t module = 0U; module <= FAULT_RECORD_COUNTER_COUNT; module++) {
		(void)test_fault_and_reboot(TEST_MODULE_ORDER + module);
	}

	zassert_equal(fault_record_module_faults(&test_record, TEST_MODULE_ORDER), 1U);
	zassert_equal(fault_record_module_faults(&test_record,
						 TEST_MODULE_ORDER + FAULT_RECORD_COUNTER_COUNT),
		      0U);
	zassert_equal(test_record.unattributable_faults, 1U);
}

/** @verifies FW-05 */
ZTEST(fault_record, test_record_of_another_layout_or_size_is_created_again)
{
	/* Sealed, with the magic of the service: only the layout or the size tells it apart. */
	test_record.layout = TEST_OTHER_LAYOUT;
	test_seal();
	zassert_false(fault_record_is_valid(&test_record), "another layout");

	zassert_true(test_boot(0U).record_created);
	test_record.size = (uint16_t)(sizeof(struct fault_record) - 1U);
	test_seal();
	zassert_false(fault_record_is_valid(&test_record), "another size");
}

ZTEST(fault_record, test_boot_count_stays_at_its_highest_value)
{
	test_record.boot_count = UINT32_MAX;
	test_seal();

	zassert_false(test_boot(RESET_SOFTWARE).record_created);
	zassert_equal(test_record.boot_count, UINT32_MAX);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_new_record_has_the_default_faults_before_quarantine)
{
	zassert_equal(test_record.quarantine_faults, CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS);
}

/** @verifies FW-06 */
ZTEST(fault_record, test_faults_before_quarantine_stay_with_the_counters)
{
	const uint8_t faults = CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS + 2U;

	fault_record_set_quarantine_faults(&test_record, faults);
	zassert_true(fault_record_is_valid(&test_record));

	(void)test_fault_and_reboot(TEST_MODULE_ORDER);
	zassert_equal(test_record.quarantine_faults, faults);

	/* A fresh start clears the counters and keeps the setting. */
	(void)test_boot(RESET_PIN);
	zassert_equal(test_record.quarantine_faults, faults);

	/* A power-on reset gives a new record. */
	(void)test_boot(RESET_POR);
	zassert_equal(test_record.quarantine_faults, CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS);
}
