/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the fault service: the attribution of a fatal error to the module of its thread,
 * the quarantine and the stable boot, on the record of the device. A start-up is simulated with
 * fault_service_boot(); each test starts after a power-on reset, which clears the record.
 */

#include <errno.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/fault.h>
#include <tessera/module_runtime.h>

#include "fault_internal.h"

#define TEST_QUEUE_PRIORITY    5
#define TEST_QUEUE_STACK_SIZE  1024
#define TEST_JOB_TIME_LIMIT_MS 500
#define TEST_START_TIMEOUT     K_MSEC(100)
#define TEST_WORK_TIMEOUT      K_MSEC(100)

/** Start orders of the modules of the tests. */
#define TEST_ALPHA_ORDER 100
#define TEST_BETA_ORDER  200

/** Reason of the fatal errors of the tests: a kernel oops. */
#define TEST_REASON K_ERR_KERNEL_OOPS

/** Start order that no module of the tests has: a module of another image. */
#define TEST_UNKNOWN_ORDER 4242

/** Running time of the work item of a supervision fault, in milliseconds. */
#define TEST_ELAPSED_MS 600

/** Milliseconds of the stable-boot time. */
#define TEST_STABLE_BOOT_TIME_MS (CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S * 1000)

MODULE_RUNTIME_DEFINE(alpha, TEST_ALPHA_ORDER, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false,
		      NULL, TEST_JOB_TIME_LIMIT_MS);
/* Essential, as the application of the product. */
MODULE_RUNTIME_DEFINE(beta, TEST_BETA_ORDER, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, true, NULL,
		      TEST_JOB_TIME_LIMIT_MS);

/** Work item that records a fatal error on the queue of a module. */
struct test_fault_work {
	/** Work item. */
	struct module_runtime_work work;
	/** Given when the fault is recorded. */
	struct k_sem done;
};

static struct test_fault_work alpha_fault_work;
static struct test_fault_work beta_fault_work;

/**
 * @brief Work handler: record a fatal error in the thread of the module, as the handler would.
 *
 * @param work Work item of alpha_fault_work.
 */
static void test_fault_work_handler(struct module_runtime_work *work)
{
	struct test_fault_work *fault_work = CONTAINER_OF(work, struct test_fault_work, work);

	fault_handler_record(TEST_REASON, NULL, k_current_get());
	k_sem_give(&fault_work->done);
}

/**
 * @brief A fatal error of a module, then the reboot.
 *
 * @param fault_work Work item that records the fatal error on the queue of the module.
 */
static void test_module_fault_and_reboot(struct test_fault_work *fault_work)
{
	zassert_true(module_runtime_work_submit(&fault_work->work) >= 0);
	zassert_ok(k_sem_take(&fault_work->done, TEST_WORK_TIMEOUT));
	fault_service_boot(RESET_SOFTWARE);
}

/**
 * @brief A fatal error of module alpha, then the reboot.
 */
static void test_alpha_fault_and_reboot(void)
{
	test_module_fault_and_reboot(&alpha_fault_work);
}

/**
 * @brief A fatal error outside the modules (the thread of the test), then the reboot.
 */
static void test_unattributable_fault_and_reboot(void)
{
	fault_handler_record(TEST_REASON, NULL, k_current_get());
	fault_service_boot(RESET_SOFTWARE);
}

/**
 * @brief Suite setup: prepare and start the modules, so that their threads are known.
 *
 * @return NULL: no suite fixture.
 */
static void *fault_service_setup(void)
{
	int result;

	/* The suites share the modules: the first suite starts them. */
	zassert_ok(module_runtime_prepare_all(0U));
	result = module_runtime_start(MODULE_RUNTIME_GET(alpha), TEST_START_TIMEOUT);
	zassert_true((result == 0) || (result == -EALREADY));
	result = module_runtime_start(MODULE_RUNTIME_GET(beta), TEST_START_TIMEOUT);
	zassert_true((result == 0) || (result == -EALREADY));

	k_sem_init(&alpha_fault_work.done, 0, 1);
	module_runtime_work_init(&alpha_fault_work.work, MODULE_RUNTIME_GET(alpha),
				 test_fault_work_handler);
	k_sem_init(&beta_fault_work.done, 0, 1);
	module_runtime_work_init(&beta_fault_work.work, MODULE_RUNTIME_GET(beta),
				 test_fault_work_handler);

	return NULL;
}

/**
 * @brief Before each test: a power-on reset, which clears the record, and the default stable-boot
 * time.
 *
 * @param fixture Unused.
 */
static void fault_service_before(void *fixture)
{
	ARG_UNUSED(fixture);
	fault_service_boot(RESET_POR);
	zassert_ok(fault_stable_boot_time_set(CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S));
}

ZTEST_SUITE(fault_service, NULL, fault_service_setup, fault_service_before, NULL, NULL);

/** @verifies FW-05 */
ZTEST(fault_service, test_fault_in_a_module_thread_is_recorded_against_the_module)
{
	struct fault_status status;
	struct fault_counter counters[2];

	test_alpha_fault_and_reboot();

	fault_status_get(&status);
	zassert_equal(status.reset_cause, RESET_SOFTWARE);
	zassert_true(status.fault_caused_reset);
	zassert_true(status.report_valid);
	zassert_equal(status.report.kind, FAULT_KIND_FATAL_ERROR);
	zassert_equal(status.report.module_order, TEST_ALPHA_ORDER);
	zassert_equal(status.report.reason, TEST_REASON);
	zassert_equal(status.unattributable_faults, 0U);

	zassert_equal(fault_counters_get(counters, ARRAY_SIZE(counters)), 1U);
	zassert_equal(counters[0].module_order, TEST_ALPHA_ORDER);
	zassert_equal(counters[0].faults, 1U);
}

/** @verifies FW-05 */
ZTEST(fault_service, test_fault_outside_the_modules_is_unattributable)
{
	struct fault_status status;
	struct fault_counter counter;

	test_unattributable_fault_and_reboot();

	fault_status_get(&status);
	zassert_true(status.fault_caused_reset);
	zassert_equal(status.report.module_order, FAULT_MODULE_UNATTRIBUTABLE);
	zassert_equal(status.unattributable_faults, 1U);
	zassert_equal(fault_counters_get(&counter, 1U), 0U);
}

/** @verifies FW-06 */
ZTEST(fault_service, test_module_is_quarantined_after_k_faults_in_consecutive_boots)
{
	const uint32_t alpha_bit = BIT(module_runtime_index(MODULE_RUNTIME_GET(alpha)));

	for (int fault = 1; fault < CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS; fault++) {
		test_alpha_fault_and_reboot();
		zassert_equal(fault_quarantined_modules(), 0U, "after %d faults", fault);
	}

	test_alpha_fault_and_reboot();
	zassert_equal(fault_quarantined_modules(), alpha_bit);

	/* A planned reset keeps the quarantine. */
	fault_service_boot(RESET_SOFTWARE);
	zassert_equal(fault_quarantined_modules(), alpha_bit);
	zassert_false(fault_unattributable_limit_reached());
}

/** @verifies FW-06 */
ZTEST(fault_service, test_unattributable_faults_reach_the_limit)
{
	for (int fault = 1; fault < CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS; fault++) {
		test_unattributable_fault_and_reboot();
		zassert_false(fault_unattributable_limit_reached(), "after %d faults", fault);
	}

	test_unattributable_fault_and_reboot();
	zassert_true(fault_unattributable_limit_reached());
	zassert_equal(fault_quarantined_modules(), 0U);
}

/** @verifies FW-06 */
ZTEST(fault_service, test_essential_module_is_never_quarantined_and_reaches_the_limit)
{
	struct fault_status status;

	for (int fault = 1; fault < CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS; fault++) {
		test_module_fault_and_reboot(&beta_fault_work);
		zassert_false(fault_unattributable_limit_reached(), "after %d faults", fault);
	}

	test_module_fault_and_reboot(&beta_fault_work);
	zassert_equal(fault_quarantined_modules(), 0U);
	zassert_true(fault_unattributable_limit_reached());

	/* The report and the counters keep the module. */
	fault_status_get(&status);
	zassert_equal(status.report.module_order, TEST_BETA_ORDER);
	zassert_equal(status.unattributable_faults, 0U);
}

/** @verifies FW-06 */
ZTEST(fault_service, test_faults_of_an_essential_module_add_to_the_unattributable_ones)
{
	for (int fault = 1; fault < CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS; fault++) {
		test_module_fault_and_reboot(&beta_fault_work);
	}
	zassert_false(fault_unattributable_limit_reached());

	test_unattributable_fault_and_reboot();
	zassert_true(fault_unattributable_limit_reached());
}

/** @verifies FW-06 */
ZTEST(fault_service, test_stable_boot_clears_the_counters_once)
{
	struct fault_status status;
	struct fault_counter counter;

	test_alpha_fault_and_reboot();
	test_unattributable_fault_and_reboot();

	zassert_false(fault_stable_boot_check(), "not in Run");
	fault_run_state_set(true);
	zassert_false(fault_stable_boot_check(), "in Run for less than the stable-boot time");

	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS));
	zassert_true(fault_stable_boot_check());
	zassert_false(fault_stable_boot_check(), "once per start-up");

	fault_status_get(&status);
	zassert_equal(status.unattributable_faults, 0U);
	zassert_equal(fault_counters_get(&counter, 1U), 0U);
	zassert_equal(fault_quarantined_modules(), 0U);
	zassert_true(status.report_valid, "the last report is kept");
}

/** @verifies FW-06 */
ZTEST(fault_service, test_leaving_run_restarts_the_stable_boot_time)
{
	struct fault_counter counter;

	test_alpha_fault_and_reboot();

	fault_run_state_set(true);
	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS / 2));
	fault_run_state_set(false);
	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS));
	zassert_false(fault_stable_boot_check(), "not in Run");

	fault_run_state_set(true);
	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS / 2));
	zassert_false(fault_stable_boot_check(), "the time restarted when Run was entered again");
	zassert_equal(fault_counters_get(&counter, 1U), 1U, "the counter of alpha is kept");

	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS / 2));
	zassert_true(fault_stable_boot_check());
}

/** @verifies FW-05 */
ZTEST(fault_service, test_watchdog_reset_and_cpu_lockup_are_reported_with_their_kind)
{
	struct fault_status status;

	fault_service_boot(RESET_WATCHDOG);
	fault_status_get(&status);
	zassert_true(status.fault_caused_reset);
	zassert_equal(status.report.kind, FAULT_KIND_WATCHDOG_EXPIRY);
	zassert_equal(status.report.module_order, FAULT_MODULE_UNATTRIBUTABLE);

	fault_service_boot(RESET_CPU_LOCKUP);
	fault_status_get(&status);
	zassert_equal(status.report.kind, FAULT_KIND_CPU_LOCKUP);
	zassert_equal(status.unattributable_faults, 2U);
}

/** @verifies FW-05 */
ZTEST(fault_service, test_supervision_faults_are_counted_against_their_module)
{
	const struct fault_report job_too_long = {
		.kind = FAULT_KIND_JOB_TOO_LONG,
		.module_order = TEST_ALPHA_ORDER,
		.elapsed = TEST_ELAPSED_MS,
	};
	const struct fault_report ping_not_answered = {
		.kind = FAULT_KIND_PING_NOT_ANSWERED,
		.module_order = TEST_BETA_ORDER,
	};
	struct fault_status status;
	struct fault_counter counters[2];

	fault_service_store_report(&job_too_long);
	fault_service_boot(RESET_SOFTWARE);
	fault_status_get(&status);
	zassert_true(status.fault_caused_reset);
	zassert_equal(status.report.kind, FAULT_KIND_JOB_TOO_LONG);
	zassert_equal(status.report.elapsed, TEST_ELAPSED_MS);

	fault_service_store_report(&ping_not_answered);
	fault_service_boot(RESET_SOFTWARE);
	fault_status_get(&status);
	zassert_equal(status.report.kind, FAULT_KIND_PING_NOT_ANSWERED);
	zassert_equal(fault_counters_get(counters, ARRAY_SIZE(counters)), 2U);
}

/** @verifies FW-06 */
ZTEST(fault_service, test_pin_reset_clears_the_counters_of_the_device)
{
	struct fault_status status;
	struct fault_counter counter;

	test_alpha_fault_and_reboot();
	test_unattributable_fault_and_reboot();

	fault_service_boot(RESET_PIN);

	fault_status_get(&status);
	zassert_false(status.fault_caused_reset);
	zassert_equal(status.unattributable_faults, 0U);
	zassert_equal(fault_counters_get(&counter, 1U), 0U);
	zassert_true(status.report_valid, "the last report is kept");
}

/** @verifies REG-08, FW-26 */
ZTEST(fault_service, test_erase_leaves_no_fault_to_report)
{
	struct fault_status status;
	struct fault_counter counter;

	test_alpha_fault_and_reboot();
	fault_status_get(&status);
	zassert_true(status.fault_caused_reset);

	fault_erase();

	fault_status_get(&status);
	zassert_false(status.fault_caused_reset);
	zassert_false(status.report_valid);
	zassert_equal(status.boot_count, 1U);
	zassert_equal(status.unattributable_faults, 0U);
	zassert_equal(fault_counters_get(&counter, 1U), 0U);
}

/** @verifies FW-06 */
ZTEST(fault_service, test_fault_of_a_module_this_image_lacks_quarantines_nothing)
{
	const struct fault_report report = {
		.kind = FAULT_KIND_FATAL_ERROR,
		.module_order = TEST_UNKNOWN_ORDER,
		.reason = TEST_REASON,
	};
	struct fault_status status;

	for (int fault = 0; fault < CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS; fault++) {
		fault_service_store_report(&report);
		fault_service_boot(RESET_SOFTWARE);
	}

	fault_status_get(&status);
	zassert_equal(status.report.module_order, TEST_UNKNOWN_ORDER);
	zassert_equal(fault_quarantined_modules(), 0U);
	zassert_false(fault_unattributable_limit_reached());
}

ZTEST(fault_service, test_module_name_comes_from_its_order)
{
	zassert_str_equal(fault_module_name(TEST_ALPHA_ORDER), "alpha");
	zassert_str_equal(fault_module_name(TEST_BETA_ORDER), "beta");
	zassert_is_null(fault_module_name(TEST_UNKNOWN_ORDER), "a module of another image");
	zassert_is_null(fault_module_name(FAULT_MODULE_UNATTRIBUTABLE));
}

/** @verifies FW-06 */
ZTEST(fault_service, test_entry_into_run_again_keeps_the_stable_boot_time)
{
	test_alpha_fault_and_reboot();

	fault_run_state_set(true);
	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS / 2));
	/* Run.Battery to Run.UsbPowered: still in Run, the time goes on. */
	fault_run_state_set(true);
	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS / 2));

	zassert_true(fault_stable_boot_check());
}

ZTEST(fault_service, test_report_of_an_unknown_kind_is_kept)
{
	const struct fault_report report = {
		.kind = (enum fault_kind)(FAULT_KIND_CPU_LOCKUP + 1),
		.module_order = TEST_ALPHA_ORDER,
	};
	struct fault_status status;

	fault_service_store_report(&report);
	fault_service_boot(RESET_SOFTWARE);

	fault_status_get(&status);
	zassert_true(status.fault_caused_reset);
	zassert_equal(status.report.kind, FAULT_KIND_CPU_LOCKUP + 1);
}

/** @verifies FW-06 */
ZTEST(fault_service, test_quarantine_follows_the_faults_before_quarantine_that_are_set)
{
	const uint32_t alpha_bit = BIT(module_runtime_index(MODULE_RUNTIME_GET(alpha)));
	const uint32_t faults = CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS + 2U;
	struct fault_status status;

	zassert_ok(fault_quarantine_faults_set(faults));
	for (uint32_t fault = 1U; fault < faults; fault++) {
		test_alpha_fault_and_reboot();
		zassert_equal(fault_quarantined_modules(), 0U, "after %u faults", fault);
	}

	/* The setting stays in the record across the resets. */
	fault_status_get(&status);
	zassert_equal(status.quarantine_faults, faults);

	test_alpha_fault_and_reboot();
	zassert_equal(fault_quarantined_modules(), alpha_bit);
}

/** @verifies FW-06 */
ZTEST(fault_service, test_lower_faults_before_quarantine_apply_to_the_counted_faults)
{
	const uint32_t alpha_bit = BIT(module_runtime_index(MODULE_RUNTIME_GET(alpha)));

	test_alpha_fault_and_reboot();
	test_unattributable_fault_and_reboot();
	test_unattributable_fault_and_reboot();
	zassert_equal(fault_quarantined_modules(), 0U);

	zassert_ok(fault_quarantine_faults_set(FAULT_QUARANTINE_FAULTS_MINIMUM));
	zassert_equal(fault_quarantined_modules(), 0U, "one fault of alpha");
	zassert_true(fault_unattributable_limit_reached());

	test_alpha_fault_and_reboot();
	zassert_equal(fault_quarantined_modules(), alpha_bit);
}

ZTEST(fault_service, test_faults_before_quarantine_out_of_range_are_refused)
{
	struct fault_status status;

	zassert_equal(fault_quarantine_faults_set(FAULT_QUARANTINE_FAULTS_MINIMUM - 1U), -EINVAL);
	zassert_equal(fault_quarantine_faults_set(FAULT_QUARANTINE_FAULTS_MAXIMUM + 1U), -EINVAL);
	zassert_ok(fault_quarantine_faults_set(FAULT_QUARANTINE_FAULTS_MAXIMUM));
	zassert_ok(fault_quarantine_faults_set(FAULT_QUARANTINE_FAULTS_MAXIMUM));

	fault_status_get(&status);
	zassert_equal(status.quarantine_faults, FAULT_QUARANTINE_FAULTS_MAXIMUM);
}

/** @verifies FW-06 */
ZTEST(fault_service, test_stable_boot_follows_the_stable_boot_time_that_is_set)
{
	const uint32_t seconds = CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S * 2U;
	struct fault_status status;

	zassert_ok(fault_stable_boot_time_set(seconds));
	fault_status_get(&status);
	zassert_equal(status.stable_boot_time_s, seconds);

	test_alpha_fault_and_reboot();
	fault_run_state_set(true);
	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS));
	zassert_false(fault_stable_boot_check(), "after the default time only");

	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS));
	zassert_true(fault_stable_boot_check());
	fault_run_state_set(false);
}

ZTEST(fault_service, test_stable_boot_time_out_of_range_is_refused)
{
	struct fault_status status;

	zassert_equal(fault_stable_boot_time_set(FAULT_STABLE_BOOT_TIME_MINIMUM_S - 1U), -EINVAL);
	zassert_equal(fault_stable_boot_time_set(FAULT_STABLE_BOOT_TIME_MAXIMUM_S + 1U), -EINVAL);

	fault_status_get(&status);
	zassert_equal(status.stable_boot_time_s, CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S);
}
