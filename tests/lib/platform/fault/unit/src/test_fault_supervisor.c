/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the supervisor of the fault service: its decision for a module, on views built by
 * the test, then its check period on the modules of the tests, with a work item that runs beyond
 * its limit and a queue that cannot run its ping. The Ztest thread is cooperative: the module
 * queues run only when it blocks.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/fault.h>
#include <tessera/module_runtime.h>

#include "fault_internal.h"

#define TEST_START_TIMEOUT K_MSEC(100)

/** Start orders of the modules of the tests, defined by test_fault_service.c. */
#define TEST_ALPHA_ORDER 100U
#define TEST_BETA_ORDER  200U

/** Job time limit of the blocking work item, in milliseconds. */
#define TEST_BLOCKING_JOB_TIME_LIMIT_MS 100U

/** Time of a stable boot and period of the stack measurements, in milliseconds. */
#define TEST_STABLE_BOOT_TIME_MS   (CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S * 1000U)
#define TEST_STACK_CHECK_PERIOD_MS (CONFIG_TESSERA_FAULT_STACK_CHECK_PERIOD_S * 1000U)

/** A time, in milliseconds since the start-up. */
#define TEST_NOW 100000U

/** Idle time before a ping, and ping response time, in milliseconds. */
#define TEST_MAX_SILENCE_MS   (CONFIG_TESSERA_FAULT_SUPERVISOR_MAX_SILENCE_S * 1000U)
#define TEST_PING_RESPONSE_MS CONFIG_TESSERA_FAULT_SUPERVISOR_PING_RESPONSE_MS

/** Stack size and free space of the low-stack tests, in bytes. */
#define TEST_STACK_SIZE 1000U
#define TEST_STACK_UNUSED_AT_LIMIT                                                                 \
	((TEST_STACK_SIZE * CONFIG_TESSERA_FAULT_STACK_LOW_PERCENT) / 100U)

MODULE_RUNTIME_DECLARE(alpha);
MODULE_RUNTIME_DECLARE(beta);

/** Work item of beta that blocks until the test releases it, with a short limit of its own. */
struct test_blocking_work {
	/** Work item. */
	struct module_runtime_work work;
	/** Given by the test to let the work item end. */
	struct k_sem release;
};

static struct test_blocking_work beta_blocking_work;

/**
 * @brief Work handler: block until the test releases it.
 *
 * @param work Work item of beta_blocking_work.
 */
static void test_blocking_work_handler(struct module_runtime_work *work)
{
	struct test_blocking_work *blocking = CONTAINER_OF(work, struct test_blocking_work, work);

	(void)k_sem_take(&blocking->release, K_FOREVER);
}

/**
 * @brief View of an idle, initialised module.
 *
 * @param last_activity_time End of its last work item.
 *
 * @return Supervision view.
 */
static struct module_runtime_status test_idle_status(uint32_t last_activity_time)
{
	return (struct module_runtime_status){
		.prepared = true,
		.initialised = true,
		.last_activity_time = last_activity_time,
	};
}

/**
 * @brief Suite setup: start the modules, unless the other suite did.
 *
 * @return NULL: no suite fixture.
 */
static void *fault_supervisor_setup(void)
{
	int result;

	zassert_ok(module_runtime_prepare_all(0U));
	result = module_runtime_start(MODULE_RUNTIME_GET(alpha), TEST_START_TIMEOUT);
	zassert_true((result == 0) || (result == -EALREADY));
	result = module_runtime_start(MODULE_RUNTIME_GET(beta), TEST_START_TIMEOUT);
	zassert_true((result == 0) || (result == -EALREADY));

	k_sem_init(&beta_blocking_work.release, 0, 1);
	module_runtime_work_init_with_limit(&beta_blocking_work.work, MODULE_RUNTIME_GET(beta),
					    test_blocking_work_handler,
					    K_MSEC(TEST_BLOCKING_JOB_TIME_LIMIT_MS));

	return NULL;
}

/**
 * @brief Before each test: a power-on reset clears the record, the supervisor forgets its pings,
 * and the queues run their pending work.
 *
 * @param fixture Unused.
 */
static void fault_supervisor_before(void *fixture)
{
	ARG_UNUSED(fixture);
	k_sleep(K_MSEC(10));
	fault_service_boot(RESET_POR);
	fault_supervisor_reset();
}

ZTEST_SUITE(fault_supervisor, NULL, fault_supervisor_setup, fault_supervisor_before, NULL, NULL);

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_work_item_is_judged_by_its_own_job_time_limit)
{
	struct module_runtime_status status = test_idle_status(0U);
	struct fault_supervision_ping ping = {0};
	uint32_t elapsed;

	status.busy = true;
	status.job_start_time = TEST_NOW - TEST_BLOCKING_JOB_TIME_LIMIT_MS;
	status.job_time_limit = TEST_BLOCKING_JOB_TIME_LIMIT_MS;
	zassert_equal(fault_supervision_check(&status, &ping, TEST_NOW, &elapsed),
		      FAULT_SUPERVISION_ACTION_NONE, "at its limit");

	zassert_equal(fault_supervision_check(&status, &ping, TEST_NOW + 1U, &elapsed),
		      FAULT_SUPERVISION_ACTION_JOB_TOO_LONG);
	zassert_equal(elapsed, TEST_BLOCKING_JOB_TIME_LIMIT_MS + 1U);

	/* Across the wrap of the uptime. */
	status.job_start_time = UINT32_MAX - 10U;
	zassert_equal(fault_supervision_check(&status, &ping, 20U, &elapsed),
		      FAULT_SUPERVISION_ACTION_NONE);
	zassert_equal(elapsed, 31U);
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_idle_module_gets_a_ping_after_the_maximum_silence)
{
	struct module_runtime_status status = test_idle_status(TEST_NOW - TEST_MAX_SILENCE_MS);
	struct fault_supervision_ping ping = {0};
	uint32_t elapsed;

	zassert_equal(fault_supervision_check(&status, &ping, TEST_NOW, &elapsed),
		      FAULT_SUPERVISION_ACTION_NONE);
	zassert_equal(fault_supervision_check(&status, &ping, TEST_NOW + 1U, &elapsed),
		      FAULT_SUPERVISION_ACTION_PING);
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_ping_not_run_without_progress_is_a_fault)
{
	struct module_runtime_status status = test_idle_status(0U);
	struct fault_supervision_ping ping = {.sent = true, .time = TEST_NOW};
	uint32_t elapsed;

	status.ping_pending = true;
	zassert_equal(
		fault_supervision_check(&status, &ping, TEST_NOW + TEST_PING_RESPONSE_MS, &elapsed),
		FAULT_SUPERVISION_ACTION_NONE);
	zassert_equal(fault_supervision_check(&status, &ping, TEST_NOW + TEST_PING_RESPONSE_MS + 1U,
					      &elapsed),
		      FAULT_SUPERVISION_ACTION_PING_NOT_ANSWERED);
	zassert_equal(elapsed, TEST_PING_RESPONSE_MS + 1U);
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_queue_that_makes_progress_is_not_flagged)
{
	const uint32_t progress_time = TEST_NOW + TEST_PING_RESPONSE_MS;
	struct module_runtime_status status = test_idle_status(progress_time);
	struct fault_supervision_ping ping = {.sent = true, .time = TEST_NOW};
	uint32_t elapsed;

	/* A backlog: work items end while the ping waits behind them. */
	status.ping_pending = true;
	zassert_equal(fault_supervision_check(&status, &ping, progress_time + TEST_PING_RESPONSE_MS,
					      &elapsed),
		      FAULT_SUPERVISION_ACTION_NONE);

	/* A busy module is judged by its job time limit only. */
	status.busy = true;
	status.job_start_time = progress_time;
	status.job_time_limit = UINT32_MAX;
	zassert_equal(
		fault_supervision_check(&status, &ping, TEST_NOW + TEST_MAX_SILENCE_MS, &elapsed),
		FAULT_SUPERVISION_ACTION_NONE);
}

ZTEST(fault_supervisor, test_ping_is_forgotten_once_run_or_when_the_module_stops)
{
	struct module_runtime_status status = test_idle_status(TEST_NOW);
	struct fault_supervision_ping ping = {.sent = true, .time = TEST_NOW};
	uint32_t elapsed;

	zassert_equal(fault_supervision_check(&status, &ping, TEST_NOW, &elapsed),
		      FAULT_SUPERVISION_ACTION_NONE);
	zassert_false(ping.sent, "the ping ran");

	ping.sent = true;
	status.initialised = false;
	status.ping_pending = true;
	zassert_equal(
		fault_supervision_check(&status, &ping, TEST_NOW + TEST_MAX_SILENCE_MS, &elapsed),
		FAULT_SUPERVISION_ACTION_NONE);
	zassert_false(ping.sent, "a module that does not run is not supervised");
}

/** @verifies FW-21 */
ZTEST(fault_supervisor, test_stack_below_the_limit_is_low)
{
	zassert_false(fault_stack_is_low(TEST_STACK_SIZE, TEST_STACK_UNUSED_AT_LIMIT));
	zassert_true(fault_stack_is_low(TEST_STACK_SIZE, TEST_STACK_UNUSED_AT_LIMIT - 1U));
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_healthy_modules_pass_the_check)
{
	zassert_false(fault_supervisor_step());
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_work_item_beyond_its_limit_is_a_fault_of_its_module)
{
	struct fault_status status;

	zassert_true(module_runtime_work_submit(&beta_blocking_work.work) >= 0);
	k_sleep(K_MSEC(TEST_BLOCKING_JOB_TIME_LIMIT_MS / 2U));
	zassert_false(fault_supervisor_step(), "within its limit");

	k_sleep(K_MSEC(TEST_BLOCKING_JOB_TIME_LIMIT_MS));
	zassert_true(fault_supervisor_step());

	k_sem_give(&beta_blocking_work.release);
	fault_service_boot(RESET_SOFTWARE);
	fault_status_get(&status);
	zassert_true(status.fault_caused_reset);
	zassert_equal(status.report.kind, FAULT_KIND_JOB_TOO_LONG);
	zassert_equal(status.report.module_order, TEST_BETA_ORDER);
	zassert_true(status.report.elapsed > TEST_BLOCKING_JOB_TIME_LIMIT_MS);
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_idle_modules_run_their_pings)
{
	struct module_runtime_status status;

	k_sleep(K_MSEC(TEST_MAX_SILENCE_MS + 1U));
	zassert_false(fault_supervisor_step());
	module_runtime_status_get(MODULE_RUNTIME_GET(alpha), &status);
	zassert_true(status.ping_pending, "ping sent");

	k_sleep(K_MSEC(10));
	module_runtime_status_get(MODULE_RUNTIME_GET(alpha), &status);
	zassert_false(status.ping_pending, "ping run");
	zassert_false(fault_supervisor_step());
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_queue_that_cannot_run_its_ping_is_a_fault)
{
	struct fault_status status;

	k_sleep(K_MSEC(TEST_MAX_SILENCE_MS + 1U));
	zassert_false(fault_supervisor_step());

	/* The cooperative test thread keeps the processor: the queues cannot run the pings. */
	k_busy_wait((TEST_PING_RESPONSE_MS + 10U) * USEC_PER_MSEC);
	zassert_true(fault_supervisor_step());

	k_sleep(K_MSEC(10));
	fault_service_boot(RESET_SOFTWARE);
	fault_status_get(&status);
	zassert_equal(status.report.kind, FAULT_KIND_PING_NOT_ANSWERED);
	zassert_equal(status.report.module_order, TEST_ALPHA_ORDER, "first module in start order");
}

/** @verifies FW-21 */
ZTEST(fault_supervisor, test_stacks_of_the_queues_and_of_the_supervisor_are_measured)
{
	struct fault_stack_usage usages[4];
	size_t count;

	fault_supervisor_stacks_measure();
	count = fault_stack_usages_get(usages, ARRAY_SIZE(usages));

	zassert_equal(count, 3U, "alpha, beta and the calling thread");
	zassert_equal(usages[0].module_order, TEST_ALPHA_ORDER);
	zassert_str_equal(usages[0].name, "alpha");
	zassert_equal(usages[1].module_order, TEST_BETA_ORDER);
	zassert_str_equal(usages[1].name, "beta");
	zassert_equal(usages[2].module_order, FAULT_MODULE_UNATTRIBUTABLE);
	zassert_str_equal(usages[2].name, "supervisor");
	for (size_t index = 0U; index < count; index++) {
		zassert_true(usages[index].unused > 0U, "entry %zu", index);
		zassert_true(usages[index].unused < usages[index].size, "entry %zu", index);
		/* The tests flag every stack with less than 99 % free. */
		zassert_true(usages[index].low, "entry %zu", index);
	}

	zassert_equal(fault_stack_usages_get(usages, 1U), 1U, "limited to the room given");
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_ping_already_pending_counts_as_sent)
{
	struct fault_status status;

	k_sleep(K_MSEC(TEST_MAX_SILENCE_MS + 1U));
	zassert_ok(module_runtime_ping(MODULE_RUNTIME_GET(alpha)));
	zassert_false(fault_supervisor_step());

	k_busy_wait((TEST_PING_RESPONSE_MS + 10U) * USEC_PER_MSEC);
	zassert_true(fault_supervisor_step());

	k_sleep(K_MSEC(10));
	fault_service_boot(RESET_SOFTWARE);
	fault_status_get(&status);
	zassert_equal(status.report.kind, FAULT_KIND_PING_NOT_ANSWERED);
}

/** @verifies FW-04, FW-21 */
ZTEST(fault_supervisor, test_check_periods_measure_the_stacks_once_the_boot_is_stable)
{
	struct fault_supervisor_loop loop;
	uint32_t period;
	uint32_t first_time;

	fault_supervisor_start(&loop);
	zassert_false(fault_supervisor_iterate(&loop, &period));
	zassert_equal(period, CONFIG_TESSERA_FAULT_SUPERVISOR_PERIOD_BATTERY_MS,
		      "battery without the power service");
	zassert_false(loop.stacks_measured, "not stable yet");

	fault_run_state_set(true);
	k_sleep(K_MSEC(TEST_STABLE_BOOT_TIME_MS));
	zassert_false(fault_supervisor_iterate(&loop, &period));
	zassert_true(loop.stacks_measured, "measured at the stable boot");
	first_time = loop.stacks_time;

	k_sleep(K_MSEC(TEST_STACK_CHECK_PERIOD_MS / 2U));
	zassert_false(fault_supervisor_iterate(&loop, &period));
	zassert_equal(loop.stacks_time, first_time, "not due yet");

	k_sleep(K_MSEC(TEST_STACK_CHECK_PERIOD_MS / 2U));
	zassert_false(fault_supervisor_iterate(&loop, &period));
	zassert_true(loop.stacks_time != first_time, "measured again after the period");
}

/** @verifies FW-04 */
ZTEST(fault_supervisor, test_check_period_with_a_fault_reports_it)
{
	struct fault_supervisor_loop loop;
	uint32_t period;

	fault_supervisor_start(&loop);
	zassert_true(module_runtime_work_submit(&beta_blocking_work.work) >= 0);
	k_sleep(K_MSEC(TEST_BLOCKING_JOB_TIME_LIMIT_MS + 10U));

	zassert_true(fault_supervisor_iterate(&loop, &period));
	k_sem_give(&beta_blocking_work.release);
}
