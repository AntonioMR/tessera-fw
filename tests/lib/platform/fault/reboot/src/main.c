/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Console test of the fault service: a fault of a module ends in its record and a reboot, with
 * the fatal error handler and the supervisor of the application. The work item of the module
 * raises a kernel oops, or blocks beyond its job time limit (CONFIG_TEST_FAULT_REBOOT_SUPERVISION).
 * main() becomes the supervisor, as in the application. Twister checks the log.
 *
 * The reboot ends native_sim with status 0, so that Twister passes the test once the log matched
 * (the native_sim stub of the reboot exits with status 1).
 */

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include <posix_board_if.h>

#include <tessera/fault.h>
#include <tessera/module_runtime.h>

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(test_fault_reboot, LOG_LEVEL_INF);

#define TEST_ORDER             100
#define TEST_QUEUE_PRIORITY    5
#define TEST_QUEUE_STACK_SIZE  1024
#define TEST_JOB_TIME_LIMIT_MS 100
#define TEST_START_TIMEOUT     K_MSEC(100)

MODULE_RUNTIME_DEFINE(faulty, TEST_ORDER, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false, NULL,
		      TEST_JOB_TIME_LIMIT_MS);

/**
 * @brief Reboot of native_sim for the test: end with status 0.
 *
 * Called by sys_reboot(). Declared here: Zephyr declares it in its reboot code only.
 *
 * @param type Unused.
 */
void sys_arch_reboot(int type);

/**
 * @brief Reboot of native_sim for the test: end with status 0.
 *
 * Called by sys_reboot(). Declared here: Zephyr declares it in its reboot code only.
 *
 * @param type Unused.
 */
void sys_arch_reboot(int type)
{
	ARG_UNUSED(type);
	posix_exit(0);
}

/** Work item of the module that faults. */
static struct module_runtime_work test_work;

/**
 * @brief Work handler: block beyond the job time limit, or raise a kernel oops.
 *
 * @param work Work item.
 */
static void test_work_handler(struct module_runtime_work *work)
{
	ARG_UNUSED(work);

#ifdef CONFIG_TEST_FAULT_REBOOT_SUPERVISION
	LOG_INF("Work item of module faulty blocked");
	k_sleep(K_FOREVER);
#else
	LOG_INF("Kernel oops in module faulty");
	k_oops();
#endif
}

/**
 * @brief Start the module, give it the work item, then supervise it.
 *
 * @return Does not return.
 */
int main(void)
{
	(void)module_runtime_prepare(MODULE_RUNTIME_GET(faulty));
	(void)module_runtime_start(MODULE_RUNTIME_GET(faulty), TEST_START_TIMEOUT);
	module_runtime_work_init(&test_work, MODULE_RUNTIME_GET(faulty), test_work_handler);
	(void)module_runtime_work_submit(&test_work);

	fault_supervisor_run();
}
