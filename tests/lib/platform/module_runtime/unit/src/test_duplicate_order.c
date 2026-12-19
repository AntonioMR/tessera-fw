/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit test of the module runtime: two modules with the same start order are rejected.
 *
 * Built in its own scenario, because the duplicate order would make every start-up fail.
 */

#include <errno.h>

#include <zephyr/sys/iterable_sections.h>
#include <zephyr/ztest.h>

#include <tessera/module_runtime.h>

#define TEST_QUEUE_PRIORITY    5
#define TEST_QUEUE_STACK_SIZE  1024
#define TEST_JOB_TIME_LIMIT_MS 500

MODULE_RUNTIME_DEFINE(first, 5, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false, NULL,
		      TEST_JOB_TIME_LIMIT_MS);
MODULE_RUNTIME_DEFINE(second, 5, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false, NULL,
		      TEST_JOB_TIME_LIMIT_MS);

ZTEST_SUITE(module_runtime_order, NULL, NULL, NULL, NULL, NULL);

ZTEST(module_runtime_order, test_duplicate_order_is_rejected)
{
	struct module_runtime_status status;

	zassert_equal(module_runtime_prepare_all(0), -EINVAL);

	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		module_runtime_status_get(module, &status);
		zassert_false(status.prepared, "%s prepared", module->name);
	}
}
