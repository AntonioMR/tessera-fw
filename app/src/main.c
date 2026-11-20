/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application entry point.
 *
 * main() starts the application module, whose init function runs the start-up sequence of Init
 * on the application queue, then waits forever. The main thread is reserved for the supervisor,
 * which monitors the module queues and feeds the hardware watchdog once fault handling exists.
 */

#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include <tessera/module_runtime.h>

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(application, CONFIG_TESSERA_APPLICATION_LOG_LEVEL);

MODULE_RUNTIME_DECLARE(application);

/**
 * @brief Start the application module, then wait.
 *
 * @return Does not return.
 */
int main(void)
{
	int result = module_runtime_prepare(MODULE_RUNTIME_GET(application));

	if (result == 0) {
		/* Init runs on the application queue: do not wait for it. */
		result = module_runtime_start(MODULE_RUNTIME_GET(application), K_NO_WAIT);
	}

	if ((result != 0) && (result != -EAGAIN)) {
		LOG_ERR("Cannot start the application (%d)", result);
	}

	for (;;) {
		(void)k_sleep(K_FOREVER);
	}
}
