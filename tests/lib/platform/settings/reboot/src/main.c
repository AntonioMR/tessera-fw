/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * The values of the settings service survive a reboot. At the first start (power-on reset) the
 * test erases the storage, which an earlier run may have left, sets two parameters, writes them
 * and reboots: native_sim starts the process again on the same flash file. At the second start
 * (software reset) it reads them back. The console harness checks the two lines in order.
 */

#include <stdint.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/zbus/zbus.h>

#include <posix_board_if.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/settings_service.h>

/** Longest wait for a request of the service. */
#define TEST_TIMEOUT K_SECONDS(1)

/** Time for the service to handle the application state. */
#define TEST_HANDLING_TIME K_MSEC(20)

/** Values written before the reboot. */
#define TEST_FAULTS_BEFORE_QUARANTINE 7U
#define TEST_INACTIVITY_TIMEOUT       1234U

MODULE_RUNTIME_DECLARE(settings_service);

/**
 * @brief Start the service and enter Run, where the storage may be written.
 *
 * @retval 0  Success.
 * @retval <0 The service did not start.
 */
static int test_start(void)
{
	const struct application_state_message run = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN,
		.run_substate = APPLICATION_RUN_SUBSTATE_BATTERY,
	};
	int result = module_runtime_prepare(MODULE_RUNTIME_GET(settings_service));

	if (result == 0) {
		result = module_runtime_start(MODULE_RUNTIME_GET(settings_service), TEST_TIMEOUT);
	}
	if (result == 0) {
		result = zbus_chan_pub(&application_state_channel, &run, TEST_TIMEOUT);
	}
	k_sleep(TEST_HANDLING_TIME);

	return result;
}

/**
 * @brief First start: write the values and reboot.
 */
static void test_write_and_reboot(void)
{
	int result = settings_service_erase(TEST_TIMEOUT);

	if (result == 0) {
		result = settings_service_parameter_set(
			SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE,
			TEST_FAULTS_BEFORE_QUARANTINE, TEST_TIMEOUT);
	}
	if (result == 0) {
		result = settings_service_parameter_set(
			SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT, TEST_INACTIVITY_TIMEOUT,
			TEST_TIMEOUT);
	}
	if (result == 0) {
		result = settings_service_flush(TEST_TIMEOUT);
	}
	if (result != 0) {
		printk("Settings not written (%d)\n", result);
		posix_exit(1);
	}

	printk("Settings written: rebooting\n");
	sys_reboot(SYS_REBOOT_COLD);
}

/**
 * @brief Run the test.
 *
 * @return Does not return: the process reboots or exits.
 */
int main(void)
{
	uint32_t reset_cause = 0U;

	(void)hwinfo_get_reset_cause(&reset_cause);

	if (test_start() != 0) {
		printk("Settings service not started\n");
		posix_exit(1);
	}

	if ((reset_cause & RESET_SOFTWARE) == 0U) {
		test_write_and_reboot();
	}

	printk("Settings after the reboot: faults_before_quarantine %u, "
	       "inactivity_timeout_s %u\n",
	       settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
	       settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT));
	posix_exit(0);

	return 0;
}
