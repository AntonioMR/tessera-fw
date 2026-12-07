/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup power
 * @brief Power service: preparation of System OFF.
 *
 * See <tessera/power.h>. Runs in the thread of the caller, the application, and does not need
 * the module of the service.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/system_off_wake_up.h>
#include <tessera/power.h>

/** Devicetree node of the wake-up lines, on the boards that have them. */
#define POWER_SYSTEM_OFF_WAKE_UP_NODE DT_NODELABEL(system_off_wake_up)

/** Interval between two attempts to arm the wake-up lines while one is active. */
#define POWER_SYSTEM_OFF_RETRY_INTERVAL_MS 10

#if DT_NODE_HAS_STATUS_OKAY(POWER_SYSTEM_OFF_WAKE_UP_NODE) &&                                      \
	IS_ENABLED(CONFIG_TESSERA_SYSTEM_OFF_WAKE_UP)
/** The wake-up lines. */
static const struct device *const power_system_off_wake_up =
	DEVICE_DT_GET(POWER_SYSTEM_OFF_WAKE_UP_NODE);
#else
/** No wake-up lines. */
static const struct device *const power_system_off_wake_up;
#endif

/**
 * @brief Arm the wake-up sources of System OFF, once they are inactive.
 *
 * Called by the application right before System OFF, once the services are quiesced. Waits for
 * the wake-up lines of the board (devicetree node label "system_off_wake_up") to become inactive,
 * at most CONFIG_TESSERA_POWER_WAKE_UP_RELEASE_TIMEOUT_MS, then arms them: a button held when
 * System OFF is entered would wake the system at once. VBUS detection wakes the system without
 * preparation. Without wake-up lines there is nothing to arm.
 *
 * @retval 0 The wake-up sources are armed.
 * @retval -EBUSY A wake-up line stayed active: nothing is armed, System OFF must not be entered.
 * @retval -errno A wake-up line cannot be armed.
 */
int power_prepare_system_off(void)
{
	const int64_t end_ms = k_uptime_get() + CONFIG_TESSERA_POWER_WAKE_UP_RELEASE_TIMEOUT_MS;
	int result;

	if (power_system_off_wake_up == NULL) {
		return 0;
	}

	result = system_off_wake_up_arm(power_system_off_wake_up);
	while ((result == -EBUSY) && (k_uptime_get() < end_ms)) {
		k_sleep(K_MSEC(POWER_SYSTEM_OFF_RETRY_INTERVAL_MS));
		result = system_off_wake_up_arm(power_system_off_wake_up);
	}

	return result;
}
