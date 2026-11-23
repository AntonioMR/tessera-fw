/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup power
 * @brief Power service: zbus channels.
 *
 * See <tessera/power.h>.
 */

#include <stdbool.h>

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/power.h>

BUILD_ASSERT(sizeof(struct power_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "power_state_message larger than a zbus message buffer");

/**
 * Power source until the service reads VBUS: the battery, or USB in the native_sim test images
 * that need Run on USB power (CONFIG_TESSERA_POWER_SOURCE_USB_AT_START).
 */
#define POWER_SOURCE_AT_START                                                                      \
	(IS_ENABLED(CONFIG_TESSERA_POWER_SOURCE_USB_AT_START) ? POWER_SOURCE_USB                   \
							      : POWER_SOURCE_BATTERY)

/** Power source and charger state. Published by the power service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(power_state_channel, struct power_state_message, NULL, NULL, ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.source = POWER_SOURCE_AT_START, .charge = POWER_CHARGE_STATE_NONE));
