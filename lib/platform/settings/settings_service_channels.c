/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup settings_service
 * @brief Settings service: zbus channels.
 *
 * See <tessera/settings_service.h>.
 */

#include <stdbool.h>

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/settings_service.h>

BUILD_ASSERT(sizeof(struct parameter_change_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "parameter_change_message larger than a zbus message buffer");

/** Changes of the runtime parameters. Published by the settings service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(parameter_change_channel, struct parameter_change_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.parameter = SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE));

BUILD_ASSERT(sizeof(struct settings_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "settings_state_message larger than a zbus message buffer");

/** State of the settings service. Published by the settings service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(settings_state_channel, struct settings_state_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.healthy = true, .storage = SETTINGS_SERVICE_STORAGE_EMPTY,
			       .erase_count = 0U, .writes_pending = false, .quiesced = false,
			       .self_test_done = false));
