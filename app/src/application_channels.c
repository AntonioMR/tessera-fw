/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: zbus channels.
 *
 * See <tessera/application.h>.
 */

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>

BUILD_ASSERT(sizeof(struct application_state_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "application_state_message larger than a zbus message buffer");

/** State of the application. Published by the application only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(application_state_channel, struct application_state_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT,
			       .run_substate = APPLICATION_RUN_SUBSTATE_NONE,
			       .error_code = APPLICATION_ERROR_CODE_NONE, .quarantined_modules = 0,
			       .confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
			       .confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
			       .upload_window_open = false, .management_access_open = false,
			       .user_data_erase_step = USER_DATA_ERASE_STEP_NONE,
			       .user_data_erase_failed_parts = 0));

BUILD_ASSERT(sizeof(struct application_event_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "application_event_message larger than a zbus message buffer");

/**
 * Outcomes of the button gestures and of the confirmations, and the update reverted before the
 * start-up. Published by the application only.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(application_event_channel, struct application_event_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.type = APPLICATION_EVENT_TYPE_GESTURE_REFUSED,
			       .action = APPLICATION_GESTURE_ACTION_NONE));
