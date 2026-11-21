/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup input_service
 * @brief Input service: zbus channels.
 *
 * See <tessera/input_service.h>.
 */

#include <stdbool.h>

#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/input_service.h>

BUILD_ASSERT(sizeof(struct input_service_event_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "input_service_event_message larger than a zbus message buffer");

/** Press phases and gestures of the buttons. Published by the input service only. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(input_service_event_channel, struct input_service_event_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.button = INPUT_SERVICE_BUTTON_BOOT,
			       .type = INPUT_SERVICE_EVENT_TYPE_PRESS_PHASE,
			       .phase = INPUT_SERVICE_PRESS_PHASE_RELEASED,
			       .gesture = INPUT_SERVICE_GESTURE_SHORT_PRESS));
