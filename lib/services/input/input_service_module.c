/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup input_service
 * @brief Input service: module.
 *
 * See <tessera/input_service.h>.
 *
 * The buttons are children of a gpio-keys node: boot_button and, when the board has it,
 * user_button. The gpio-keys driver debounces them (debounce-interval-ms) and reports each change
 * as a key event of the input subsystem. The module identifies the button by its key code
 * (zephyr,code), from any device: a key event reported without a device, such as one injected by
 * the `input report` shell command, presses the button of its code too.
 *
 * The input callback runs in the context of the reporter: the system work queue for gpio-keys
 * (CONFIG_INPUT_MODE_SYNCHRONOUS), or the thread of the input subsystem. It only timestamps the
 * change and publishes it on input_service_key_event_channel, a channel of this module alone. The
 * module listener hands the change to the gesture recogniser of the button on the module queue,
 * publishes the events that the recogniser returns, and schedules the next deadline of the
 * recogniser on a delayable work item of the button.
 *
 * With device runtime power management, gpio-keys is suspended after its init: its pins do not
 * interrupt. The module resumes it at its init. A press that is already active then reports no key
 * event, so the recogniser ignores it until its release.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/input/input.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/input_service.h>
#include <tessera/module_runtime.h>

#include "input_service_recogniser.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(input_service, CONFIG_TESSERA_INPUT_SERVICE_LOG_LEVEL);

/** Start order of the input service module: a service. */
#define INPUT_SERVICE_MODULE_ORDER 220

/** Notification priority of the module listener on each channel. */
#define INPUT_SERVICE_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish a zbus message. */
#define INPUT_SERVICE_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Devicetree node of the BOOT button. */
#define INPUT_SERVICE_MODULE_BOOT_NODE DT_NODELABEL(boot_button)
/** Devicetree node of the USER button, on the boards that have one. */
#define INPUT_SERVICE_MODULE_USER_NODE DT_NODELABEL(user_button)

/** A button of the board. */
struct input_service_module_button_description {
	/** Button. */
	enum input_service_button button;
	/** Key code reported by the input subsystem (zephyr,code). */
	uint16_t code;
	/** gpio-keys device of the button. */
	const struct device *keys_device;
	/** Name, for the log. */
	const char *name;
};

/** State of a button, changed on the module queue only. */
struct input_service_module_button_context {
	/** Gesture recogniser of the button. */
	struct input_service_recogniser recogniser;
	/** Deadline of the recogniser. */
	struct module_runtime_delayable_work deadline_work;
};

/** Change of a button, timestamped. Message of the key event channel. */
struct input_service_key_event_message {
	/** Button. */
	enum input_service_button button;
	/** The button is pressed. */
	bool pressed;
	/** Uptime of the change, in milliseconds. */
	int64_t time_ms;
};

/**
 * Description of a button from its gpio-keys child node.
 *
 * @param node_id Node of the button.
 * @param button_id Button.
 * @param button_name Name of the button.
 */
#define INPUT_SERVICE_MODULE_BUTTON_DESCRIPTION(node_id, button_id, button_name)                   \
	{                                                                                          \
		.button = (button_id),                                                             \
		.code = DT_PROP(node_id, zephyr_code),                                             \
		.keys_device = DEVICE_DT_GET(DT_PARENT(node_id)),                                  \
		.name = (button_name),                                                             \
	}

/** Buttons of the board. */
static const struct input_service_module_button_description input_service_module_buttons[] = {
	INPUT_SERVICE_MODULE_BUTTON_DESCRIPTION(INPUT_SERVICE_MODULE_BOOT_NODE,
						INPUT_SERVICE_BUTTON_BOOT, "BOOT"),
	COND_CODE_1(DT_NODE_HAS_STATUS_OKAY(INPUT_SERVICE_MODULE_USER_NODE),
		    (INPUT_SERVICE_MODULE_BUTTON_DESCRIPTION(INPUT_SERVICE_MODULE_USER_NODE,
							     INPUT_SERVICE_BUTTON_USER, "USER"),),
		    ())};

static int input_service_module_init(void);

/** The input service module: not essential. */
MODULE_RUNTIME_DEFINE(input_service, INPUT_SERVICE_MODULE_ORDER,
		      CONFIG_TESSERA_INPUT_SERVICE_QUEUE_PRIORITY,
		      CONFIG_TESSERA_INPUT_SERVICE_QUEUE_STACK_SIZE, false,
		      input_service_module_init, CONFIG_TESSERA_INPUT_SERVICE_JOB_TIME_LIMIT_MS);

BUILD_ASSERT(sizeof(struct input_service_key_event_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "input_service_key_event_message larger than a zbus message buffer");

/**
 * Changes of the buttons: published by the input callback, observed by the module listener only,
 * so not declared in a header. Nothing reads the initial value.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(input_service_key_event_channel, struct input_service_key_event_message, NULL,
		 NULL, ZBUS_OBSERVERS_EMPTY,
		 ZBUS_MSG_INIT(.button = INPUT_SERVICE_BUTTON_BOOT, .pressed = false,
			       .time_ms = 0));

/** State of each button, indexed by enum input_service_button. */
static struct input_service_module_button_context
	input_service_module_contexts[INPUT_SERVICE_BUTTON_COUNT];

/**
 * @brief Name of a button, for the log.
 *
 * @param button Button.
 *
 * @return Name.
 */
static const char *input_service_module_button_name(enum input_service_button button)
{
	for (size_t index = 0; index < ARRAY_SIZE(input_service_module_buttons); index++) {
		if (input_service_module_buttons[index].button == button) {
			return input_service_module_buttons[index].name;
		}
	}

	return "unknown";
}

/**
 * @brief Name of a gesture, for the log.
 *
 * @param gesture Gesture.
 *
 * @return Name.
 */
static const char *input_service_module_gesture_name(enum input_service_gesture gesture)
{
	switch (gesture) {
	case INPUT_SERVICE_GESTURE_SHORT_PRESS:
		return "short press";
	case INPUT_SERVICE_GESTURE_DOUBLE_PRESS:
		return "double press";
	case INPUT_SERVICE_GESTURE_LONG_PRESS:
		return "long press";
	case INPUT_SERVICE_GESTURE_EXTRA_LONG_PRESS:
		return "extra-long press";
	case INPUT_SERVICE_GESTURE_PASSWORD:
		return "password gesture";
	case INPUT_SERVICE_GESTURE_SECOND_PASSWORD:
		return "second password gesture";
	case INPUT_SERVICE_GESTURE_SHORT_THEN_LONG_PRESS:
		return "short then long press";
	case INPUT_SERVICE_GESTURE_MULTIPLE_PRESS:
		return "multiple press";
	default:
		return "unknown";
	}
}

/**
 * @brief Name of a press phase, for the log.
 *
 * @param phase Press phase.
 *
 * @return Name.
 */
static const char *input_service_module_phase_name(enum input_service_press_phase phase)
{
	switch (phase) {
	case INPUT_SERVICE_PRESS_PHASE_PRESSED:
		return "pressed";
	case INPUT_SERVICE_PRESS_PHASE_LONG:
		return "long";
	case INPUT_SERVICE_PRESS_PHASE_DISCARDED:
		return "discarded";
	case INPUT_SERVICE_PRESS_PHASE_EXTRA_LONG:
		return "extra-long";
	case INPUT_SERVICE_PRESS_PHASE_RELEASED:
		return "released";
	default:
		return "unknown";
	}
}

/**
 * @brief Publish the events returned by a recogniser.
 *
 * @param output Events, in order.
 */
static void input_service_module_publish(const struct input_service_recogniser_output *output)
{
	for (size_t index = 0; index < output->count; index++) {
		const struct input_service_event_message *event = &output->events[index];
		int result;

		if (event->type == INPUT_SERVICE_EVENT_TYPE_GESTURE) {
			LOG_INF("Gesture: %s on %s",
				input_service_module_gesture_name(event->gesture),
				input_service_module_button_name(event->button));
		} else {
			LOG_DBG("Press phase: %s on %s",
				input_service_module_phase_name(event->phase),
				input_service_module_button_name(event->button));
		}

		result = zbus_chan_pub(&input_service_event_channel, event,
				       INPUT_SERVICE_MODULE_CHANNEL_TIMEOUT);
		if (result != 0) {
			LOG_ERR("Input event lost (%d)", result);
		}
	}
}

/**
 * @brief Schedule the deadline work of a button at the next deadline of its recogniser.
 *
 * @param context Button.
 */
static void
input_service_module_schedule_deadline(struct input_service_module_button_context *context)
{
	const int64_t deadline_ms = input_service_recogniser_next_deadline(&context->recogniser);
	int result;

	if (deadline_ms == INPUT_SERVICE_RECOGNISER_NO_DEADLINE) {
		(void)module_runtime_delayable_work_cancel(&context->deadline_work);
		return;
	}

	result = module_runtime_delayable_work_reschedule(
		&context->deadline_work, K_MSEC(MAX(deadline_ms - k_uptime_get(), 0)));
	if (result < 0) {
		LOG_ERR("Cannot schedule the gesture deadline (%d)", result);
	}
}

/**
 * @brief Deadline of a button: pass the time to its recogniser.
 *
 * @param work Deadline work of the button.
 */
static void input_service_module_on_deadline(struct module_runtime_delayable_work *work)
{
	struct input_service_module_button_context *context =
		CONTAINER_OF(work, struct input_service_module_button_context, deadline_work);
	struct input_service_recogniser_output output;

	input_service_recogniser_advance(&context->recogniser, k_uptime_get(), &output);
	input_service_module_publish(&output);
	input_service_module_schedule_deadline(context);
}

/**
 * @brief Pass a change of a button to its recogniser.
 *
 * @param event Change of the button.
 */
static void input_service_module_on_key_event(const struct input_service_key_event_message *event)
{
	struct input_service_module_button_context *context;
	struct input_service_recogniser_output output;

	if (event->button >= INPUT_SERVICE_BUTTON_COUNT) {
		return;
	}

	context = &input_service_module_contexts[event->button];

	if (event->pressed) {
		input_service_recogniser_press(&context->recogniser, event->time_ms, &output);
	} else {
		input_service_recogniser_release(&context->recogniser, event->time_ms, &output);
	}

	input_service_module_publish(&output);
	input_service_module_schedule_deadline(context);
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void input_service_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &input_service_key_event_channel) {
		input_service_module_on_key_event(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the button changes, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(input_service, input_service_listener,
			       input_service_module_on_message);

ZBUS_CHAN_ADD_OBS(input_service_key_event_channel, input_service_listener,
		  INPUT_SERVICE_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Input callback: publish the change of a button for the module.
 *
 * Runs in the context of the reporter, so it does no more than timestamp the change and publish
 * it. A change that finds no zbus message buffer within the channel timeout is lost, which is
 * logged.
 *
 * @param event Input event, of any device.
 * @param user_data Unused.
 */
static void input_service_module_on_input_event(struct input_event *event, void *user_data)
{
	struct input_service_key_event_message message;
	int result;

	ARG_UNUSED(user_data);

	if (event->type != INPUT_EV_KEY) {
		return;
	}

	for (size_t index = 0; index < ARRAY_SIZE(input_service_module_buttons); index++) {
		if (input_service_module_buttons[index].code != event->code) {
			continue;
		}

		message.button = input_service_module_buttons[index].button;
		message.pressed = (event->value != 0);
		message.time_ms = k_uptime_get();

		result = zbus_chan_pub(&input_service_key_event_channel, &message,
				       INPUT_SERVICE_MODULE_CHANNEL_TIMEOUT);
		if (result != 0) {
			LOG_ERR("Change of %s lost (%d)", input_service_module_buttons[index].name,
				result);
		}
		return;
	}
}

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-6: Zephyr input macro */
INPUT_CALLBACK_DEFINE(NULL, input_service_module_on_input_event, NULL);

/**
 * @brief Init of the input service module: recognisers, deadlines, and gpio-keys resumed.
 *
 * @retval 0       Success.
 * @retval -ENODEV A gpio-keys device is not ready.
 * @retval <0      Error from device runtime power management.
 */
static int input_service_module_init(void)
{
	for (size_t index = 0; index < ARRAY_SIZE(input_service_module_buttons); index++) {
		const struct input_service_module_button_description *description =
			&input_service_module_buttons[index];
		struct input_service_module_button_context *context =
			&input_service_module_contexts[description->button];
		int result;

		input_service_recogniser_init(&context->recogniser, description->button);
		module_runtime_delayable_work_init(&context->deadline_work,
						   MODULE_RUNTIME_GET(input_service),
						   input_service_module_on_deadline);

		if (!device_is_ready(description->keys_device)) {
			LOG_ERR("Keys of %s not ready", description->name);
			return -ENODEV;
		}

		/* One usage count per button: the buttons may share their gpio-keys device. */
		result = pm_device_runtime_get(description->keys_device);
		if (result < 0) {
			LOG_ERR("Cannot resume the keys of %s (%d)", description->name, result);
			return result;
		}
	}

	LOG_INF("Buttons: %u", (unsigned int)ARRAY_SIZE(input_service_module_buttons));

	return 0;
}
