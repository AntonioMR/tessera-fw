/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief LED service: module.
 *
 * See <tessera/led.h>.
 *
 * - Messages: the module listener passes each message of the observed channels to the indication
 *   (led_indication.h) with the uptime at which it handles it, and applies the result: the level
 *   of LED-2 on its GPIO, the next deadline, and the state on led_state_channel.
 * - Timing: one delayable work item runs at the next deadline, given as an absolute uptime. A late
 *   step does not delay the steps after it: each step ends at the start of its pattern plus the
 *   durations of the steps before it. With nothing left to show no work item is scheduled, so the
 *   idle system has no wake-up for LED-2.
 * - Start-up: the init function configures the GPIO, LED-2 off, and reads the state channels
 *   (application, power, crypto, BLE). The events of the other channels are not read: an event
 *   from before the start is not shown.
 * - Health: a GPIO that is not ready fails the init function. A level that cannot be written
 *   makes the service unhealthy for good; it still times the patterns and reports its quiesce
 *   state.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/ble_transport.h>
#include <tessera/crypto.h>
#include <tessera/input_service.h>
#include <tessera/led.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>
#include <tessera/power.h>

#include "led_indication.h"
#include "led_pattern.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(led, CONFIG_TESSERA_LED_LOG_LEVEL);

/**
 * Start order of the LED module: a domain service, after the services whose channels it observes,
 * before the USB transport.
 */
#define LED_MODULE_ORDER 260

/** Notification priority of the module listener on each channel. */
#define LED_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define LED_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Devicetree node of LED-2. */
#define LED_MODULE_NODE DT_NODELABEL(sys_led)

static int led_module_init(void);

/** The LED module: not essential. */
MODULE_RUNTIME_DEFINE(led, LED_MODULE_ORDER, CONFIG_TESSERA_LED_QUEUE_PRIORITY,
		      CONFIG_TESSERA_LED_QUEUE_STACK_SIZE, false, led_module_init,
		      CONFIG_TESSERA_LED_JOB_TIME_LIMIT_MS);

/** GPIO of LED-2. */
static const struct gpio_dt_spec led_module_gpio = GPIO_DT_SPEC_GET(LED_MODULE_NODE, gpios);

/** Facts of the system state and pattern shown, changed on the module queue only. */
static struct led_indication led_module_indication;

/** Last published state, changed on the module queue only. */
static struct led_state_message led_module_state = {.healthy = true, .quiesced = false};

/** Level of LED-2 written last on the GPIO. */
static bool led_module_on;

/** Pattern shown, for the log. */
static struct led_pattern led_module_pattern;

/** Next deadline of the indication. */
static struct module_runtime_delayable_work led_module_deadline_work;

/** @brief Publish the state on led_state_channel. */
static void led_module_publish(void)
{
	int result =
		zbus_chan_pub(&led_state_channel, &led_module_state, LED_MODULE_CHANNEL_TIMEOUT);

	if (result != 0) {
		LOG_ERR("LED state lost (%d)", result);
	}
}

/**
 * @brief Publish the state if it changed.
 *
 * @param healthy The service drives LED-2.
 * @param quiesced The service is quiesced.
 */
static void led_module_set_state(bool healthy, bool quiesced)
{
	if ((healthy == led_module_state.healthy) && (quiesced == led_module_state.quiesced)) {
		return;
	}

	led_module_state.healthy = healthy;
	led_module_state.quiesced = quiesced;
	led_module_publish();
}

/**
 * @brief Write the level of LED-2 if it changed.
 *
 * @param on LED-2 is on.
 *
 * @retval true The GPIO has the level.
 * @retval false The level cannot be written.
 */
static bool led_module_set_level(bool on)
{
	int result;

	if (on == led_module_on) {
		return true;
	}

	result = gpio_pin_set_dt(&led_module_gpio, on ? 1 : 0);
	if (result < 0) {
		if (led_module_state.healthy) {
			LOG_ERR("LED-2 not set (%d)", result);
		}
		return false;
	}

	led_module_on = on;

	return true;
}

/**
 * @brief Schedule the deadline work item at an absolute uptime, or cancel it.
 *
 * @param deadline_ms Uptime of the next deadline, LED_INDICATION_NO_DEADLINE for none.
 */
static void led_module_schedule(int64_t deadline_ms)
{
	int result;

	if (deadline_ms == LED_INDICATION_NO_DEADLINE) {
		(void)module_runtime_delayable_work_cancel(&led_module_deadline_work);
		return;
	}

	result = module_runtime_delayable_work_reschedule(&led_module_deadline_work,
							  K_TIMEOUT_ABS_MS(deadline_ms));
	if (result < 0) {
		LOG_ERR("Cannot schedule the next step (%d)", result);
	}
}

/**
 * @brief Apply a result of the indication: the level, the next deadline and the state.
 *
 * @param output Result of the indication.
 */
static void led_module_apply(const struct led_indication_output *output)
{
	const bool level_set = led_module_set_level(output->on);

	if (!led_pattern_equal(output->pattern, led_module_pattern)) {
		led_module_pattern = output->pattern;
		LOG_DBG("Pattern %s, error code %u", led_pattern_name(output->pattern.identifier),
			(unsigned int)output->pattern.error_code);
	}

	led_module_schedule(output->next_deadline_ms);
	led_module_set_state(led_module_state.healthy && level_set, output->quiesced);
}

/**
 * @brief Deadline work: the next step of the pattern, or the end of a one-shot.
 *
 * @param work Deadline work (unused: there is one).
 */
static void led_module_on_deadline(struct module_runtime_delayable_work *work)
{
	struct led_indication_output output;

	ARG_UNUSED(work);

	led_indication_advance(&led_module_indication, k_uptime_get(), &output);
	led_module_apply(&output);
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void led_module_on_message(const struct zbus_channel *channel, const void *message)
{
	struct led_indication_output output;
	const int64_t now_ms = k_uptime_get();

	if (channel == &application_state_channel) {
		led_indication_on_application_state(&led_module_indication, now_ms, message,
						    &output);
	} else if (channel == &application_event_channel) {
		led_indication_on_application_event(&led_module_indication, now_ms, message,
						    &output);
	} else if (channel == &input_service_event_channel) {
		led_indication_on_input_event(&led_module_indication, now_ms, message, &output);
	} else if (channel == &power_state_channel) {
		led_indication_on_power_state(&led_module_indication, now_ms, message, &output);
	} else if (channel == &crypto_state_channel) {
		led_indication_on_crypto_state(&led_module_indication, now_ms, message, &output);
	} else if (channel == &ble_transport_state_channel) {
		led_indication_on_ble_state(&led_module_indication, now_ms, message, &output);
	} else if (channel == &nfc_event_channel) {
		led_indication_on_nfc_event(&led_module_indication, now_ms, message, &output);
	} else {
		LOG_WRN("Message of an unexpected channel");
		return;
	}

	led_module_apply(&output);
}

/** Listener of the state and event channels, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(led, led_listener, led_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(application_event_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(input_service_event_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(power_state_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(crypto_state_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(ble_transport_state_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(nfc_event_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Read the state channels into the indication. A channel that cannot be read keeps its
 * initial fact: a later message brings it.
 *
 * @param now_ms Uptime of the reads.
 * @param[out] output Result of the last read.
 */
static void led_module_read_states(int64_t now_ms, struct led_indication_output *output)
{
	struct application_state_message application_state;
	struct power_state_message power_state;
	struct crypto_state_message crypto_state;
	struct ble_transport_state_message ble_state;

	led_indication_advance(&led_module_indication, now_ms, output);

	if (zbus_chan_read(&application_state_channel, &application_state,
			   LED_MODULE_CHANNEL_TIMEOUT) == 0) {
		led_indication_on_application_state(&led_module_indication, now_ms,
						    &application_state, output);
	}

	if (zbus_chan_read(&power_state_channel, &power_state, LED_MODULE_CHANNEL_TIMEOUT) == 0) {
		led_indication_on_power_state(&led_module_indication, now_ms, &power_state, output);
	}

	if (zbus_chan_read(&crypto_state_channel, &crypto_state, LED_MODULE_CHANNEL_TIMEOUT) == 0) {
		led_indication_on_crypto_state(&led_module_indication, now_ms, &crypto_state,
					       output);
	}

	if (zbus_chan_read(&ble_transport_state_channel, &ble_state, LED_MODULE_CHANNEL_TIMEOUT) ==
	    0) {
		led_indication_on_ble_state(&led_module_indication, now_ms, &ble_state, output);
	}
}

/**
 * @brief Init of the LED module: LED-2 off on its GPIO, the facts of the state channels, and the
 * state of the service.
 *
 * @retval 0       Success.
 * @retval -ENODEV The GPIO of LED-2 is not ready.
 * @retval -errno  The GPIO of LED-2 cannot be configured.
 */
static int led_module_init(void)
{
	struct led_indication_output output;
	int result;

	module_runtime_delayable_work_init(&led_module_deadline_work, MODULE_RUNTIME_GET(led),
					   led_module_on_deadline);
	led_indication_init(&led_module_indication);
	led_module_pattern = led_pattern_make(LED_PATTERN_OFF);

	if (!gpio_is_ready_dt(&led_module_gpio)) {
		LOG_ERR("LED-2 GPIO not ready");
		return -ENODEV;
	}

	result = gpio_pin_configure_dt(&led_module_gpio, GPIO_OUTPUT_INACTIVE);
	if (result < 0) {
		LOG_ERR("LED-2 GPIO not configured (%d)", result);
		return result;
	}

	led_module_on = false;
	led_module_read_states(k_uptime_get(), &output);
	led_module_apply(&output);

	/* Published even if it matches the initial value of the channel. */
	led_module_publish();

	return 0;
}
