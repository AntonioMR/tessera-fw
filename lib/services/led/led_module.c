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
 * - Messages: the module listener passes each message of the observed channels, with the uptime
 *   at which it handles it, to the logic of each LED that uses its channel: the indication of
 *   LED-2 (led_indication.h) and, with CONFIG_TESSERA_LED_USB_SESSION, the USB session of LED-3
 *   (led_usb_session.h). The application and crypto states go to both. The module applies the
 *   last results of both: the level of each LED on its GPIO, the next deadline, and the state on
 *   led_state_channel.
 * - Timing: one delayable work item runs at the earlier deadline of the two LEDs, given as an
 *   absolute uptime, and advances both. A late step does not delay the steps after it: each step
 *   ends at the start of its pattern plus the durations of the steps before it. With nothing left
 *   to show no work item is scheduled, so the idle system has no wake-up for the LEDs.
 * - Start-up: the init function configures the GPIOs, the LEDs off, and reads the state channels
 *   (application, power, crypto, BLE and, for LED-3, USB transport and settings). The events of
 *   the other channels are not read: an event from before the start is not shown.
 * - State: the service is quiesced once both LEDs are. LED-3 turning on and off is logged, its
 *   pulses are not.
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
#include <tessera/settings_service.h>
#include <tessera/usb_transport.h>

#include "led_indication.h"
#include "led_pattern.h"
#include "led_usb_session.h"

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
#define LED_MODULE_STATUS_NODE DT_NODELABEL(sys_led)

/** Devicetree node of LED-3. */
#define LED_MODULE_USB_SESSION_NODE DT_NODELABEL(usb_led)

BUILD_ASSERT(LED_USB_SESSION_NO_DEADLINE == LED_INDICATION_NO_DEADLINE,
	     "The earlier deadline of the LEDs needs one value for no deadline");

/** An LED driven by the module. */
struct led_module_led {
	/** GPIO of the LED. */
	struct gpio_dt_spec gpio;
	/** Name of the LED, for the log. */
	const char *name;
	/** Level written last on the GPIO. */
	bool on;
};

static int led_module_init(void);

/** The LED module: not essential. */
MODULE_RUNTIME_DEFINE(led, LED_MODULE_ORDER, CONFIG_TESSERA_LED_QUEUE_PRIORITY,
		      CONFIG_TESSERA_LED_QUEUE_STACK_SIZE, false, led_module_init,
		      CONFIG_TESSERA_LED_JOB_TIME_LIMIT_MS);

/** LED-2 System Status. */
static struct led_module_led led_module_status_led = {
	.gpio = GPIO_DT_SPEC_GET(LED_MODULE_STATUS_NODE, gpios),
	.name = "LED-2",
};

/** Facts of the system state and pattern shown, changed on the module queue only. */
static struct led_indication led_module_indication;

/** Last result of the indication of LED-2. */
static struct led_indication_output led_module_status_output;

/** Pattern shown, for the log. */
static struct led_pattern led_module_pattern;

#ifdef CONFIG_TESSERA_LED_USB_SESSION
/** LED-3 USB Session. */
static struct led_module_led led_module_usb_session_led = {
	.gpio = GPIO_DT_SPEC_GET(LED_MODULE_USB_SESSION_NODE, gpios),
	.name = "LED-3",
};

/** Facts of the USB session and pulse of LED-3, changed on the module queue only. */
static struct led_usb_session led_module_usb_session;

/** Last result of LED-3. */
static struct led_usb_session_output led_module_usb_session_output;

/** LED-3 was lit at the last result, for the log. */
static bool led_module_usb_session_lit;
#endif /* CONFIG_TESSERA_LED_USB_SESSION */

/** Last published state, changed on the module queue only. */
static struct led_state_message led_module_state = {.healthy = true, .quiesced = false};

/** Next deadline of the LEDs. */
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
 * @param healthy The service drives its LEDs.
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
 * @brief Configure the GPIO of an LED, the LED off.
 *
 * @param led The LED.
 *
 * @retval 0       Success.
 * @retval -ENODEV The GPIO is not ready.
 * @retval -errno  The GPIO cannot be configured.
 */
static int led_module_configure(struct led_module_led *led)
{
	int result;

	if (!gpio_is_ready_dt(&led->gpio)) {
		LOG_ERR("%s GPIO not ready", led->name);
		return -ENODEV;
	}

	result = gpio_pin_configure_dt(&led->gpio, GPIO_OUTPUT_INACTIVE);
	if (result < 0) {
		LOG_ERR("%s GPIO not configured (%d)", led->name, result);
		return result;
	}

	led->on = false;

	return 0;
}

/**
 * @brief Write the level of an LED if it changed.
 *
 * @param led The LED.
 * @param on The LED is on.
 *
 * @retval true The GPIO has the level.
 * @retval false The level cannot be written.
 */
static bool led_module_set_level(struct led_module_led *led, bool on)
{
	int result;

	if (on == led->on) {
		return true;
	}

	result = gpio_pin_set_dt(&led->gpio, on ? 1 : 0);
	if (result < 0) {
		if (led_module_state.healthy) {
			LOG_ERR("%s not set (%d)", led->name, result);
		}
		return false;
	}

	led->on = on;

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
 * @brief Apply the last results of the LEDs: their levels, the earlier deadline and the state.
 */
static void led_module_apply(void)
{
	bool level_set = led_module_set_level(&led_module_status_led, led_module_status_output.on);
	int64_t deadline_ms = led_module_status_output.next_deadline_ms;
	bool quiesced = led_module_status_output.quiesced;

	if (!led_pattern_equal(led_module_status_output.pattern, led_module_pattern)) {
		led_module_pattern = led_module_status_output.pattern;
		LOG_DBG("Pattern %s, error code %u",
			led_pattern_name(led_module_pattern.identifier),
			(unsigned int)led_module_pattern.error_code);
	}

#ifdef CONFIG_TESSERA_LED_USB_SESSION
	if (!led_module_set_level(&led_module_usb_session_led, led_module_usb_session_output.on)) {
		level_set = false;
	}
	deadline_ms = MIN(deadline_ms, led_module_usb_session_output.next_deadline_ms);
	quiesced = quiesced && led_module_usb_session_output.quiesced;

	if (led_module_usb_session_output.lit != led_module_usb_session_lit) {
		led_module_usb_session_lit = led_module_usb_session_output.lit;
		if (led_module_usb_session_lit) {
			LOG_INF("LED-3 on");
		} else {
			LOG_INF("LED-3 off");
		}
	}
#endif /* CONFIG_TESSERA_LED_USB_SESSION */

	led_module_schedule(deadline_ms);
	led_module_set_state(led_module_state.healthy && level_set, quiesced);
}

/**
 * @brief Handle the deadlines of both LEDs due at a time.
 *
 * @param now_ms Current uptime.
 */
static void led_module_advance(int64_t now_ms)
{
	led_indication_advance(&led_module_indication, now_ms, &led_module_status_output);

#ifdef CONFIG_TESSERA_LED_USB_SESSION
	led_usb_session_advance(&led_module_usb_session, now_ms, &led_module_usb_session_output);
#endif
}

/**
 * @brief Deadline work: the next step of a pattern, the end of a one-shot or of a pulse.
 *
 * @param work Deadline work (unused: there is one).
 */
static void led_module_on_deadline(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);

	led_module_advance(k_uptime_get());
	led_module_apply();
}

/**
 * @brief Pass a message to the indication of LED-2, if it uses the channel of the message.
 *
 * @param channel Channel of the message.
 * @param message The message.
 * @param now_ms Uptime of the message.
 *
 * @retval true The indication uses the channel.
 * @retval false It does not.
 */
static bool led_module_status_on_message(const struct zbus_channel *channel, const void *message,
					 int64_t now_ms)
{
	struct led_indication *indication = &led_module_indication;
	struct led_indication_output *output = &led_module_status_output;

	if (channel == &application_state_channel) {
		led_indication_on_application_state(indication, now_ms, message, output);
	} else if (channel == &application_event_channel) {
		led_indication_on_application_event(indication, now_ms, message, output);
	} else if (channel == &input_service_event_channel) {
		led_indication_on_input_event(indication, now_ms, message, output);
	} else if (channel == &power_state_channel) {
		led_indication_on_power_state(indication, now_ms, message, output);
	} else if (channel == &crypto_state_channel) {
		led_indication_on_crypto_state(indication, now_ms, message, output);
	} else if (channel == &ble_transport_state_channel) {
		led_indication_on_ble_state(indication, now_ms, message, output);
	} else if (channel == &nfc_event_channel) {
		led_indication_on_nfc_event(indication, now_ms, message, output);
	} else {
		return false;
	}

	return true;
}

#ifdef CONFIG_TESSERA_LED_USB_SESSION
/**
 * @brief Pass a message to LED-3, if it uses the channel of the message. Every event of the USB
 * transport is a command of the host.
 *
 * @param channel Channel of the message.
 * @param message The message.
 * @param now_ms Uptime of the message.
 *
 * @retval true LED-3 uses the channel.
 * @retval false It does not.
 */
static bool led_module_usb_session_on_message(const struct zbus_channel *channel,
					      const void *message, int64_t now_ms)
{
	struct led_usb_session *usb_session = &led_module_usb_session;
	struct led_usb_session_output *output = &led_module_usb_session_output;

	if (channel == &usb_transport_state_channel) {
		led_usb_session_on_usb_state(usb_session, now_ms, message, output);
	} else if (channel == &usb_transport_event_channel) {
		led_usb_session_on_transfer(usb_session, now_ms, output);
	} else if (channel == &settings_state_channel) {
		led_usb_session_on_settings_state(usb_session, now_ms, message, output);
	} else if (channel == &application_state_channel) {
		led_usb_session_on_application_state(usb_session, now_ms, message, output);
	} else if (channel == &crypto_state_channel) {
		led_usb_session_on_crypto_state(usb_session, now_ms, message, output);
	} else {
		return false;
	}

	return true;
}
#endif /* CONFIG_TESSERA_LED_USB_SESSION */

/**
 * @brief Pass a message to the logic of each LED that uses the channel of the message.
 *
 * @param channel Channel of the message.
 * @param message The message.
 * @param now_ms Uptime of the message.
 *
 * @retval true An LED uses the channel.
 * @retval false No LED uses it.
 */
static bool led_module_dispatch(const struct zbus_channel *channel, const void *message,
				int64_t now_ms)
{
	bool used = led_module_status_on_message(channel, message, now_ms);

#ifdef CONFIG_TESSERA_LED_USB_SESSION
	used = led_module_usb_session_on_message(channel, message, now_ms) || used;
#endif

	return used;
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void led_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (!led_module_dispatch(channel, message, k_uptime_get())) {
		LOG_WRN("Message of an unexpected channel");
		return;
	}

	led_module_apply();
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

#ifdef CONFIG_TESSERA_LED_USB_SESSION
ZBUS_CHAN_ADD_OBS(usb_transport_state_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(usb_transport_event_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(settings_state_channel, led_listener, LED_MODULE_OBSERVER_PRIORITY);
#endif

/**
 * @brief Read a state channel and pass its message to the LEDs. A channel that cannot be read
 * keeps its initial fact: a later message brings it.
 *
 * @param channel State channel.
 * @param[out] message Buffer of the message of the channel.
 * @param now_ms Uptime of the read.
 */
static void led_module_read_state(const struct zbus_channel *channel, void *message, int64_t now_ms)
{
	if (zbus_chan_read(channel, message, LED_MODULE_CHANNEL_TIMEOUT) == 0) {
		(void)led_module_dispatch(channel, message, now_ms);
	}
}

/**
 * @brief Read the state channels into the logic of the LEDs.
 *
 * @param now_ms Uptime of the reads.
 */
static void led_module_read_states(int64_t now_ms)
{
	struct application_state_message application_state;
	struct power_state_message power_state;
	struct crypto_state_message crypto_state;
	struct ble_transport_state_message ble_state;
#ifdef CONFIG_TESSERA_LED_USB_SESSION
	struct usb_transport_state_message usb_state;
	struct settings_state_message settings_state;
#endif

	led_module_read_state(&application_state_channel, &application_state, now_ms);
	led_module_read_state(&power_state_channel, &power_state, now_ms);
	led_module_read_state(&crypto_state_channel, &crypto_state, now_ms);
	led_module_read_state(&ble_transport_state_channel, &ble_state, now_ms);

#ifdef CONFIG_TESSERA_LED_USB_SESSION
	led_module_read_state(&usb_transport_state_channel, &usb_state, now_ms);
	led_module_read_state(&settings_state_channel, &settings_state, now_ms);
#endif
}

/**
 * @brief Init of the LED module: the LEDs off on their GPIOs, the facts of the state channels,
 * and the state of the service.
 *
 * @retval 0       Success.
 * @retval -ENODEV The GPIO of an LED is not ready.
 * @retval -errno  The GPIO of an LED cannot be configured.
 */
static int led_module_init(void)
{
	int64_t now_ms;
	int result;

	module_runtime_delayable_work_init(&led_module_deadline_work, MODULE_RUNTIME_GET(led),
					   led_module_on_deadline);
	led_indication_init(&led_module_indication);
	led_module_pattern = led_pattern_make(LED_PATTERN_OFF);

	result = led_module_configure(&led_module_status_led);
	if (result != 0) {
		return result;
	}

#ifdef CONFIG_TESSERA_LED_USB_SESSION
	led_usb_session_init(&led_module_usb_session);
	led_module_usb_session_lit = false;

	result = led_module_configure(&led_module_usb_session_led);
	if (result != 0) {
		return result;
	}
#endif

	now_ms = k_uptime_get();
	led_module_advance(now_ms);
	led_module_read_states(now_ms);
	led_module_apply();

	/* Published even if it matches the initial value of the channel. */
	led_module_publish();

	return 0;
}
