/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup power
 * @brief Power service: module.
 *
 * See <tessera/power.h>.
 *
 * - VBUS: the USB transport calls power_report_vbus() on each VBUS event of the USB device stack.
 *   The call only publishes the report on power_vbus_report_channel, a channel of this module
 *   alone: the module listener handles it on the module queue.
 * - Start-up: the module init takes the power source from the charger, read at once (a good
 *   input supply is USB), and publishes it before the application reads it at the end of the
 *   start of the modules. The first VBUS report comes later, after the start of the USB
 *   transport. Without a charger the power source starts as the battery, or as USB in the
 *   native_sim test images built with CONFIG_TESSERA_POWER_SOURCE_USB_AT_START.
 * - Charger: while VBUS is present a delayable work item reads the charger outputs every
 *   CONFIG_TESSERA_POWER_CHARGER_SAMPLE_PERIOD_MS and passes them to the charge state decoder.
 *   Without VBUS nothing is sampled and no interrupt is armed.
 */

#include <errno.h>
#include <stdbool.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/charger.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/module_runtime.h>
#include <tessera/power.h>

#include "power_charger_decoder.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(power, CONFIG_TESSERA_POWER_LOG_LEVEL);

/** Start order of the power module: a platform service, before the services that use it. */
#define POWER_MODULE_ORDER 100

/** Notification priority of the module listener on each channel. */
#define POWER_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define POWER_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Devicetree node of the charger, on the boards that have one. */
#define POWER_MODULE_CHARGER_NODE DT_NODELABEL(charger)

/** The charger is used: its devicetree node is enabled and the charger drivers are built. */
#define POWER_MODULE_HAS_CHARGER                                                                   \
	(IS_ENABLED(CONFIG_CHARGER) && DT_NODE_HAS_STATUS_OKAY(POWER_MODULE_CHARGER_NODE))

/** VBUS report. Message of power_vbus_report_channel. */
struct power_vbus_report_message {
	/** VBUS is present. */
	bool present;
};

static int power_module_init(void);

/** The power module: not essential. */
MODULE_RUNTIME_DEFINE(power, POWER_MODULE_ORDER, CONFIG_TESSERA_POWER_QUEUE_PRIORITY,
		      CONFIG_TESSERA_POWER_QUEUE_STACK_SIZE, false, power_module_init,
		      CONFIG_TESSERA_POWER_JOB_TIME_LIMIT_MS);

BUILD_ASSERT(sizeof(struct power_vbus_report_message) <=
		     CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE,
	     "power_vbus_report_message larger than a zbus message buffer");

/**
 * VBUS reports: published by power_report_vbus(), observed by the module listener only, so not
 * declared in a header. Nothing reads the initial value.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
ZBUS_CHAN_DEFINE(power_vbus_report_channel, struct power_vbus_report_message, NULL, NULL,
		 ZBUS_OBSERVERS_EMPTY, ZBUS_MSG_INIT(.present = false));

#if POWER_MODULE_HAS_CHARGER
/** The charger. */
static const struct device *const power_module_charger = DEVICE_DT_GET(POWER_MODULE_CHARGER_NODE);
#else
/** No charger. */
static const struct device *const power_module_charger;
#endif

/** Names of the charge states, for the log. */
static const char *const power_module_charge_names[] = {
	[POWER_CHARGE_STATE_NONE] = "none",
	[POWER_CHARGE_STATE_CHARGING] = "charging",
	[POWER_CHARGE_STATE_COMPLETE] = "complete",
	[POWER_CHARGE_STATE_FAULT] = "fault",
};

BUILD_ASSERT(ARRAY_SIZE(power_module_charge_names) == (POWER_CHARGE_STATE_FAULT + 1),
	     "a charge state has no name");

/** Last published state, changed on the module queue only. */
static struct power_state_message power_module_state;

/** VBUS is present, as last reported (or as read from the charger at the start). */
static bool power_module_vbus_present;

/** Charge state decoder of the charger outputs. */
static struct power_charger_decoder power_module_decoder;

/** Next sample of the charger outputs, while VBUS is present. */
static struct module_runtime_delayable_work power_module_sample_work;

/**
 * @brief Name of a power source, for the log.
 *
 * @param source Power source.
 *
 * @return Name.
 */
static const char *power_module_source_name(enum power_source source)
{
	return (source == POWER_SOURCE_USB) ? "USB" : "battery";
}

/**
 * @brief Name of a charge state, for the log.
 *
 * @param charge Charge state.
 *
 * @return Name.
 */
static const char *power_module_charge_name(enum power_charge_state charge)
{
	return power_module_charge_names[charge];
}

/** @brief Publish the state on power_state_channel. */
static void power_module_publish(void)
{
	int result = zbus_chan_pub(&power_state_channel, &power_module_state,
				   POWER_MODULE_CHANNEL_TIMEOUT);

	if (result != 0) {
		LOG_ERR("Power state lost (%d)", result);
	}
}

/**
 * @brief Publish the state if it changed, and log each change.
 *
 * @param source Power source.
 * @param charge Charge state.
 */
static void power_module_set_state(enum power_source source, enum power_charge_state charge)
{
	if ((source == power_module_state.source) && (charge == power_module_state.charge)) {
		return;
	}

	if (source != power_module_state.source) {
		LOG_INF("Power source: %s", power_module_source_name(source));
	}

	if (charge != power_module_state.charge) {
		LOG_INF("Charge: %s", power_module_charge_name(charge));
	}

	power_module_state.source = source;
	power_module_state.charge = charge;
	power_module_publish();
}

/**
 * @brief Read the charge status of the charger. The charger reports DISCHARGING without a good
 * input supply: the system then runs on the battery.
 *
 * @param power_good Set to true if the charger has a good input supply.
 * @param charging Set to true if the charger reports a charge in progress.
 *
 * @retval 0 on success.
 * @retval -ENODEV without a charger.
 * @retval -errno from the charger driver.
 */
static int power_module_read_charger(bool *power_good, bool *charging)
{
	union charger_propval value;
	int result;

	if (power_module_charger == NULL) {
		return -ENODEV;
	}

	result = charger_get_prop(power_module_charger, CHARGER_PROP_STATUS, &value);
	if (result < 0) {
		return result;
	}

	*power_good = (value.status == CHARGER_STATUS_CHARGING) ||
		      (value.status == CHARGER_STATUS_NOT_CHARGING) ||
		      (value.status == CHARGER_STATUS_FULL);
	*charging = (value.status == CHARGER_STATUS_CHARGING);

	return 0;
}

/**
 * @brief Sample the charger outputs, publish the charge state, and schedule the next sample.
 * Runs while VBUS is present, on a board with a charger.
 */
static void power_module_sample_charger(void)
{
	bool power_good = false;
	bool charging = false;
	enum power_charge_state charge;
	int result;

	result = power_module_read_charger(&power_good, &charging);
	if (result < 0) {
		LOG_WRN("Charger not read (%d)", result);
	} else {
		charge = power_charger_decoder_sample(&power_module_decoder, k_uptime_get(),
						      power_good, charging);
		power_module_set_state(power_module_state.source, charge);
	}

	result = module_runtime_delayable_work_reschedule(
		&power_module_sample_work, K_MSEC(CONFIG_TESSERA_POWER_CHARGER_SAMPLE_PERIOD_MS));
	if (result < 0) {
		LOG_ERR("Cannot schedule the charger sample (%d)", result);
	}
}

/**
 * @brief Sample work: the next sample of the charger outputs.
 *
 * @param work Sample work (unused: there is one).
 */
static void power_module_on_sample(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);

	power_module_sample_charger();
}

/**
 * @brief Apply a change of VBUS: publish the power source and start or stop the sampling of the
 * charger.
 *
 * @param present VBUS is present.
 */
static void power_module_set_vbus(bool present)
{
	power_module_vbus_present = present;
	power_charger_decoder_reset(&power_module_decoder);

	if (present) {
		power_module_set_state(POWER_SOURCE_USB, POWER_CHARGE_STATE_NONE);
		if (power_module_charger != NULL) {
			power_module_sample_charger();
		}
	} else {
		(void)module_runtime_delayable_work_cancel(&power_module_sample_work);
		power_module_set_state(POWER_SOURCE_BATTERY, POWER_CHARGE_STATE_NONE);
	}
}

/**
 * @brief Handle a VBUS report. A repeated report changes nothing.
 *
 * @param report VBUS report.
 */
static void power_module_on_vbus_report(const struct power_vbus_report_message *report)
{
	if (report->present == power_module_vbus_present) {
		return;
	}

	power_module_set_vbus(report->present);
}

/**
 * @brief Listener of the observed channel: power_vbus_report_channel only.
 *
 * @param channel Channel of the message (unused: there is one).
 * @param message Copy of the message.
 */
static void power_module_on_message(const struct zbus_channel *channel, const void *message)
{
	ARG_UNUSED(channel);

	power_module_on_vbus_report(message);
}

/** Listener of the VBUS reports, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(power, power_listener, power_module_on_message);

ZBUS_CHAN_ADD_OBS(power_vbus_report_channel, power_listener, POWER_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Report a change of VBUS to the power service.
 *
 * Called by the owner of the USB device stack on each VBUS event of the controller. The report
 * is queued for the service, which publishes the new power source. A repeated report changes
 * nothing.
 *
 * @param present True when VBUS arrived, false when it went.
 *
 * @retval 0 The report is queued.
 * @retval -errno The report is lost: no zbus message buffer in time.
 */
int power_report_vbus(bool present)
{
	const struct power_vbus_report_message report = {.present = present};

	return zbus_chan_pub(&power_vbus_report_channel, &report, POWER_MODULE_CHANNEL_TIMEOUT);
}

/**
 * @brief Power source at the start: USB in the native_sim test images that ask for it, else USB
 * if the charger has a good input supply, else the battery (also without a charger, or if it
 * cannot be read: a VBUS report corrects it).
 *
 * @return Power source.
 */
static enum power_source power_module_source_at_start(void)
{
	bool power_good = false;
	bool charging = false;

	if (IS_ENABLED(CONFIG_TESSERA_POWER_SOURCE_USB_AT_START)) {
		return POWER_SOURCE_USB;
	}

	if (power_module_read_charger(&power_good, &charging) < 0) {
		return POWER_SOURCE_BATTERY;
	}

	return power_good ? POWER_SOURCE_USB : POWER_SOURCE_BATTERY;
}

/**
 * @brief Init of the power module: publish the power source at the start, and start the sampling
 * of the charger if it is USB.
 *
 * @retval 0       Success.
 * @retval -ENODEV The charger is not ready.
 */
static int power_module_init(void)
{
	power_charger_decoder_init(&power_module_decoder, CONFIG_TESSERA_POWER_CHARGER_SETTLE_MS);
	module_runtime_delayable_work_init(&power_module_sample_work, MODULE_RUNTIME_GET(power),
					   power_module_on_sample);

	if ((power_module_charger != NULL) && !device_is_ready(power_module_charger)) {
		LOG_ERR("Charger not ready");
		return -ENODEV;
	}

	power_module_state.source = power_module_source_at_start();
	power_module_state.charge = POWER_CHARGE_STATE_NONE;
	power_module_vbus_present = (power_module_state.source == POWER_SOURCE_USB);

	/* Published even if it matches the initial value of the channel. */
	LOG_INF("Power source: %s", power_module_source_name(power_module_state.source));
	power_module_publish();

	if (power_module_vbus_present && (power_module_charger != NULL)) {
		power_module_sample_charger();
	}

	return 0;
}
