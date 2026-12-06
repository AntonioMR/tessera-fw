/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief BQ25170 battery charger driver: its status outputs on the charger API of Zephyr.
 *
 * The BQ25170 has no digital interface. The driver reads its open-drain outputs STAT and PG and
 * maps their levels at the time of the call to two charger properties:
 *
 * | PG           | STAT         | CHARGER_PROP_ONLINE | CHARGER_PROP_STATUS |
 * |--------------|--------------|---------------------|---------------------|
 * | not asserted | any          | OFFLINE             | DISCHARGING         |
 * | asserted     | asserted     | FIXED               | CHARGING            |
 * | asserted     | not asserted | FIXED               | FULL                |
 *
 * Without a good input supply the charger is off and STAT means nothing. A fault makes STAT
 * blink at 1 Hz, so one reading reports CHARGING or FULL: telling a fault apart needs readings
 * over time, which is left to the caller. The charge current and voltage are set by resistors
 * and the charge cannot be disabled, so no property can be set.
 */

/** Devicetree compatible of the BQ25170. */
#define DT_DRV_COMPAT ti_bq25170

#include <errno.h>
#include <stdbool.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/charger.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(bq25170, CONFIG_TESSERA_BQ25170_LOG_LEVEL);

/** Constant configuration of one charger, from the devicetree. */
struct bq25170_configuration {
	/** STAT output: asserted while a charge is in progress. */
	struct gpio_dt_spec status;
	/** PG output: asserted while the input supply is good. */
	struct gpio_dt_spec power_good;
};

/**
 * @brief Read whether a status output is asserted.
 *
 * @param output Status output.
 * @param asserted Set to true if the output is asserted.
 *
 * @retval 0 on success.
 * @retval -errno if the GPIO cannot be read.
 */
static int bq25170_read_output(const struct gpio_dt_spec *output, bool *asserted)
{
	int level = gpio_pin_get_dt(output);

	if (level < 0) {
		return level;
	}

	*asserted = (level != 0);

	return 0;
}

/**
 * @brief Read the charge status from the two outputs.
 *
 * @param configuration Configuration of the charger.
 * @param status Set to DISCHARGING without a good input supply, else to CHARGING or FULL.
 *
 * @retval 0 on success.
 * @retval -errno if a GPIO cannot be read.
 */
static int bq25170_read_status(const struct bq25170_configuration *configuration,
			       enum charger_status *status)
{
	bool power_good;
	bool charging;
	int result;

	result = bq25170_read_output(&configuration->power_good, &power_good);
	if (result < 0) {
		return result;
	}

	if (!power_good) {
		*status = CHARGER_STATUS_DISCHARGING;
		return 0;
	}

	result = bq25170_read_output(&configuration->status, &charging);
	if (result < 0) {
		return result;
	}

	*status = charging ? CHARGER_STATUS_CHARGING : CHARGER_STATUS_FULL;

	return 0;
}

/**
 * @brief Get a charger property: implementation of charger_get_prop().
 *
 * @param dev Charger device.
 * @param property Property to read: CHARGER_PROP_ONLINE or CHARGER_PROP_STATUS.
 * @param value Set to the value of the property.
 *
 * @retval 0 on success.
 * @retval -ENOTSUP for any other property.
 * @retval -errno if a GPIO cannot be read.
 */
static int bq25170_get_property(const struct device *dev, const charger_prop_t property,
				union charger_propval *value)
{
	const struct bq25170_configuration *configuration = dev->config;
	bool power_good;
	int result;

	switch (property) {
	case CHARGER_PROP_ONLINE:
		result = bq25170_read_output(&configuration->power_good, &power_good);
		if (result < 0) {
			return result;
		}

		value->online = power_good ? CHARGER_ONLINE_FIXED : CHARGER_ONLINE_OFFLINE;
		return 0;

	case CHARGER_PROP_STATUS:
		return bq25170_read_status(configuration, &value->status);

	default:
		return -ENOTSUP;
	}
}

/**
 * @brief Set a charger property: implementation of charger_set_prop(). No property can be set.
 *
 * @param dev Charger device (unused).
 * @param property Property to set (unused).
 * @param value Value of the property (unused).
 *
 * @retval -ENOTSUP always.
 */
static int bq25170_set_property(const struct device *dev, const charger_prop_t property,
				const union charger_propval *value)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(property);
	ARG_UNUSED(value);

	return -ENOTSUP;
}

/**
 * @brief Enable or disable the charge: implementation of charger_charge_enable(). The BQ25170
 * has no enable input, so the charge cannot be controlled.
 *
 * @param dev Charger device (unused).
 * @param enable Requested charge state (unused).
 *
 * @retval -ENOTSUP always.
 */
static int bq25170_charge_enable(const struct device *dev, const bool enable)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(enable);

	return -ENOTSUP;
}

/**
 * @brief Configure a status output as an input. The board has external pull-ups, so the pin
 * gets no internal pull unless its devicetree flags ask for one.
 *
 * @param output Status output.
 * @param name Name of the output, for the log.
 *
 * @retval 0 on success.
 * @retval -ENODEV if the GPIO controller is not ready.
 * @retval -errno if the pin cannot be configured.
 */
static int bq25170_init_output(const struct gpio_dt_spec *output, const char *name)
{
	int result;

	if (!gpio_is_ready_dt(output)) {
		LOG_ERR("%s GPIO not ready", name);
		return -ENODEV;
	}

	result = gpio_pin_configure_dt(output, GPIO_INPUT);
	if (result < 0) {
		LOG_ERR("%s GPIO configuration failed: %d", name, result);
	}

	return result;
}

/**
 * @brief Initialise one charger: configure its two status outputs as inputs.
 *
 * @param dev Charger device.
 *
 * @retval 0 on success.
 * @retval -errno if an output cannot be configured.
 */
static int bq25170_init(const struct device *dev)
{
	const struct bq25170_configuration *configuration = dev->config;
	int result;

	result = bq25170_init_output(&configuration->status, "STAT");
	if (result < 0) {
		return result;
	}

	return bq25170_init_output(&configuration->power_good, "PG");
}

/** Driver API of the BQ25170. */
static DEVICE_API(charger, bq25170_api) = {
	.get_property = bq25170_get_property,
	.set_property = bq25170_set_property,
	.charge_enable = bq25170_charge_enable,
};

/**
 * @brief Define the device of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define BQ25170_DEFINE(inst)                                                                       \
	static const struct bq25170_configuration bq25170_configuration_##inst = {                 \
		.status = GPIO_DT_SPEC_INST_GET(inst, stat_gpios),                                 \
		.power_good = GPIO_DT_SPEC_INST_GET(inst, pg_gpios),                               \
	};                                                                                         \
                                                                                                   \
	DEVICE_DT_INST_DEFINE(inst, bq25170_init, NULL, NULL, &bq25170_configuration_##inst,       \
			      POST_KERNEL, CONFIG_CHARGER_INIT_PRIORITY, &bq25170_api);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(BQ25170_DEFINE)
