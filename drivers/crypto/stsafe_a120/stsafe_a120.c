/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 driver: power and reset sequencing of the switched supply, and frame transfers
 * (see "stsafe_a120_bus.h").
 *
 * The supply is the power domain of the device. Device runtime power management powers the
 * domain before it resumes the device, and suspends the device before it removes the power of
 * the domain. The power domain waits for the end of the previous discharge (off-on-delay-us)
 * and for the supply rise (startup-delay-us) before the device is resumed.
 *
 * Power sequence (DS14609, section 7.2):
 * - Initialisation drives RESET low, before the supply can be switched on. RESET stays low while
 *   the supply rises.
 * - Resume releases RESET and waits for tI2C_READY, maximum value: the device does not acknowledge
 *   its address before. The device is then active.
 * - Suspend drives RESET low, then the domain removes the supply. RESET stays low while the
 *   supply falls and while it is off, so the RESET line never powers the device.
 *
 * Without device runtime power management the domain and the device are powered at
 * initialisation and stay powered.
 */

#define DT_DRV_COMPAT st_stsafe_a120

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/pm/device.h>
#include <zephyr/sys/util.h>

#include "stsafe_a120_bus.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(stsafe_a120, CONFIG_TESSERA_STSAFE_A120_LOG_LEVEL);

/* Delay from the release of RESET to the first accepted I2C command: tI2C_READY, maximum. */
#define STSAFE_A120_I2C_READY_TIME_MS 20U

/* A pin group of a pin control state has the pull-up bias. */
#define STSAFE_A120_GROUP_HAS_PULL_UP(group) DT_PROP_OR(group, bias_pull_up, 0)

/* A pin of the pin control state state_index of an I2C bus has the pull-up bias. */
#define STSAFE_A120_BUS_STATE_HAS_PULL_UP(bus, state_index)                                        \
	COND_CODE_1(DT_PINCTRL_HAS_IDX(bus, state_index),                                          \
		    ((DT_FOREACH_CHILD_SEP(DT_PINCTRL_BY_IDX(bus, state_index, 0),                 \
					   STSAFE_A120_GROUP_HAS_PULL_UP, (||)))),                 \
		    (0))

/** Constant configuration of one device, from the devicetree. */
struct stsafe_a120_configuration {
	/** I2C bus and device address. */
	struct i2c_dt_spec i2c;
	/** Active-low RESET line. */
	struct gpio_dt_spec reset;
};

/**
 * @brief Check whether the device takes frame transfers.
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval true  The device is active: powered, out of reset and past tI2C_READY.
 * @retval false The device is suspended or off.
 */
static bool stsafe_a120_is_active(const struct device *dev)
{
	enum pm_device_state state = PM_DEVICE_STATE_OFF;

	(void)pm_device_state_get(dev, &state);

	return state == PM_DEVICE_STATE_ACTIVE;
}

int stsafe_a120_send(const struct device *dev, const uint8_t *frame, size_t length)
{
	const struct stsafe_a120_configuration *configuration = dev->config;

	if (!stsafe_a120_is_active(dev)) {
		return -EPERM;
	}

	return i2c_write_dt(&configuration->i2c, frame, length);
}

int stsafe_a120_receive(const struct device *dev, uint8_t *buffer, size_t length)
{
	const struct stsafe_a120_configuration *configuration = dev->config;

	if (!stsafe_a120_is_active(dev)) {
		return -EPERM;
	}

	return i2c_read_dt(&configuration->i2c, buffer, length);
}

/**
 * @brief Power management action.
 *
 * TURN_ON and TURN_OFF come from the power domain, when it has switched the supply on or is
 * about to switch it off. RESET is already low then: driven at initialisation and on suspend.
 * RESUME releases RESET and waits for tI2C_READY. SUSPEND drives RESET low.
 *
 * @param dev STSAFE-A120 device.
 * @param action Power management action.
 *
 * @retval 0        Success.
 * @retval -ENOTSUP Unsupported action.
 * @retval <0       Error from the GPIO driver.
 */
static int stsafe_a120_pm_action(const struct device *dev, enum pm_device_action action)
{
	const struct stsafe_a120_configuration *configuration = dev->config;
	int result;

	switch (action) {
	case PM_DEVICE_ACTION_TURN_ON:
	case PM_DEVICE_ACTION_TURN_OFF:
		return 0;
	case PM_DEVICE_ACTION_RESUME:
		result = gpio_pin_set_dt(&configuration->reset, 0);
		if (result < 0) {
			LOG_ERR("Cannot release RESET (%d)", result);
			return result;
		}
		k_sleep(K_MSEC(STSAFE_A120_I2C_READY_TIME_MS));
		return 0;
	case PM_DEVICE_ACTION_SUSPEND:
		result = gpio_pin_set_dt(&configuration->reset, 1);
		if (result < 0) {
			LOG_ERR("Cannot drive RESET low (%d)", result);
		}
		return result;
	default:
		return -ENOTSUP;
	}
}

/**
 * @brief Initialise the device.
 *
 * Drives RESET low before the supply can be switched on. Does no I2C transfer.
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval 0       Success.
 * @retval -ENODEV The I2C bus or the RESET GPIO controller is not ready.
 * @retval <0      Error from the GPIO driver or from power management.
 */
static int stsafe_a120_init(const struct device *dev)
{
	const struct stsafe_a120_configuration *configuration = dev->config;
	int result;

	if (!i2c_is_ready_dt(&configuration->i2c)) {
		LOG_ERR("I2C bus not ready");
		return -ENODEV;
	}

	if (!gpio_is_ready_dt(&configuration->reset)) {
		LOG_ERR("RESET GPIO not ready");
		return -ENODEV;
	}

	result = gpio_pin_configure_dt(&configuration->reset, GPIO_OUTPUT_ACTIVE);
	if (result < 0) {
		return result;
	}

	return pm_device_driver_init(dev, stsafe_a120_pm_action);
}

#define STSAFE_A120_DEFINE(inst)                                                                   \
	BUILD_ASSERT(!STSAFE_A120_BUS_STATE_HAS_PULL_UP(DT_INST_BUS(inst), 0) &&                   \
			     !STSAFE_A120_BUS_STATE_HAS_PULL_UP(DT_INST_BUS(inst), 1),             \
		     "st,stsafe-a120: the I2C pins must have no internal pull-up, which would "    \
		     "power the device while its supply is off");                                  \
                                                                                                   \
	static const struct stsafe_a120_configuration stsafe_a120_configuration_##inst = {         \
		.i2c = I2C_DT_SPEC_INST_GET(inst),                                                 \
		.reset = GPIO_DT_SPEC_INST_GET(inst, reset_gpios),                                 \
	};                                                                                         \
                                                                                                   \
	PM_DEVICE_DT_INST_DEFINE(inst, stsafe_a120_pm_action);                                     \
                                                                                                   \
	DEVICE_DT_INST_DEFINE(inst, stsafe_a120_init, PM_DEVICE_DT_INST_GET(inst), NULL,           \
			      &stsafe_a120_configuration_##inst, POST_KERNEL,                      \
			      CONFIG_TESSERA_STSAFE_A120_INIT_PRIORITY, NULL);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(STSAFE_A120_DEFINE)
