/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup system_off_wake_up
 * @brief System OFF wake-up driver.
 *
 * See <tessera/drivers/system_off_wake_up.h>. The device has no init: the lines keep the
 * configuration of their owners until system_off_wake_up_arm().
 */

/** Devicetree compatible of the System OFF wake-up lines. */
#define DT_DRV_COMPAT tessera_system_off_wake_up

#include <errno.h>
#include <stddef.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/system_off_wake_up.h>

/** Constant configuration of one device, from the devicetree. */
struct system_off_wake_up_configuration {
	/** Wake-up lines. */
	const struct gpio_dt_spec *lines;
	/** Number of wake-up lines. */
	size_t line_count;
};

/**
 * @brief Make a line an input and tell whether it is active.
 *
 * @param line Wake-up line.
 *
 * @retval 0 The line is inactive.
 * @retval 1 The line is active.
 * @retval -ENODEV The GPIO controller is not ready.
 * @retval -errno The line cannot be configured or read.
 */
static int system_off_wake_up_read_line(const struct gpio_dt_spec *line)
{
	int result;

	if (!gpio_is_ready_dt(line)) {
		return -ENODEV;
	}

	result = gpio_pin_configure_dt(line, GPIO_INPUT);
	if (result < 0) {
		return result;
	}

	return gpio_pin_get_dt(line);
}

/**
 * @brief Arm the wake-up lines for System OFF: implementation of system_off_wake_up_arm().
 *
 * Every line is read before any is armed, so that nothing is armed while a line is active.
 *
 * @param dev Wake-up device.
 *
 * @retval 0 Every line is armed.
 * @retval -EBUSY A line is active: no line is armed.
 * @retval -ENODEV A GPIO controller is not ready.
 * @retval -errno A line cannot be configured or read.
 */
static int system_off_wake_up_arm_lines(const struct device *dev)
{
	const struct system_off_wake_up_configuration *configuration = dev->config;
	int result;

	for (size_t index = 0; index < configuration->line_count; index++) {
		result = system_off_wake_up_read_line(&configuration->lines[index]);
		if (result < 0) {
			return result;
		}

		if (result != 0) {
			return -EBUSY;
		}
	}

	for (size_t index = 0; index < configuration->line_count; index++) {
		result = gpio_pin_interrupt_configure_dt(&configuration->lines[index],
							 GPIO_INT_LEVEL_ACTIVE);
		if (result < 0) {
			return result;
		}
	}

	return 0;
}

/** Driver API of the System OFF wake-up lines. */
static DEVICE_API(system_off_wake_up, system_off_wake_up_api) = {
	.arm = system_off_wake_up_arm_lines,
};

/**
 * @brief A wake-up line of a devicetree node, followed by a comma: an element of the line array.
 *
 * @param node_id Devicetree node.
 * @param property Property of the lines.
 * @param index Index of the line.
 */
#define SYSTEM_OFF_WAKE_UP_LINE(node_id, property, index)                                          \
	GPIO_DT_SPEC_GET_BY_IDX(node_id, property, index),

/**
 * @brief Define the device of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define SYSTEM_OFF_WAKE_UP_DEFINE(inst)                                                            \
	static const struct gpio_dt_spec system_off_wake_up_lines_##inst[] = {                     \
		DT_INST_FOREACH_PROP_ELEM(inst, wake_up_gpios, SYSTEM_OFF_WAKE_UP_LINE)};          \
                                                                                                   \
	static const struct system_off_wake_up_configuration                                       \
		system_off_wake_up_configuration_##inst = {                                        \
			.lines = system_off_wake_up_lines_##inst,                                  \
			.line_count = ARRAY_SIZE(system_off_wake_up_lines_##inst),                 \
	};                                                                                         \
                                                                                                   \
	DEVICE_DT_INST_DEFINE(inst, NULL, NULL, NULL, &system_off_wake_up_configuration_##inst,    \
			      POST_KERNEL, CONFIG_KERNEL_INIT_PRIORITY_DEVICE,                     \
			      &system_off_wake_up_api);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(SYSTEM_OFF_WAKE_UP_DEFINE)
