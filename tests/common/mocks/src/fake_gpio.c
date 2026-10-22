/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake GPIO controller for unit tests (L1). See <tessera/test/fake_gpio.h>.
 */

#define DT_DRV_COMPAT tessera_fake_gpio

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_utils.h>
#include <zephyr/fff.h>

#include <tessera/test/fake_gpio.h>

struct fake_gpio_config {
	/* Must be first: used by the Zephyr GPIO API wrappers. */
	struct gpio_driver_config common;
};

struct fake_gpio_data {
	/* Must be first: used by the Zephyr GPIO API wrappers. */
	struct gpio_driver_data common;
	gpio_port_value_t input;
};

DEFINE_FAKE_VALUE_FUNC(int, fake_gpio_pin_configure, const struct device *, gpio_pin_t,
		       gpio_flags_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_gpio_port_get_raw, const struct device *, gpio_port_value_t *);
DEFINE_FAKE_VALUE_FUNC(int, fake_gpio_port_set_masked_raw, const struct device *, gpio_port_pins_t,
		       gpio_port_value_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_gpio_port_set_bits_raw, const struct device *, gpio_port_pins_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_gpio_port_clear_bits_raw, const struct device *, gpio_port_pins_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_gpio_port_toggle_bits, const struct device *, gpio_port_pins_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_gpio_pin_interrupt_configure, const struct device *, gpio_pin_t,
		       enum gpio_int_mode, enum gpio_int_trig);
DEFINE_FAKE_VALUE_FUNC(int, fake_gpio_manage_callback, const struct device *,
		       struct gpio_callback *, bool);
DEFINE_FAKE_VALUE_FUNC(uint32_t, fake_gpio_get_pending_int, const struct device *);

static DEVICE_API(gpio, fake_gpio_api) = {
	.pin_configure = fake_gpio_pin_configure,
	.port_get_raw = fake_gpio_port_get_raw,
	.port_set_masked_raw = fake_gpio_port_set_masked_raw,
	.port_set_bits_raw = fake_gpio_port_set_bits_raw,
	.port_clear_bits_raw = fake_gpio_port_clear_bits_raw,
	.port_toggle_bits = fake_gpio_port_toggle_bits,
	.pin_interrupt_configure = fake_gpio_pin_interrupt_configure,
	.manage_callback = fake_gpio_manage_callback,
	.get_pending_int = fake_gpio_get_pending_int,
};

/* Default port_get_raw: report the input level, return the configured return value. */
static int fake_gpio_port_get_raw_from_input(const struct device *port, gpio_port_value_t *value)
{
	const struct fake_gpio_data *data = port->data;

	*value = data->input;

	return fake_gpio_port_get_raw_fake.return_val;
}

void fake_gpio_set_input(const struct device *port, gpio_port_value_t value)
{
	struct fake_gpio_data *data = port->data;

	data->input = value;
}

#define FAKE_GPIO_CLEAR_INPUT(inst) fake_gpio_set_input(DEVICE_DT_INST_GET(inst), 0);

void fake_gpio_reset(void)
{
	RESET_FAKE(fake_gpio_pin_configure);
	RESET_FAKE(fake_gpio_port_get_raw);
	RESET_FAKE(fake_gpio_port_set_masked_raw);
	RESET_FAKE(fake_gpio_port_set_bits_raw);
	RESET_FAKE(fake_gpio_port_clear_bits_raw);
	RESET_FAKE(fake_gpio_port_toggle_bits);
	RESET_FAKE(fake_gpio_pin_interrupt_configure);
	RESET_FAKE(fake_gpio_manage_callback);
	RESET_FAKE(fake_gpio_get_pending_int);

	fake_gpio_port_get_raw_fake.custom_fake = fake_gpio_port_get_raw_from_input;

	DT_INST_FOREACH_STATUS_OKAY(FAKE_GPIO_CLEAR_INPUT)
}

#define FAKE_GPIO_DEFINE(inst)                                                                     \
	static const struct fake_gpio_config fake_gpio_config_##inst = {                           \
		.common = {.port_pin_mask = GPIO_PORT_PIN_MASK_FROM_DT_INST(inst)},                \
	};                                                                                         \
	static struct fake_gpio_data fake_gpio_data_##inst;                                        \
	DEVICE_DT_INST_DEFINE(inst, NULL, NULL, &fake_gpio_data_##inst, &fake_gpio_config_##inst,  \
			      POST_KERNEL, CONFIG_GPIO_INIT_PRIORITY, &fake_gpio_api);

DT_INST_FOREACH_STATUS_OKAY(FAKE_GPIO_DEFINE)
