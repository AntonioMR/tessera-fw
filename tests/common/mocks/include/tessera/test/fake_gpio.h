/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake GPIO controller for unit tests (L1).
 *
 * A devicetree node with compatible "tessera,fake-gpio" becomes a GPIO controller
 * whose driver API functions are the FFF fakes below. The module under test uses
 * the normal Zephyr GPIO API (gpio_pin_get_dt(), gpio_pin_configure_dt(), ...).
 *
 * Default behaviour, restored before each test:
 * - every fake returns 0
 * - port_get_raw reports the level set with fake_gpio_set_input() (all pins low
 *   after a reset) and returns fake_gpio_port_get_raw_fake.return_val, so a read
 *   error is injected by setting that return value
 */

#ifndef TESSERA_TEST_FAKE_GPIO_H_
#define TESSERA_TEST_FAKE_GPIO_H_

#include <zephyr/drivers/gpio.h>
#include <zephyr/fff.h>

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_FAKE_VALUE_FUNC(int, fake_gpio_pin_configure, const struct device *, gpio_pin_t,
			gpio_flags_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_gpio_port_get_raw, const struct device *, gpio_port_value_t *);
DECLARE_FAKE_VALUE_FUNC(int, fake_gpio_port_set_masked_raw, const struct device *, gpio_port_pins_t,
			gpio_port_value_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_gpio_port_set_bits_raw, const struct device *, gpio_port_pins_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_gpio_port_clear_bits_raw, const struct device *,
			gpio_port_pins_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_gpio_port_toggle_bits, const struct device *, gpio_port_pins_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_gpio_pin_interrupt_configure, const struct device *, gpio_pin_t,
			enum gpio_int_mode, enum gpio_int_trig);
DECLARE_FAKE_VALUE_FUNC(int, fake_gpio_manage_callback, const struct device *,
			struct gpio_callback *, bool);
DECLARE_FAKE_VALUE_FUNC(uint32_t, fake_gpio_get_pending_int, const struct device *);

/**
 * @brief Set the raw input level of the pins of a fake GPIO controller.
 *
 * @param port  Fake GPIO controller.
 * @param value Raw level of every pin, one bit per pin (before active-low inversion).
 */
void fake_gpio_set_input(const struct device *port, gpio_port_value_t value);

/**
 * @brief Reset every fake, its call history and the input level of every controller.
 *
 * Called automatically before each test by tests/common.
 */
void fake_gpio_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_TEST_FAKE_GPIO_H_ */
