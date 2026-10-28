/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 driver against its emulator: shared definitions.
 */

#ifndef STSAFE_A120_TEST_H_
#define STSAFE_A120_TEST_H_

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/i2c.h>

#include <tessera/drivers/stsafe_a120_emulator.h>

/** The STSAFE-A120 of the test devicetree. */
#define STSAFE_A120_TEST_NODE DT_NODELABEL(stsafe)

/** Its power domain: the supply switch. */
#define STSAFE_A120_TEST_POWER_DOMAIN_NODE DT_NODELABEL(stsafe_power)

/** Minimum off time of the power domain before a new power-on. */
#define STSAFE_A120_TEST_OFF_ON_DELAY_US                                                           \
	DT_PROP(STSAFE_A120_TEST_POWER_DOMAIN_NODE, off_on_delay_us)

/** Delay from the release of RESET to the first accepted I2C command: tI2C_READY, maximum. */
#define STSAFE_A120_TEST_I2C_READY_TIME_MS 20

/** Driver instance under test. */
static const struct device *const stsafe_a120_test_device = DEVICE_DT_GET(STSAFE_A120_TEST_NODE);

/** Power domain of the device. */
static const struct device *const stsafe_a120_test_power_domain =
	DEVICE_DT_GET(STSAFE_A120_TEST_POWER_DOMAIN_NODE);

/** Emulator of the device. */
static const struct emul *const stsafe_a120_test_emulator = EMUL_DT_GET(STSAFE_A120_TEST_NODE);

/** RESET line, driven directly by the tests of the emulator. */
static const struct gpio_dt_spec stsafe_a120_test_reset =
	GPIO_DT_SPEC_GET(STSAFE_A120_TEST_NODE, reset_gpios);

/** Supply switch control, driven directly by the tests of the emulator. */
static const struct gpio_dt_spec stsafe_a120_test_supply_control =
	GPIO_DT_SPEC_GET(STSAFE_A120_TEST_POWER_DOMAIN_NODE, enable_gpios);

/** I2C bus and address of the device, for transfers that bypass the driver. */
static const struct i2c_dt_spec stsafe_a120_test_bus = I2C_DT_SPEC_GET(STSAFE_A120_TEST_NODE);

#endif /* STSAFE_A120_TEST_H_ */
