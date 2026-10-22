/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake I2C controller for unit tests (L1). See <tessera/test/fake_i2c.h>.
 */

#define DT_DRV_COMPAT tessera_fake_i2c

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/fff.h>

#include <tessera/test/fake_i2c.h>

DEFINE_FAKE_VALUE_FUNC(int, fake_i2c_configure, const struct device *, uint32_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_i2c_get_config, const struct device *, uint32_t *);
DEFINE_FAKE_VALUE_FUNC(int, fake_i2c_transfer, const struct device *, struct i2c_msg *, uint8_t,
		       uint16_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_i2c_recover_bus, const struct device *);

static DEVICE_API(i2c, fake_i2c_api) = {
	.configure = fake_i2c_configure,
	.get_config = fake_i2c_get_config,
	.transfer = fake_i2c_transfer,
	.recover_bus = fake_i2c_recover_bus,
};

void fake_i2c_reset(void)
{
	RESET_FAKE(fake_i2c_configure);
	RESET_FAKE(fake_i2c_get_config);
	RESET_FAKE(fake_i2c_transfer);
	RESET_FAKE(fake_i2c_recover_bus);
}

#define FAKE_I2C_DEFINE(inst)                                                                      \
	I2C_DEVICE_DT_INST_DEFINE(inst, NULL, NULL, NULL, NULL, POST_KERNEL,                       \
				  CONFIG_I2C_INIT_PRIORITY, &fake_i2c_api);

DT_INST_FOREACH_STATUS_OKAY(FAKE_I2C_DEFINE)
