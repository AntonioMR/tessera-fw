/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake I2C controller for unit tests (L1).
 *
 * A devicetree node with compatible "tessera,fake-i2c" becomes an I2C controller
 * whose driver API functions are the FFF fakes below. The module under test uses
 * the normal Zephyr I2C API (i2c_write_dt(), i2c_write_read_dt(), ...); every call
 * reaches fake_i2c_transfer with the messages and the target address.
 *
 * Default behaviour, restored before each test: every fake returns 0 and read
 * buffers are left untouched. A test supplies read data with a custom fake on
 * fake_i2c_transfer.
 */

#ifndef TESSERA_TEST_FAKE_I2C_H_
#define TESSERA_TEST_FAKE_I2C_H_

#include <zephyr/drivers/i2c.h>
#include <zephyr/fff.h>

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_FAKE_VALUE_FUNC(int, fake_i2c_configure, const struct device *, uint32_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_i2c_get_config, const struct device *, uint32_t *);
DECLARE_FAKE_VALUE_FUNC(int, fake_i2c_transfer, const struct device *, struct i2c_msg *, uint8_t,
			uint16_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_i2c_recover_bus, const struct device *);

/**
 * @brief Reset every fake and its call history.
 *
 * Called automatically before each test by tests/common.
 */
void fake_i2c_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_TEST_FAKE_I2C_H_ */
