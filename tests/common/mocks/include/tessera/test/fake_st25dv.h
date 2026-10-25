/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake ST25DV for unit tests (L1).
 *
 * A devicetree node with compatible "tessera,fake-st25dv" becomes an ST25DV device whose driver
 * API functions are the FFF fakes below. The module under test uses the normal ST25DV API
 * (<tessera/drivers/st25dv.h>) on it.
 *
 * Default behaviour, restored before each test:
 * - every fake returns 0
 * - set_gpo_callback stores the callback and its user data, and returns
 *   fake_st25dv_set_gpo_callback_fake.return_val; fake_st25dv_trigger_gpo() calls the stored
 *   callback, as a GPO event would
 */

#ifndef TESSERA_TEST_FAKE_ST25DV_H_
#define TESSERA_TEST_FAKE_ST25DV_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/fff.h>

#include <tessera/drivers/st25dv.h>

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_get_information, const struct device *,
			struct st25dv_information *);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_read, const struct device *, uint16_t, void *, size_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_write, const struct device *, uint16_t, const void *,
			size_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_open_session, const struct device *, const uint8_t *);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_close_session, const struct device *);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_change_password, const struct device *, const uint8_t *);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_read_configuration, const struct device *, uint16_t,
			uint8_t *);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_write_configuration, const struct device *, uint16_t,
			uint8_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_set_area_ends, const struct device *, const uint8_t *);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_read_dynamic_register, const struct device *, uint16_t,
			uint8_t *);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_write_dynamic_register, const struct device *, uint16_t,
			uint8_t);
DECLARE_FAKE_VALUE_FUNC(int, fake_st25dv_set_gpo_callback, const struct device *,
			st25dv_gpo_callback_t, void *);

/**
 * @brief Call the GPO callback stored for a fake device, as a GPO event would.
 *
 * Does nothing if no callback is set.
 *
 * @param dev Fake ST25DV device.
 */
void fake_st25dv_trigger_gpo(const struct device *dev);

/**
 * @brief Reset every fake, its call history and the stored GPO callbacks.
 *
 * Called automatically before each test by tests/common.
 */
void fake_st25dv_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_TEST_FAKE_ST25DV_H_ */
