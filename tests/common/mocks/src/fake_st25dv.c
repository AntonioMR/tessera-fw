/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake ST25DV for unit tests (L1). See <tessera/test/fake_st25dv.h>.
 */

#define DT_DRV_COMPAT tessera_fake_st25dv

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/fff.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/test/fake_st25dv.h>

/** GPO callback stored for one fake device. */
struct fake_st25dv_data {
	/** Callback, NULL when none is set. */
	st25dv_gpo_callback_t gpo_callback;
	/** User data of the callback. */
	void *gpo_user_data;
};

DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_get_information, const struct device *,
		       struct st25dv_information *);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_read, const struct device *, uint16_t, void *, size_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_write, const struct device *, uint16_t, const void *,
		       size_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_open_session, const struct device *, const uint8_t *);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_close_session, const struct device *);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_change_password, const struct device *, const uint8_t *);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_read_configuration, const struct device *, uint16_t,
		       uint8_t *);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_write_configuration, const struct device *, uint16_t,
		       uint8_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_set_area_ends, const struct device *, const uint8_t *);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_read_dynamic_register, const struct device *, uint16_t,
		       uint8_t *);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_write_dynamic_register, const struct device *, uint16_t,
		       uint8_t);
DEFINE_FAKE_VALUE_FUNC(int, fake_st25dv_set_gpo_callback, const struct device *,
		       st25dv_gpo_callback_t, void *);

static DEVICE_API(st25dv, fake_st25dv_api) = {
	.get_information = fake_st25dv_get_information,
	.read = fake_st25dv_read,
	.write = fake_st25dv_write,
	.open_session = fake_st25dv_open_session,
	.close_session = fake_st25dv_close_session,
	.change_password = fake_st25dv_change_password,
	.read_configuration = fake_st25dv_read_configuration,
	.write_configuration = fake_st25dv_write_configuration,
	.set_area_ends = fake_st25dv_set_area_ends,
	.read_dynamic_register = fake_st25dv_read_dynamic_register,
	.write_dynamic_register = fake_st25dv_write_dynamic_register,
	.set_gpo_callback = fake_st25dv_set_gpo_callback,
};

/**
 * @brief Default set_gpo_callback: store the callback, return the configured return value.
 *
 * @param dev Fake ST25DV device.
 * @param callback Callback, or NULL.
 * @param user_data User data of the callback.
 *
 * @return fake_st25dv_set_gpo_callback_fake.return_val.
 */
static int fake_st25dv_store_gpo_callback(const struct device *dev, st25dv_gpo_callback_t callback,
					  void *user_data)
{
	struct fake_st25dv_data *data = dev->data;

	data->gpo_callback = callback;
	data->gpo_user_data = user_data;

	return fake_st25dv_set_gpo_callback_fake.return_val;
}

void fake_st25dv_trigger_gpo(const struct device *dev)
{
	const struct fake_st25dv_data *data = dev->data;

	if (data->gpo_callback != NULL) {
		data->gpo_callback(dev, data->gpo_user_data);
	}
}

#define FAKE_ST25DV_FORGET_CALLBACK(inst)                                                          \
	(void)fake_st25dv_store_gpo_callback(DEVICE_DT_INST_GET(inst), NULL, NULL);

void fake_st25dv_reset(void)
{
	RESET_FAKE(fake_st25dv_get_information);
	RESET_FAKE(fake_st25dv_read);
	RESET_FAKE(fake_st25dv_write);
	RESET_FAKE(fake_st25dv_open_session);
	RESET_FAKE(fake_st25dv_close_session);
	RESET_FAKE(fake_st25dv_change_password);
	RESET_FAKE(fake_st25dv_read_configuration);
	RESET_FAKE(fake_st25dv_write_configuration);
	RESET_FAKE(fake_st25dv_set_area_ends);
	RESET_FAKE(fake_st25dv_read_dynamic_register);
	RESET_FAKE(fake_st25dv_write_dynamic_register);
	RESET_FAKE(fake_st25dv_set_gpo_callback);

	fake_st25dv_set_gpo_callback_fake.custom_fake = fake_st25dv_store_gpo_callback;

	DT_INST_FOREACH_STATUS_OKAY(FAKE_ST25DV_FORGET_CALLBACK)
}

#define FAKE_ST25DV_DEFINE(inst)                                                                   \
	static struct fake_st25dv_data fake_st25dv_data_##inst;                                    \
	DEVICE_DT_INST_DEFINE(inst, NULL, NULL, &fake_st25dv_data_##inst, NULL, POST_KERNEL,       \
			      CONFIG_KERNEL_INIT_PRIORITY_DEVICE, &fake_st25dv_api);

DT_INST_FOREACH_STATUS_OKAY(FAKE_ST25DV_DEFINE)
