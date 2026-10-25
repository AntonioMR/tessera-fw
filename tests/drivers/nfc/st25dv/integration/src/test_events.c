/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the ST25DV driver: dynamic registers, GPO events and RF events.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

#include "st25dv_test.h"

/* GPO callbacks received, and the device and user data of the last one. */
static atomic_t st25dv_test_gpo_calls;
static const struct device *st25dv_test_gpo_device;
static void *st25dv_test_gpo_user_data;

/* User data given with the GPO callback. */
static int st25dv_test_gpo_context;

/**
 * @brief GPO callback of the tests: counts the calls (interrupt context).
 *
 * @param dev ST25DV device.
 * @param user_data User data of the callback.
 */
static void st25dv_test_gpo_callback(const struct device *dev, void *user_data)
{
	st25dv_test_gpo_device = dev;
	st25dv_test_gpo_user_data = user_data;
	(void)atomic_inc(&st25dv_test_gpo_calls);
}

/**
 * @brief Suite setup before each test: factory-new device, GPO callback set, no call yet.
 *
 * @param fixture Unused.
 */
static void st25dv_test_events_before(void *fixture)
{
	st25dv_test_reset(fixture);

	atomic_clear(&st25dv_test_gpo_calls);
	st25dv_test_gpo_device = NULL;
	st25dv_test_gpo_user_data = NULL;
	zassert_ok(st25dv_set_gpo_callback(st25dv_test_device, st25dv_test_gpo_callback,
					   &st25dv_test_gpo_context));
}

/**
 * @brief Suite teardown after each test: no field, no callback, session closed.
 *
 * @param fixture Unused.
 */
static void st25dv_test_events_after(void *fixture)
{
	st25dv_emulator_set_rf_field(st25dv_test_emulator, false);
	(void)st25dv_set_gpo_callback(st25dv_test_device, NULL, NULL);
	st25dv_test_close_session(fixture);
}

/**
 * @brief Read and clear the interrupt status.
 *
 * @return IT_STS_Dyn.
 */
static uint8_t st25dv_test_read_interrupt_status(void)
{
	uint8_t status = 0;

	zassert_ok(st25dv_read_dynamic_register(st25dv_test_device, ST25DV_DYNAMIC_REGISTER_IT_STS,
						&status));

	return status;
}

/**
 * @brief Enable GPO events in GPO1, through the I2C security session.
 *
 * @param events GPO1 value.
 */
static void st25dv_test_enable_gpo_events(uint8_t events)
{
	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_ok(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_GPO1, events));
	zassert_ok(st25dv_close_session(st25dv_test_device));
}

ZTEST(st25dv_events, test_dynamic_registers_read_their_boot_values)
{
	const struct {
		uint16_t address;
		uint8_t value;
	} cases[] = {
		{ST25DV_DYNAMIC_REGISTER_GPO_CTRL, ST25DV_GPO_CTRL_GPO_EN},
		{ST25DV_DYNAMIC_REGISTER_EH_CTRL, ST25DV_EH_CTRL_VCC_ON},
		{ST25DV_DYNAMIC_REGISTER_RF_MNGT, 0},
		{ST25DV_DYNAMIC_REGISTER_I2C_SSO, 0},
		{ST25DV_DYNAMIC_REGISTER_IT_STS, 0},
		{ST25DV_DYNAMIC_REGISTER_MB_CTRL, 0},
		{ST25DV_DYNAMIC_REGISTER_MB_LEN, 0},
	};

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		uint8_t value;

		zassert_ok(st25dv_read_dynamic_register(st25dv_test_device, cases[index].address,
							&value),
			   "case %zu", index);
		zassert_equal(value, cases[index].value, "register 0x%04x", cases[index].address);
	}
}

ZTEST(st25dv_events, test_dynamic_register_write_takes_effect_at_once)
{
	struct st25dv_emulator_statistics statistics;
	uint8_t value;

	zassert_ok(pm_device_runtime_get(st25dv_test_device));

	zassert_ok(st25dv_write_dynamic_register(
		st25dv_test_device, ST25DV_DYNAMIC_REGISTER_RF_MNGT, ST25DV_RF_MNGT_RF_SLEEP));
	zassert_ok(st25dv_read_dynamic_register(st25dv_test_device, ST25DV_DYNAMIC_REGISTER_RF_MNGT,
						&value));
	zassert_equal(value, ST25DV_RF_MNGT_RF_SLEEP);

	zassert_ok(pm_device_runtime_put(st25dv_test_device));

	/* No security session, no write cycle. */
	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.programmed_rows, 0);
}

ZTEST(st25dv_events, test_address_outside_the_writable_dynamic_registers_is_refused)
{
	uint8_t value;

	zassert_equal(st25dv_read_dynamic_register(st25dv_test_device, 0x2008, &value), -EINVAL);
	zassert_equal(st25dv_read_dynamic_register(st25dv_test_device, 0x1fff, &value), -EINVAL);
	zassert_equal(st25dv_write_dynamic_register(st25dv_test_device,
						    ST25DV_DYNAMIC_REGISTER_IT_STS, 0),
		      -EINVAL);
	zassert_equal(st25dv_write_dynamic_register(st25dv_test_device,
						    ST25DV_DYNAMIC_REGISTER_MB_CTRL,
						    ST25DV_MB_CTRL_MB_EN),
		      -EINVAL, "fast transfer mode not supported");
}

ZTEST(st25dv_events, test_dynamic_register_returns_to_its_static_image_in_low_power_down)
{
	uint8_t value;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(st25dv_write_dynamic_register(st25dv_test_device,
						 ST25DV_DYNAMIC_REGISTER_GPO_CTRL, 0));

	/* The device went to low power down after the write, without RF field. */
	zassert_ok(st25dv_read_dynamic_register(st25dv_test_device,
						ST25DV_DYNAMIC_REGISTER_GPO_CTRL, &value));
	zassert_equal(value, ST25DV_GPO_CTRL_GPO_EN);
}

ZTEST(st25dv_events, test_static_register_updates_its_dynamic_image)
{
	uint8_t value;

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_ok(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_RF_MNGT,
					      ST25DV_RF_MNGT_RF_DISABLE));
	zassert_ok(st25dv_read_dynamic_register(st25dv_test_device, ST25DV_DYNAMIC_REGISTER_RF_MNGT,
						&value));
	zassert_equal(value, ST25DV_RF_MNGT_RF_DISABLE);
}

/** @verifies SW-08, COM-08 */
ZTEST(st25dv_events, test_rf_field_raises_the_gpo_callback)
{
	uint8_t power;

	st25dv_emulator_set_rf_field(st25dv_test_emulator, true);

	zassert_equal(atomic_get(&st25dv_test_gpo_calls), 1);
	zassert_equal(st25dv_test_gpo_device, st25dv_test_device);
	zassert_equal(st25dv_test_gpo_user_data, &st25dv_test_gpo_context);

	zassert_equal(st25dv_test_read_interrupt_status(), ST25DV_IT_STS_FIELD_RISING);
	zassert_equal(st25dv_test_read_interrupt_status(), 0, "the read must clear the status");
	zassert_ok(st25dv_read_dynamic_register(st25dv_test_device, ST25DV_DYNAMIC_REGISTER_EH_CTRL,
						&power));
	zassert_true((power & ST25DV_EH_CTRL_FIELD_ON) != 0);
}

/** @verifies SW-08 */
ZTEST(st25dv_events, test_rf_field_is_signalled_in_low_power_down)
{
	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_true(st25dv_emulator_is_low_power_down(st25dv_test_emulator));

	/* The field powers the device, which signals it on the GPO. */
	st25dv_emulator_set_rf_field(st25dv_test_emulator, true);

	zassert_equal(atomic_get(&st25dv_test_gpo_calls), 1);
	zassert_equal(st25dv_test_read_interrupt_status(), ST25DV_IT_STS_FIELD_RISING);
}

ZTEST(st25dv_events, test_disappearing_field_is_signalled_only_with_vcc)
{
	zassert_ok(pm_device_runtime_get(st25dv_test_device));
	st25dv_emulator_set_rf_field(st25dv_test_emulator, true);
	(void)st25dv_test_read_interrupt_status();

	st25dv_emulator_set_rf_field(st25dv_test_emulator, false);
	zassert_equal(atomic_get(&st25dv_test_gpo_calls), 2);
	zassert_equal(st25dv_test_read_interrupt_status(), ST25DV_IT_STS_FIELD_FALLING);
	zassert_ok(pm_device_runtime_put(st25dv_test_device));

	if (IS_ENABLED(CONFIG_PM_DEVICE_RUNTIME)) {
		/* In low power down, the device stops with the field: no signal. */
		st25dv_emulator_set_rf_field(st25dv_test_emulator, true);
		st25dv_emulator_set_rf_field(st25dv_test_emulator, false);
		zassert_equal(atomic_get(&st25dv_test_gpo_calls), 3, "only the rising field");
	}
}

ZTEST(st25dv_events, test_rf_write_raises_the_gpo_callback_when_enabled)
{
	const uint8_t block[4] = {0xd1, 0x01, 0x02, 0x03};
	uint8_t content[4];

	st25dv_test_enable_gpo_events(ST25DV_GPO1_GPO_EN | ST25DV_GPO1_RF_WRITE_EN);
	st25dv_emulator_set_rf_field(st25dv_test_emulator, true);
	zassert_equal(atomic_get(&st25dv_test_gpo_calls), 0, "field change not enabled");

	zassert_ok(st25dv_emulator_rf_write(st25dv_test_emulator, 8, block, sizeof(block)));

	zassert_equal(atomic_get(&st25dv_test_gpo_calls), 1);
	zassert_equal(st25dv_test_read_interrupt_status(), ST25DV_IT_STS_RF_WRITE);
	zassert_ok(st25dv_read(st25dv_test_device, 8, content, sizeof(content)));
	zassert_mem_equal(content, block, sizeof(block));
}

ZTEST(st25dv_events, test_disabled_gpo_output_still_reports_the_event)
{
	zassert_ok(pm_device_runtime_get(st25dv_test_device));
	zassert_ok(st25dv_write_dynamic_register(st25dv_test_device,
						 ST25DV_DYNAMIC_REGISTER_GPO_CTRL, 0));

	st25dv_emulator_set_rf_field(st25dv_test_emulator, true);

	zassert_equal(atomic_get(&st25dv_test_gpo_calls), 0);
	zassert_equal(st25dv_test_read_interrupt_status(), ST25DV_IT_STS_FIELD_RISING);
	zassert_ok(pm_device_runtime_put(st25dv_test_device));
}

ZTEST(st25dv_events, test_removed_callback_is_not_called)
{
	zassert_ok(st25dv_set_gpo_callback(st25dv_test_device, NULL, NULL));

	st25dv_emulator_set_rf_field(st25dv_test_emulator, true);

	zassert_equal(atomic_get(&st25dv_test_gpo_calls), 0);
}

ZTEST(st25dv_events, test_rf_write_to_a_write_forbidden_area_is_refused)
{
	const uint8_t block[4] = {1, 2, 3, 4};
	uint8_t content[4];

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_ok(st25dv_write_configuration(st25dv_test_device, ST25DV_REGISTER_RFA1SS,
					      ST25DV_RFASS_WRITE_FORBIDDEN));
	zassert_ok(st25dv_close_session(st25dv_test_device));
	st25dv_emulator_set_rf_field(st25dv_test_emulator, true);

	zassert_equal(st25dv_emulator_rf_write(st25dv_test_emulator, 16, block, sizeof(block)),
		      -EACCES);

	zassert_ok(st25dv_emulator_read_memory(st25dv_test_emulator, 16, content, sizeof(content)));
	zassert_mem_equal(content, ((const uint8_t[]){0, 0, 0, 0}), sizeof(content));
}

ZTEST(st25dv_events, test_rf_sleep_reports_the_field_without_gpo_pulse)
{
	struct st25dv_emulator_statistics statistics;

	zassert_ok(pm_device_runtime_get(st25dv_test_device));
	zassert_ok(st25dv_write_dynamic_register(
		st25dv_test_device, ST25DV_DYNAMIC_REGISTER_RF_MNGT, ST25DV_RF_MNGT_RF_SLEEP));

	st25dv_emulator_set_rf_field(st25dv_test_emulator, true);

	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.gpo_pulses, 0);
	zassert_equal(st25dv_test_read_interrupt_status(), ST25DV_IT_STS_FIELD_RISING);
	zassert_ok(pm_device_runtime_put(st25dv_test_device));
}

ZTEST_SUITE(st25dv_events, NULL, NULL, st25dv_test_events_before, st25dv_test_events_after, NULL);
