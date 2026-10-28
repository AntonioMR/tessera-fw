/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 emulator for native_sim. See <tessera/drivers/stsafe_a120_emulator.h> and
 * README.md.
 *
 * The emulator registers on the I2C emulation controller at the node address. It watches the
 * supply switch control (enable-gpios of the power domain of the node) and RESET (reset-gpios)
 * through the GPIO emulator, checks the power sequence of DS14609 section 7.2 on each change, and
 * acknowledges transfers only while the device is powered, out of reset and past tI2C_READY.
 */

#define DT_DRV_COMPAT st_stsafe_a120

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/drivers/i2c_emul.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/stsafe_a120_emulator.h>

/* Delay from the release of RESET to the first acknowledged transfer: tI2C_READY, maximum. */
#define STSAFE_A120_EMULATOR_I2C_READY_TIME_MS 20U

/* Largest frame kept for the loopback reads. */
#define STSAFE_A120_EMULATOR_FRAME_SIZE_MAX 512U

/** Constant configuration of one emulator, from the devicetree. */
struct stsafe_a120_emulator_configuration {
	/** Supply switch control: enable-gpios of the power domain. Pulled to off (R27). */
	struct gpio_dt_spec supply_control;
	/** Active-low RESET line. Pulled low (R42). */
	struct gpio_dt_spec reset;
	/** Time for VCC to fall to 0.3 V after power-off: off-on-delay-us of the power domain. */
	uint32_t discharge_time_us;
};

/** Run-time state of one emulator. */
struct stsafe_a120_emulator_data {
	/** The emulator, for the GPIO callbacks. */
	const struct emul *target;
	/** GPIO callback of the supply switch control. */
	struct gpio_callback supply_control_callback;
	/** GPIO callback of RESET. */
	struct gpio_callback reset_callback;
	/** The supply is on. */
	bool supply_on;
	/** RESET is low. */
	bool reset_low;
	/** Uptime in ticks from which the device answers, once powered and out of reset. */
	int64_t ready_at;
	/** Uptime in ticks at which VCC has fallen to 0.3 V after the last power-off. */
	int64_t discharged_at;
	/** Last frame written, returned by the reads. */
	uint8_t frame[STSAFE_A120_EMULATOR_FRAME_SIZE_MAX];
	/** Length of the last frame written. */
	size_t frame_length;
	/** Counters. */
	struct stsafe_a120_emulator_statistics statistics;
};

/**
 * @brief Physical level of a line: the output level of the GPIO emulator, or the board pull when
 * the pin is not an output.
 *
 * @param line Line on the GPIO emulator.
 * @param pulled_high The board pulls the line high when it is not driven.
 *
 * @retval true  The line is high.
 * @retval false The line is low.
 */
static bool stsafe_a120_emulator_line_is_high(const struct gpio_dt_spec *line, bool pulled_high)
{
	gpio_flags_t flags = 0;

	(void)gpio_emul_flags_get_dt(line, &flags);
	if ((flags & GPIO_OUTPUT) == 0U) {
		return pulled_high;
	}

	return gpio_emul_output_get_dt(line) == 1;
}

/**
 * @brief Follow the supply switch control and RESET, and check the power sequence.
 *
 * @param data Emulator state.
 * @param configuration Emulator configuration.
 */
static void
stsafe_a120_emulator_update_power(struct stsafe_a120_emulator_data *data,
				  const struct stsafe_a120_emulator_configuration *configuration)
{
	bool control_active_low = (configuration->supply_control.dt_flags & GPIO_ACTIVE_LOW) != 0U;
	bool control_high = stsafe_a120_emulator_line_is_high(&configuration->supply_control, true);
	bool supply_on = control_high != control_active_low;
	bool reset_low = !stsafe_a120_emulator_line_is_high(&configuration->reset, false);
	bool back_powered = !supply_on && !reset_low;
	bool was_back_powered = !data->supply_on && !data->reset_low;
	int64_t now = k_uptime_ticks();

	if (supply_on && !data->supply_on) {
		if (!reset_low) {
			data->statistics.supply_on_with_reset_released++;
		}
		if (now < data->discharged_at) {
			data->statistics.supply_on_before_discharge++;
		}
	}

	if (!supply_on && data->supply_on) {
		if (!reset_low) {
			data->statistics.supply_off_with_reset_released++;
		}
		data->discharged_at =
			now + (int64_t)k_us_to_ticks_ceil64(configuration->discharge_time_us);
	}

	if (back_powered && !was_back_powered) {
		data->statistics.reset_released_without_supply++;
	}

	/* The device leaves reset: RESET released with the supply on, or the supply rises with
	 * RESET high.
	 */
	if (supply_on && !reset_low && (!data->supply_on || data->reset_low)) {
		data->ready_at =
			now + (int64_t)k_ms_to_ticks_ceil64(STSAFE_A120_EMULATOR_I2C_READY_TIME_MS);
	}

	data->supply_on = supply_on;
	data->reset_low = reset_low;
}

/**
 * @brief GPIO callback: the supply switch control changed.
 *
 * @param port GPIO emulator port.
 * @param callback Callback of the emulator.
 * @param pins Pins that changed.
 */
static void stsafe_a120_emulator_supply_control_changed(const struct device *port,
							struct gpio_callback *callback,
							gpio_port_pins_t pins)
{
	struct stsafe_a120_emulator_data *data =
		CONTAINER_OF(callback, struct stsafe_a120_emulator_data, supply_control_callback);

	ARG_UNUSED(port);
	ARG_UNUSED(pins);

	stsafe_a120_emulator_update_power(data, data->target->cfg);
}

/**
 * @brief GPIO callback: RESET changed.
 *
 * @param port GPIO emulator port.
 * @param callback Callback of the emulator.
 * @param pins Pins that changed.
 */
static void stsafe_a120_emulator_reset_changed(const struct device *port,
					       struct gpio_callback *callback,
					       gpio_port_pins_t pins)
{
	struct stsafe_a120_emulator_data *data =
		CONTAINER_OF(callback, struct stsafe_a120_emulator_data, reset_callback);

	ARG_UNUSED(port);
	ARG_UNUSED(pins);

	stsafe_a120_emulator_update_power(data, data->target->cfg);
}

/**
 * @brief Check whether the device acknowledges its address.
 *
 * @param data Emulator state.
 *
 * @retval true  The device is powered, out of reset and past tI2C_READY.
 * @retval false The device does not answer.
 */
static bool stsafe_a120_emulator_answers(const struct stsafe_a120_emulator_data *data)
{
	return data->supply_on && !data->reset_low && (k_uptime_ticks() >= data->ready_at);
}

/**
 * @brief I2C emulation transfer: keep the frames written, return the last one on reads.
 *
 * @param target STSAFE-A120 emulator.
 * @param messages Messages of the transfer.
 * @param count Number of messages.
 * @param address Target address.
 *
 * @retval 0    Success.
 * @retval -EIO The device does not answer.
 */
static int stsafe_a120_emulator_transfer(const struct emul *target, struct i2c_msg *messages,
					 int count, int address)
{
	struct stsafe_a120_emulator_data *data = target->data;

	ARG_UNUSED(address);

	if (!stsafe_a120_emulator_answers(data)) {
		data->statistics.refused_transfers++;
		return -EIO;
	}

	for (int index = 0; index < count; index++) {
		struct i2c_msg *message = &messages[index];
		size_t length = MIN(message->len, STSAFE_A120_EMULATOR_FRAME_SIZE_MAX);

		if ((message->flags & I2C_MSG_READ) != 0U) {
			size_t copied = MIN(length, data->frame_length);

			memcpy(message->buf, data->frame, copied);
			memset(&message->buf[copied], 0, message->len - copied);
		} else {
			memcpy(data->frame, message->buf, length);
			data->frame_length = length;
		}
	}

	data->statistics.accepted_transfers++;

	return 0;
}

static const struct i2c_emul_api stsafe_a120_emulator_bus_api = {
	.transfer = stsafe_a120_emulator_transfer,
};

void stsafe_a120_emulator_reset(const struct emul *target)
{
	struct stsafe_a120_emulator_data *data = target->data;

	memset(&data->statistics, 0, sizeof(data->statistics));
	memset(data->frame, 0, sizeof(data->frame));
	data->frame_length = 0;
}

void stsafe_a120_emulator_get_statistics(const struct emul *target,
					 struct stsafe_a120_emulator_statistics *statistics)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	*statistics = data->statistics;
}

unsigned int stsafe_a120_emulator_violations(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->statistics.supply_on_with_reset_released +
	       data->statistics.supply_on_before_discharge +
	       data->statistics.supply_off_with_reset_released +
	       data->statistics.reset_released_without_supply;
}

bool stsafe_a120_emulator_is_powered(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->supply_on;
}

bool stsafe_a120_emulator_is_in_reset(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->reset_low;
}

/**
 * @brief Initialise the emulator: supply off and discharged, watch the supply and RESET lines.
 *
 * @param target STSAFE-A120 emulator.
 * @param parent I2C emulation controller.
 *
 * @retval 0  Success.
 * @retval <0 Error from the GPIO emulator.
 */
static int stsafe_a120_emulator_init(const struct emul *target, const struct device *parent)
{
	const struct stsafe_a120_emulator_configuration *configuration = target->cfg;
	struct stsafe_a120_emulator_data *data = target->data;
	int result;

	ARG_UNUSED(parent);

	data->target = target;
	data->supply_on = false;
	data->reset_low = true;
	data->discharged_at = 0;
	stsafe_a120_emulator_reset(target);
	stsafe_a120_emulator_update_power(data, configuration);

	gpio_init_callback(&data->supply_control_callback,
			   stsafe_a120_emulator_supply_control_changed,
			   BIT(configuration->supply_control.pin));
	result = gpio_add_callback_dt(&configuration->supply_control,
				      &data->supply_control_callback);
	if (result < 0) {
		return result;
	}

	gpio_init_callback(&data->reset_callback, stsafe_a120_emulator_reset_changed,
			   BIT(configuration->reset.pin));

	return gpio_add_callback_dt(&configuration->reset, &data->reset_callback);
}

/* Power domain of an instance: the supply switch. */
#define STSAFE_A120_EMULATOR_POWER_DOMAIN(inst) DT_INST_PHANDLE(inst, power_domains)

#define STSAFE_A120_EMULATOR_DEFINE(inst)                                                          \
	BUILD_ASSERT(                                                                              \
		DT_NODE_HAS_COMPAT(STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), power_domain_gpio),    \
		"st,stsafe-a120 emulator: the power domain must be a power-domain-gpio");          \
                                                                                                   \
	static const struct stsafe_a120_emulator_configuration                                     \
		stsafe_a120_emulator_configuration_##inst = {                                      \
			.supply_control = GPIO_DT_SPEC_GET(                                        \
				STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), enable_gpios),            \
			.reset = GPIO_DT_SPEC_INST_GET(inst, reset_gpios),                         \
			.discharge_time_us =                                                       \
				DT_PROP(STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), off_on_delay_us), \
	};                                                                                         \
                                                                                                   \
	static struct stsafe_a120_emulator_data stsafe_a120_emulator_data_##inst;                  \
                                                                                                   \
	EMUL_DT_INST_DEFINE(inst, stsafe_a120_emulator_init, &stsafe_a120_emulator_data_##inst,    \
			    &stsafe_a120_emulator_configuration_##inst,                            \
			    &stsafe_a120_emulator_bus_api, NULL);

DT_INST_FOREACH_STATUS_OKAY(STSAFE_A120_EMULATOR_DEFINE)
