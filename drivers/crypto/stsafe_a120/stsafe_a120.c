/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 driver: power and reset sequencing of the switched supply, frame transfers (see
 * "stsafe_a120_bus.h"), and the driver API (<tessera/drivers/stsafe_a120.h>) over STSELib, whose
 * platform layer is "stsafe_a120_platform.c".
 *
 * The supply is the power domain of the device. Device runtime power management powers the
 * domain before it resumes the device, and suspends the device before it removes the power of
 * the domain. The power domain waits for the end of the previous discharge (off-on-delay-us)
 * and for the supply rise (startup-delay-us) before the device is resumed.
 *
 * Power sequence (DS14609, section 7.2):
 * - Initialisation drives RESET low, before the supply can be switched on. RESET stays low while
 *   the supply rises.
 * - Resume releases RESET and waits for tI2C_READY, maximum value: the device does not acknowledge
 *   its address before. The device is then active.
 * - Suspend drives RESET low, then the domain removes the supply. RESET stays low while the
 *   supply falls and while it is off, so the RESET line never powers the device.
 *
 * Without device runtime power management the domain and the device are powered at
 * initialisation and stay powered.
 *
 * API calls. Each call locks the device, takes a power reference for all its commands and
 * releases both at its end. The first call after boot runs the initialisation of STSELib
 * (stse_init()): it identifies the device from its mask number and reads the access conditions of
 * its commands, which then stay valid across power cycles. The driver never calls
 * stse_device_power_on(): the power reference already applies the power sequence.
 */

#define DT_DRV_COMPAT st_stsafe_a120

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/pm/device.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/stsafe_a120.h>

#include "api/stse_data_storage.h"
#include "api/stse_device_management.h"
#include "core/stse_device.h"
#include "services/stsafea/stsafea_commands.h"

#include "stsafe_a120_bus.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(stsafe_a120, CONFIG_TESSERA_STSAFE_A120_LOG_LEVEL);

/* Delay from the release of RESET to the first accepted I2C command: tI2C_READY, maximum. */
#define STSAFE_A120_I2C_READY_TIME_MS 20U

/*
 * Offset of the serial number in the device certificate: the device identifier of STSELib
 * (STSE_CERTIFICATE_DEVICE_ID_OFFSET, private to api/stse_device_authentication.c).
 */
#define STSAFE_A120_SERIAL_NUMBER_OFFSET 15U

/* Longest read of one Read command: the longest response frame without its status. */
#define STSAFE_A120_READ_CHUNK_SIZE (STSAFEA_MAX_FRAME_LENGTH_A120 - 1U)

/* Bus speed passed to STSELib when the bus node has no clock-frequency, in hertz. */
#define STSAFE_A120_DEFAULT_BUS_SPEED_HZ 100000U

/* A pin group of a pin control state has the pull-up bias. */
#define STSAFE_A120_GROUP_HAS_PULL_UP(group) DT_PROP_OR(group, bias_pull_up, 0)

/* A pin of the pin control state state_index of an I2C bus has the pull-up bias. */
#define STSAFE_A120_BUS_STATE_HAS_PULL_UP(bus, state_index)                                        \
	COND_CODE_1(DT_PINCTRL_HAS_IDX(bus, state_index),                                          \
		    ((DT_FOREACH_CHILD_SEP(DT_PINCTRL_BY_IDX(bus, state_index, 0),                 \
					   STSAFE_A120_GROUP_HAS_PULL_UP, (||)))),                 \
		    (0))

/** Constant configuration of one device, from the devicetree. */
struct stsafe_a120_configuration {
	/** I2C bus and device address. */
	struct i2c_dt_spec i2c;
	/** Active-low RESET line. */
	struct gpio_dt_spec reset;
	/** Bus speed in kilohertz, for STSELib: the platform layer ignores it. */
	uint16_t bus_speed_khz;
};

/** Run-time state of one device. */
struct stsafe_a120_data {
	/** Serialises the calls: STSELib and its platform layer have a single user. */
	struct k_mutex lock;
	/** STSELib handler of the device. */
	stse_Handler_t handler;
	/** STSELib is initialised: device identified and access conditions read. */
	bool identified;
};

/**
 * @brief Check whether the device takes frame transfers.
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval true  The device is active: powered, out of reset and past tI2C_READY.
 * @retval false The device is suspended or off.
 */
static bool stsafe_a120_is_active(const struct device *dev)
{
	enum pm_device_state state = PM_DEVICE_STATE_OFF;

	(void)pm_device_state_get(dev, &state);

	return state == PM_DEVICE_STATE_ACTIVE;
}

int stsafe_a120_send(const struct device *dev, const uint8_t *frame, size_t length)
{
	const struct stsafe_a120_configuration *configuration = dev->config;

	if (!stsafe_a120_is_active(dev)) {
		return -EPERM;
	}

	return i2c_write_dt(&configuration->i2c, frame, length);
}

int stsafe_a120_receive(const struct device *dev, uint8_t *buffer, size_t length)
{
	const struct stsafe_a120_configuration *configuration = dev->config;

	if (!stsafe_a120_is_active(dev)) {
		return -EPERM;
	}

	return i2c_read_dt(&configuration->i2c, buffer, length);
}

/**
 * @brief Convert a status of STSELib into an error number, and log the failures.
 *
 * @param status Status returned by STSELib.
 * @param operation Name of the operation, for the log.
 *
 * @retval 0        Success.
 * @retval -EACCES  Access condition not satisfied, or command not authorised.
 * @retval -ENOENT  No such entry, for example no such zone.
 * @retval -EINVAL  Inconsistent command data, value out of range or beyond a boundary.
 * @retval -ENOTSUP Command not supported by the device.
 * @retval -EBADMSG Corrupted response: wrong CRC, inconsistent frame or length.
 * @retval -ENODEV  The device is not an STSAFE-A120.
 * @retval -EIO     Any other status: no answer, bus error or other error of the device.
 */
static int stsafe_a120_result(stse_ReturnCode_t status, const char *operation)
{
	int result;

	switch (status) {
	case STSE_OK:
		return 0;
	case STSE_ACCESS_CONDITION_NOT_SATISFIED:
	case STSE_COMMAND_NOT_AUTHORIZED:
		result = -EACCES;
		break;
	case STSE_ENTRY_NOT_FOUND:
		result = -ENOENT;
		break;
	case STSE_INCONSISTENT_COMMAND_DATA:
	case STSE_VALUE_OUT_OF_RANGE:
	case STSE_BUFFER_LENGTH_EXCEEDED:
	case STSE_BOUNDARY_EXCEEDED:
	case STSE_SERVICE_INVALID_PARAMETER:
	case STSE_API_INVALID_PARAMETER:
		result = -EINVAL;
		break;
	case STSE_COMMAND_CODE_NOT_SUPPORTED:
		result = -ENOTSUP;
		break;
	case STSE_SERVICE_FRAME_CRC_ERROR:
	case STSE_SERVICE_INVALID_FRAME:
	case STSE_SERVICE_FRAME_SIZE_ERROR:
		result = -EBADMSG;
		break;
	case STSE_SERVICE_INCOMPATIBLE_DEVICE_TYPE:
	case STSE_API_INCOMPATIBLE_DEVICE_TYPE:
		result = -ENODEV;
		break;
	default:
		result = -EIO;
		break;
	}

	LOG_WRN("%s failed: STSELib status 0x%04x (%d)", operation, (unsigned int)status, result);

	return result;
}

/**
 * @brief Initialise STSELib: identify the device and read the access conditions of its commands.
 *
 * STSELib takes the model from the mask number of the device, and accepts an STSAFE-A100 or
 * STSAFE-A110 as well. The driver accepts the STSAFE-A120 only. The model is set back to the
 * STSAFE-A120 before each attempt.
 *
 * @param data Device data.
 *
 * @retval 0       Success.
 * @retval -ENODEV The device is not an STSAFE-A120.
 * @retval <0      Other error of stsafe_a120_result().
 */
static int stsafe_a120_identify(struct stsafe_a120_data *data)
{
	int result;

	data->handler.device_type = STSAFE_A120;
	result = stsafe_a120_result(stse_init(&data->handler), "Identification");
	if (result < 0) {
		return result;
	}

	if (data->handler.device_type != STSAFE_A120) {
		LOG_ERR("Not an STSAFE-A120: model %d", (int)data->handler.device_type);
		return -ENODEV;
	}

	return 0;
}

/**
 * @brief Take the device for a call: lock it, power it and initialise STSELib if needed.
 *
 * On success the caller must release the device with stsafe_a120_release().
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval 0  The device is ready for the call.
 * @retval <0 Error from power management or from the initialisation of STSELib. The device is
 *            released.
 */
static int stsafe_a120_acquire(const struct device *dev)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	(void)k_mutex_lock(&data->lock, K_FOREVER);

	result = pm_device_runtime_get(dev);
	if (result < 0) {
		LOG_ERR("Cannot power the device (%d)", result);
		(void)k_mutex_unlock(&data->lock);
		return result;
	}

	if (!data->identified) {
		result = stsafe_a120_identify(data);
		if (result < 0) {
			(void)pm_device_runtime_put(dev);
			(void)k_mutex_unlock(&data->lock);
			return result;
		}
		data->identified = true;
	}

	return 0;
}

/**
 * @brief Release the device taken by stsafe_a120_acquire().
 *
 * @param dev STSAFE-A120 device.
 */
static void stsafe_a120_release(const struct device *dev)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	result = pm_device_runtime_put(dev);
	if (result < 0) {
		LOG_ERR("Cannot release the power of the device (%d)", result);
	}

	(void)k_mutex_unlock(&data->lock);
}

/**
 * @brief Read bytes of a data zone, the device taken.
 *
 * @param data Device data.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param[out] buffer Bytes read.
 * @param length Number of bytes, 1 to 65535, ending at most at offset 65535.
 *
 * @return 0 on success, or the error of stsafe_a120_result().
 */
static int stsafe_a120_read_zone_taken(struct stsafe_a120_data *data, uint8_t zone, uint16_t offset,
				       void *buffer, uint16_t length)
{
	return stsafe_a120_result(
		stse_data_storage_read_data_zone(&data->handler, zone, offset, buffer, length,
						 STSAFE_A120_READ_CHUNK_SIZE, STSE_NO_PROT),
		"Read");
}

/**
 * @brief Driver API: send a message to the device and read it back.
 *
 * @param dev STSAFE-A120 device.
 * @param message Message to send.
 * @param[out] echoed_message Message returned by the device.
 * @param length Length of the message.
 *
 * @return See stsafe_a120_echo().
 */
static int stsafe_a120_api_echo(const struct device *dev, const uint8_t *message,
				uint8_t *echoed_message, size_t length)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	if ((length == 0U) || (length > STSAFE_A120_ECHO_SIZE_MAX)) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	/* STSELib does not write the message: its parameter is not const only. */
	result = stsafe_a120_result(stse_device_echo(&data->handler, (uint8_t *)message,
						     echoed_message, (uint16_t)length),
				    "Echo");

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: read the serial number of the device.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] serial_number Serial number.
 *
 * @return See stsafe_a120_read_serial_number().
 */
static int stsafe_a120_api_read_serial_number(const struct device *dev, uint8_t *serial_number)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_read_zone_taken(data, STSAFE_A120_CERTIFICATE_ZONE,
					     STSAFE_A120_SERIAL_NUMBER_OFFSET, serial_number,
					     STSAFE_A120_SERIAL_NUMBER_SIZE);

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: read bytes of a data zone.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param[out] buffer Bytes read.
 * @param length Number of bytes.
 *
 * @return See stsafe_a120_read_zone().
 */
static int stsafe_a120_api_read_zone(const struct device *dev, uint8_t zone, uint16_t offset,
				     void *buffer, size_t length)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	/* The offsets of the chunks are 16-bit: no zone goes beyond offset 65535. */
	if ((length == 0U) || (length > (UINT16_MAX + 1U - offset))) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_read_zone_taken(data, zone, offset, buffer, (uint16_t)length);

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Power management action.
 *
 * TURN_ON and TURN_OFF come from the power domain, when it has switched the supply on or is
 * about to switch it off. RESET is already low then: driven at initialisation and on suspend.
 * RESUME releases RESET and waits for tI2C_READY. SUSPEND drives RESET low.
 *
 * @param dev STSAFE-A120 device.
 * @param action Power management action.
 *
 * @retval 0        Success.
 * @retval -ENOTSUP Unsupported action.
 * @retval <0       Error from the GPIO driver.
 */
static int stsafe_a120_pm_action(const struct device *dev, enum pm_device_action action)
{
	const struct stsafe_a120_configuration *configuration = dev->config;
	int result;

	switch (action) {
	case PM_DEVICE_ACTION_TURN_ON:
	case PM_DEVICE_ACTION_TURN_OFF:
		return 0;
	case PM_DEVICE_ACTION_RESUME:
		result = gpio_pin_set_dt(&configuration->reset, 0);
		if (result < 0) {
			LOG_ERR("Cannot release RESET (%d)", result);
			return result;
		}
		k_sleep(K_MSEC(STSAFE_A120_I2C_READY_TIME_MS));
		return 0;
	case PM_DEVICE_ACTION_SUSPEND:
		result = gpio_pin_set_dt(&configuration->reset, 1);
		if (result < 0) {
			LOG_ERR("Cannot drive RESET low (%d)", result);
		}
		return result;
	default:
		return -ENOTSUP;
	}
}

/**
 * @brief Initialise the device.
 *
 * Prepares the STSELib handler and drives RESET low before the supply can be switched on. Does no
 * I2C transfer.
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval 0       Success.
 * @retval -ENODEV The I2C bus or the RESET GPIO controller is not ready.
 * @retval <0      Error from the GPIO driver or from power management.
 */
static int stsafe_a120_init(const struct device *dev)
{
	const struct stsafe_a120_configuration *configuration = dev->config;
	struct stsafe_a120_data *data = dev->data;
	int result;

	if (!i2c_is_ready_dt(&configuration->i2c)) {
		LOG_ERR("I2C bus not ready");
		return -ENODEV;
	}

	if (!gpio_is_ready_dt(&configuration->reset)) {
		LOG_ERR("RESET GPIO not ready");
		return -ENODEV;
	}

	(void)k_mutex_init(&data->lock);
	(void)stse_set_default_handler_value(&data->handler);
	data->handler.io.busID = STSAFE_A120_BUS_IDENTIFIER;
	data->handler.io.Devaddr = (uint8_t)configuration->i2c.addr;
	data->handler.io.BusSpeed = configuration->bus_speed_khz;
	data->identified = false;

	result = gpio_pin_configure_dt(&configuration->reset, GPIO_OUTPUT_ACTIVE);
	if (result < 0) {
		return result;
	}

	return pm_device_driver_init(dev, stsafe_a120_pm_action);
}

static DEVICE_API(stsafe_a120, stsafe_a120_api) = {
	.echo = stsafe_a120_api_echo,
	.read_serial_number = stsafe_a120_api_read_serial_number,
	.read_zone = stsafe_a120_api_read_zone,
};

#define STSAFE_A120_DEFINE(inst)                                                                   \
	BUILD_ASSERT(!STSAFE_A120_BUS_STATE_HAS_PULL_UP(DT_INST_BUS(inst), 0) &&                   \
			     !STSAFE_A120_BUS_STATE_HAS_PULL_UP(DT_INST_BUS(inst), 1),             \
		     "st,stsafe-a120: the I2C pins must have no internal pull-up, which would "    \
		     "power the device while its supply is off");                                  \
                                                                                                   \
	static const struct stsafe_a120_configuration stsafe_a120_configuration_##inst = {         \
		.i2c = I2C_DT_SPEC_INST_GET(inst),                                                 \
		.reset = GPIO_DT_SPEC_INST_GET(inst, reset_gpios),                                 \
		.bus_speed_khz = DT_PROP_OR(DT_INST_BUS(inst), clock_frequency,                    \
					    STSAFE_A120_DEFAULT_BUS_SPEED_HZ) /                    \
				 1000U,                                                            \
	};                                                                                         \
                                                                                                   \
	static struct stsafe_a120_data stsafe_a120_data_##inst;                                    \
                                                                                                   \
	PM_DEVICE_DT_INST_DEFINE(inst, stsafe_a120_pm_action);                                     \
                                                                                                   \
	DEVICE_DT_INST_DEFINE(inst, stsafe_a120_init, PM_DEVICE_DT_INST_GET(inst),                 \
			      &stsafe_a120_data_##inst, &stsafe_a120_configuration_##inst,         \
			      POST_KERNEL, CONFIG_TESSERA_STSAFE_A120_INIT_PRIORITY,               \
			      &stsafe_a120_api);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(STSAFE_A120_DEFINE)
