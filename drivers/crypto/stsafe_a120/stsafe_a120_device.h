/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief STSAFE-A120 driver, internal: the state of a device and the steps of an API call, shared
 * by the sources of the driver.
 *
 * stsafe_a120.c defines them.
 *
 * An API call takes the device with stsafe_a120_acquire(), runs its commands, converts the status
 * of each one with stsafe_a120_complete(), and releases the device with stsafe_a120_release().
 */

#ifndef TESSERA_DRIVERS_CRYPTO_STSAFE_A120_DEVICE_H_
#define TESSERA_DRIVERS_CRYPTO_STSAFE_A120_DEVICE_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>

#include <tessera/drivers/provisioning_data.h>

#include "core/stse_device.h"
#include "core/stse_generic_typedef.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Constant configuration of one device, from the devicetree. */
struct stsafe_a120_configuration {
	/** I2C bus and device address. */
	struct i2c_dt_spec i2c;
	/** Active-low RESET line. */
	struct gpio_dt_spec reset;
	/** Bus speed in kilohertz, for STSELib: the platform layer ignores it. */
	uint16_t bus_speed_khz;
};

/** State of the host session with the device. */
enum stsafe_a120_session_state {
	/** The MAC sequence counter must be read from the device: after boot or a failed call. */
	STSAFE_A120_SESSION_UNKNOWN,
	/** Open: the counter of the device is known. */
	STSAFE_A120_SESSION_OPEN,
	/** The device holds no host keys. */
	STSAFE_A120_SESSION_NOT_PAIRED,
	/** Stopped until the next boot: C-MACs refused in a row, or host keys not AES-128. */
	STSAFE_A120_SESSION_STOPPED,
};

/** Run-time state of one device. */
struct stsafe_a120_data {
	/** Serialises the calls: STSELib and its platform layer have a single user. */
	struct k_mutex lock;
	/** STSELib handler of the device. */
	stse_Handler_t handler;
	/** STSELib is initialised: device identified and access conditions read. */
	bool identified;
	/** Host session of STSELib: MAC sequence counter, and pointers to host_keys. */
	stse_session_t session;
	/** State of the host session. */
	enum stsafe_a120_session_state session_state;
	/** Counter of the open session at the start of the call. */
	uint32_t counter_at_start;
	/** C-MACs refused in a row by the device. */
	unsigned int consecutive_c_mac_refusals;
	/** Host keys from the provisioning data, loaded for a call and erased at its end. */
	uint8_t host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE];
	/** The host keys are loaded for the current call. */
	bool host_keys_loaded;
};

/**
 * @brief Take the device for a call: lock it, power it and initialise STSELib if needed.
 *
 * Then loads the host keys and prepares the host session. On success the caller must release the
 * device with stsafe_a120_release().
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval 0  The device is ready for the call.
 * @retval <0 Error from power management or from the initialisation of STSELib. The device is
 *            released.
 */
int stsafe_a120_acquire(const struct device *dev);

/**
 * @brief Release the device taken by stsafe_a120_acquire(): erase the host keys, then release
 * the power and the lock.
 *
 * @param dev STSAFE-A120 device.
 */
void stsafe_a120_release(const struct device *dev);

/**
 * @brief Complete a command of a call: follow the host session, then convert the status of
 * STSELib into an error number.
 *
 * A failed call leaves the counter of the device unknown: the device may have counted a command
 * whose response was lost, so the next call reads the counter again. A valid C-MAC (the counter
 * moved during a successful call) restarts the count of refused C-MACs; too many refusals in a
 * row, or a blocked host MAC key, stop the session until the next boot.
 *
 * @param data Device data.
 * @param status Status returned by STSELib.
 * @param operation Name of the operation, for the log.
 *
 * @retval 0        Success.
 * @retval -EACCES  Access condition not satisfied, command not authorised, key usage forbidden by
 *                  its slot, or host session refused or not open.
 * @retval -ENOENT  No such entry.
 * @retval -EINVAL  Inconsistent command data, wrong zone type, value out of range or beyond a
 *                  boundary.
 * @retval -ENOTSUP Command not supported by the device.
 * @retval -EBADMSG Corrupted response.
 * @retval -ENODEV  The device is not an STSAFE-A120.
 * @retval -EIO     Any other status.
 */
int stsafe_a120_complete(struct stsafe_a120_data *data, stse_ReturnCode_t status,
			 const char *operation);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_CRYPTO_STSAFE_A120_DEVICE_H_ */
