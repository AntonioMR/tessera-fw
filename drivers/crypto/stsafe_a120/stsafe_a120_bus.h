/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief STSAFE-A120 driver, internal: frame transfers on the I2C bus, for the platform layer of
 * the secure element middleware, and access to the state of the driver for the tests.
 *
 * A command is a request frame sent to the device and a response frame read back after its
 * processing time. The device must stay powered for the whole command, so the transfers do not
 * power it: the caller holds a power management reference (pm_device_runtime_get()) from the
 * request to the response, and the transfers are refused while the device is not active.
 */

#ifndef TESSERA_DRIVERS_CRYPTO_STSAFE_A120_BUS_H_
#define TESSERA_DRIVERS_CRYPTO_STSAFE_A120_BUS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Bus identifier of the device in STSELib: the driver supports one device. */
#define STSAFE_A120_BUS_IDENTIFIER 0U

/**
 * @brief Send a frame to the device.
 *
 * @param dev STSAFE-A120 device.
 * @param frame Frame to send.
 * @param length Length of the frame in bytes.
 *
 * @retval 0      Success.
 * @retval -EPERM The device is not active (not powered or in reset). Nothing is sent.
 * @retval <0     Error from the I2C driver, for example when the device does not acknowledge
 *                its address.
 */
int stsafe_a120_send(const struct device *dev, const uint8_t *frame, size_t length);

/**
 * @brief Read a frame from the device.
 *
 * The device does not acknowledge its address while it processes a command.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] buffer Frame read.
 * @param length Number of bytes to read.
 *
 * @retval 0      Success.
 * @retval -EPERM The device is not active (not powered or in reset). Nothing is read.
 * @retval <0     Error from the I2C driver, for example when the device does not acknowledge
 *                its address.
 */
int stsafe_a120_receive(const struct device *dev, uint8_t *buffer, size_t length);

/**
 * @brief Forget what the driver has learnt about the device, as a reboot would: its
 * identification, the host session and the count of refused C-MACs. For the tests.
 *
 * @param dev STSAFE-A120 device.
 */
void stsafe_a120_forget_device(const struct device *dev);

/**
 * @brief Check whether the driver holds the host keys in memory. For the tests: the keys are
 * erased at the end of each call.
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval true  A byte of the host key buffer is not zero.
 * @retval false The buffer is erased.
 */
bool stsafe_a120_holds_host_keys(const struct device *dev);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_CRYPTO_STSAFE_A120_BUS_H_ */
