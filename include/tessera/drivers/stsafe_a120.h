/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 driver: the secure element of STMicroelectronics on I2C (devicetree compatible
 * "st,stsafe-a120"), through STSELib, the STSAFE-A middleware of STMicroelectronics.
 *
 * - Power: the supply of the device is switched by device runtime power management. Each call
 *   powers the device and switches it off again, unless the caller holds a
 *   pm_device_runtime_get() reference, which keeps it powered between calls. A power-up takes at
 *   least the supply rise time and tI2C_READY (21 ms), and waits for the discharge of the
 *   previous power-off. Without runtime power management the device is always powered.
 * - Identification: the first call after boot identifies the device and reads the access
 *   conditions of its commands. Device initialisation does no I2C transfer. When the
 *   identification fails, the call returns its error and the next call tries again.
 * - Timing: each call waits for the responses of the device, which it polls: from 2 ms for Echo to
 *   about 25 ms for a Read.
 * - Concurrency: the calls on one device are serialised.
 *
 * Errors common to every call:
 * - -EIO: the device does not answer after every retry, a bus error, or the device reports an
 *   error other than those of each call.
 * - -EBADMSG: a response is corrupted: wrong CRC, or inconsistent length.
 * - -ENODEV: the device is not an STSAFE-A120. STSELib v1.1.11 also reports this error when the
 *   device does not answer its identification.
 */

#ifndef TESSERA_DRIVERS_STSAFE_A120_H_
#define TESSERA_DRIVERS_STSAFE_A120_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Largest message of stsafe_a120_echo(), in bytes: the limit of STSELib for the STSAFE-A120. */
#define STSAFE_A120_ECHO_SIZE_MAX 750U

/** Size of the serial number of the device, in bytes. */
#define STSAFE_A120_SERIAL_NUMBER_SIZE 11U

/** Data zone that holds the device certificate. */
#define STSAFE_A120_CERTIFICATE_ZONE 0U

/**
 * @cond INTERNAL_HIDDEN
 *
 * Driver API. Use the functions below instead.
 */

typedef int (*stsafe_a120_echo_t)(const struct device *dev, const uint8_t *message,
				  uint8_t *echoed_message, size_t length);
typedef int (*stsafe_a120_read_serial_number_t)(const struct device *dev, uint8_t *serial_number);
typedef int (*stsafe_a120_read_zone_t)(const struct device *dev, uint8_t zone, uint16_t offset,
				       void *buffer, size_t length);

__subsystem struct stsafe_a120_driver_api {
	stsafe_a120_echo_t echo;
	stsafe_a120_read_serial_number_t read_serial_number;
	stsafe_a120_read_zone_t read_zone;
};

/** @endcond */

/**
 * @brief Send a message to the device and read it back.
 *
 * Checks the communication with the device.
 *
 * @param dev STSAFE-A120 device.
 * @param message Message to send.
 * @param[out] echoed_message Message returned by the device.
 * @param length Length of the message, 1 to STSAFE_A120_ECHO_SIZE_MAX bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL Length out of range.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_echo(const struct device *dev, const uint8_t *message,
				   uint8_t *echoed_message, size_t length)
{
	return DEVICE_API_GET(stsafe_a120, dev)->echo(dev, message, echoed_message, length);
}

/**
 * @brief Read the serial number of the device.
 *
 * The serial number of the device certificate, in the certificate zone at offset 15, which
 * STSELib reads as the device identifier.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] serial_number Serial number, STSAFE_A120_SERIAL_NUMBER_SIZE bytes.
 *
 * @retval 0       Success.
 * @retval -EACCES The certificate zone is not readable.
 * @retval -ENOENT The device has no certificate zone.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_read_serial_number(const struct device *dev, uint8_t *serial_number)
{
	return DEVICE_API_GET(stsafe_a120, dev)->read_serial_number(dev, serial_number);
}

/**
 * @brief Read bytes of a data zone.
 *
 * A long read is split into several Read commands.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param[out] buffer Bytes read.
 * @param length Number of bytes, at least 1.
 *
 * @retval 0       Success.
 * @retval -EINVAL Length 0, or the range goes beyond the end of the zone.
 * @retval -EACCES The access condition of the zone is not satisfied: for example a zone protected
 *                 by the host session, which the driver does not open.
 * @retval -ENOENT No such zone.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_read_zone(const struct device *dev, uint8_t zone, uint16_t offset,
					void *buffer, size_t length)
{
	return DEVICE_API_GET(stsafe_a120, dev)->read_zone(dev, zone, offset, buffer, length);
}

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_STSAFE_A120_H_ */
