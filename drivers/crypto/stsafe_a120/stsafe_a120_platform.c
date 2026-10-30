/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 driver: platform layer of STSELib, the STSAFE-A middleware of STMicroelectronics
 * ("core/stse_platform.h" of STSELib). It holds the platform functions of the services in use:
 * I2C, delay, CRC and power. A service that needs host-side cryptography comes with its own.
 *
 * I2C. STSELib sends a request and reads a response in pieces: a start with the length of the I2C
 * transaction, then the elements of the frame. The device takes a frame as one I2C transaction,
 * so the pieces are gathered in a buffer: a request is written when its last piece arrives, and a
 * response is read whole at its start, then handed out piece by piece. STSELib reads each response
 * twice: its first bytes, to learn its length, then the whole response.
 *
 * Errors. A transfer that the device does not acknowledge (-EIO) is reported as
 * STSE_PLATFORM_BUS_ACK_ERROR, which STSELib retries: the device refuses its address while it
 * processes a command and when it wakes from standby. A transfer refused because the device is not
 * active is reported as STSE_PLATFORM_POWER_ERROR, which STSELib does not retry.
 *
 * One device, on bus identifier 0. The I2C speed passed by STSELib is ignored: the bus runs at the
 * clock-frequency of its devicetree node. The caller holds a power reference and the lock of the
 * driver for the whole command, so the buffer has a single user.
 *
 * Power. stse_platform_power_on() and stse_platform_power_off() take and release a device runtime
 * power management reference. The driver does not call stse_device_power_on() of STSELib: it waits
 * a fixed boot time of 10 ms, shorter than tI2C_READY (20 ms maximum), and does not drive RESET.
 */

#define DT_DRV_COMPAT st_stsafe_a120

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/util.h>

#include "core/stse_frame.h"
#include "core/stse_platform.h"
#include "services/stsafea/stsafea_commands.h"

#include "stsafe_a120_bus.h"

BUILD_ASSERT(DT_NUM_INST_STATUS_OKAY(DT_DRV_COMPAT) == 1,
	     "st,stsafe-a120: the platform layer of STSELib supports one device");

/* Bus identifier of the device in STSELib. */
#define STSAFE_A120_PLATFORM_BUS_IDENTIFIER 0U

/* I2C address of the device. */
#define STSAFE_A120_PLATFORM_ADDRESS DT_INST_REG_ADDR(0)

/* Longest I2C transaction: a response of the longest frame, with its length and its CRC. */
#define STSAFE_A120_PLATFORM_TRANSACTION_SIZE_MAX                                                  \
	(STSE_FRAME_LENGTH_SIZE + STSAFEA_MAX_FRAME_LENGTH_A120 + STSE_FRAME_CRC_SIZE)

/* CRC of the frames, CRC-16/X-25: polynomial 0x1021 reflected, seed and final XOR 0xFFFF. */
#define STSAFE_A120_PLATFORM_CRC_SEED      0xFFFFU
#define STSAFE_A120_PLATFORM_CRC_FINAL_XOR 0xFFFFU

/** I2C transaction gathered (request) or read (response) by the platform layer. */
struct stsafe_a120_platform_transaction {
	/** Bytes of the transaction. */
	uint8_t data[STSAFE_A120_PLATFORM_TRANSACTION_SIZE_MAX];
	/** Length of the transaction, given at its start. */
	size_t length;
	/** Bytes gathered or handed out so far. */
	size_t offset;
};

/* The device. */
static const struct device *const stsafe_a120_platform_device = DEVICE_DT_GET(DT_DRV_INST(0));

/* Transaction in progress. */
static struct stsafe_a120_platform_transaction stsafe_a120_platform_transaction;

/* CRC accumulated so far, before the final XOR. */
static uint16_t stsafe_a120_platform_crc;

/**
 * @brief Check the bus identifier and the address of a platform call.
 *
 * @param bus_identifier Bus identifier given by STSELib.
 * @param device_address I2C address given by STSELib.
 *
 * @retval true  They designate the device.
 * @retval false They do not.
 */
static bool stsafe_a120_platform_is_device(uint8_t bus_identifier, uint8_t device_address)
{
	return (bus_identifier == STSAFE_A120_PLATFORM_BUS_IDENTIFIER) &&
	       (device_address == STSAFE_A120_PLATFORM_ADDRESS);
}

/**
 * @brief Convert the result of a frame transfer.
 *
 * @param result Result of stsafe_a120_send() or stsafe_a120_receive().
 *
 * @retval STSE_OK                     Success.
 * @retval STSE_PLATFORM_BUS_ACK_ERROR The device did not acknowledge (-EIO). STSELib retries.
 * @retval STSE_PLATFORM_POWER_ERROR   The device is not active (-EPERM).
 * @retval STSE_PLATFORM_BUS_ERR       Any other error of the I2C driver.
 */
static stse_ReturnCode_t stsafe_a120_platform_transfer_result(int result)
{
	switch (result) {
	case 0:
		return STSE_OK;
	case -EIO:
		return STSE_PLATFORM_BUS_ACK_ERROR;
	case -EPERM:
		return STSE_PLATFORM_POWER_ERROR;
	default:
		return STSE_PLATFORM_BUS_ERR;
	}
}

/**
 * @brief Start a transaction of the given length.
 *
 * @param length Length of the transaction in bytes.
 *
 * @retval STSE_OK                  Success.
 * @retval STSE_PLATFORM_BUFFER_ERR Longer than the longest transaction.
 */
static stse_ReturnCode_t stsafe_a120_platform_start(uint16_t length)
{
	struct stsafe_a120_platform_transaction *transaction = &stsafe_a120_platform_transaction;

	transaction->length = 0;
	transaction->offset = 0;

	if (length > sizeof(transaction->data)) {
		return STSE_PLATFORM_BUFFER_ERR;
	}
	transaction->length = length;

	return STSE_OK;
}

/**
 * @brief Append an element to the request in progress.
 *
 * @param element Bytes of the element.
 * @param element_size Number of bytes.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_BUFFER_ERR        Beyond the length given at the start of the request.
 * @retval STSE_PLATFORM_INVALID_PARAMETER No bytes given for a non-empty element.
 */
static stse_ReturnCode_t stsafe_a120_platform_gather(const uint8_t *element, uint16_t element_size)
{
	struct stsafe_a120_platform_transaction *transaction = &stsafe_a120_platform_transaction;

	if (element_size > (transaction->length - transaction->offset)) {
		return STSE_PLATFORM_BUFFER_ERR;
	}
	if (element_size == 0U) {
		return STSE_OK;
	}
	if (element == NULL) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	memcpy(&transaction->data[transaction->offset], element, element_size);
	transaction->offset += element_size;

	return STSE_OK;
}

/**
 * @brief Hand out the next element of the response read.
 *
 * @param[out] element Bytes of the element, or NULL to skip them.
 * @param element_size Number of bytes.
 *
 * @retval STSE_OK                  Success.
 * @retval STSE_PLATFORM_BUFFER_ERR Beyond the end of the response read.
 */
static stse_ReturnCode_t stsafe_a120_platform_hand_out(uint8_t *element, uint16_t element_size)
{
	struct stsafe_a120_platform_transaction *transaction = &stsafe_a120_platform_transaction;

	if (element_size > (transaction->length - transaction->offset)) {
		return STSE_PLATFORM_BUFFER_ERR;
	}
	if (element != NULL) {
		memcpy(element, &transaction->data[transaction->offset], element_size);
	}
	transaction->offset += element_size;

	return STSE_OK;
}

/**
 * @brief Initialise the delays. Nothing to do: delays use the kernel.
 *
 * @retval STSE_OK Always.
 */
stse_ReturnCode_t stse_platform_delay_init(void)
{
	return STSE_OK;
}

/**
 * @brief Wait.
 *
 * @param delay_ms Delay in milliseconds.
 */
void stse_platform_Delay_ms(uint16_t delay_ms)
{
	k_msleep(delay_ms);
}

/**
 * @brief Initialise the power control. Nothing to do: the driver owns the supply and RESET.
 *
 * @retval STSE_OK Always.
 */
stse_ReturnCode_t stse_platform_power_init(void)
{
	return STSE_OK;
}

/**
 * @brief Power the device: take a device runtime power management reference.
 *
 * The device is active when the call returns: powered, out of reset and past tI2C_READY.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device.
 * @retval STSE_PLATFORM_POWER_ERROR       The device could not be powered.
 */
stse_ReturnCode_t stse_platform_power_on(uint8_t bus_identifier, uint8_t device_address)
{
	if (!stsafe_a120_platform_is_device(bus_identifier, device_address)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	return (pm_device_runtime_get(stsafe_a120_platform_device) < 0) ? STSE_PLATFORM_POWER_ERROR
									: STSE_OK;
}

/**
 * @brief Release the power of the device: release a device runtime power management reference.
 *
 * The supply is switched off when no other reference is held.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device.
 * @retval STSE_PLATFORM_POWER_ERROR       No reference held, or the device could not be suspended.
 */
stse_ReturnCode_t stse_platform_power_off(uint8_t bus_identifier, uint8_t device_address)
{
	if (!stsafe_a120_platform_is_device(bus_identifier, device_address)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	return (pm_device_runtime_put(stsafe_a120_platform_device) < 0) ? STSE_PLATFORM_POWER_ERROR
									: STSE_OK;
}

/**
 * @brief Initialise the CRC computation. Nothing to do: the CRC is computed in software.
 *
 * @retval STSE_OK Always.
 */
stse_ReturnCode_t stse_platform_crc16_init(void)
{
	return STSE_OK;
}

/**
 * @brief Compute the CRC of a buffer, and start a new accumulation with it.
 *
 * @param buffer Bytes.
 * @param length Number of bytes.
 *
 * @return CRC-16/X-25 of the bytes.
 */
uint16_t stse_platform_Crc16_Calculate(uint8_t *buffer, uint16_t length)
{
	stsafe_a120_platform_crc = crc16_ccitt(STSAFE_A120_PLATFORM_CRC_SEED, buffer, length);

	return stsafe_a120_platform_crc ^ STSAFE_A120_PLATFORM_CRC_FINAL_XOR;
}

/**
 * @brief Accumulate the bytes of a buffer into the CRC of the previous calls.
 *
 * @param buffer Bytes.
 * @param length Number of bytes.
 *
 * @return CRC-16/X-25 of all the bytes since the last stse_platform_Crc16_Calculate().
 */
uint16_t stse_platform_Crc16_Accumulate(uint8_t *buffer, uint16_t length)
{
	stsafe_a120_platform_crc = crc16_ccitt(stsafe_a120_platform_crc, buffer, length);

	return stsafe_a120_platform_crc ^ STSAFE_A120_PLATFORM_CRC_FINAL_XOR;
}

/**
 * @brief Initialise the host-side cryptography. Nothing to do: no service in use needs it.
 *
 * @retval STSE_OK Always.
 */
stse_ReturnCode_t stse_platform_crypto_init(void)
{
	return STSE_OK;
}

/**
 * @brief Initialise the host-side random numbers. Nothing to do: no service in use needs them.
 *
 * @retval STSE_OK Always.
 */
stse_ReturnCode_t stse_platform_generate_random_init(void)
{
	return STSE_OK;
}

/**
 * @brief Initialise the I2C bus. Nothing to do: the driver checks at initialisation that the bus
 * is ready.
 *
 * @param bus_identifier Bus identifier of the device.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the bus of the device.
 */
stse_ReturnCode_t stse_platform_i2c_init(uint8_t bus_identifier)
{
	return (bus_identifier == STSAFE_A120_PLATFORM_BUS_IDENTIFIER)
		       ? STSE_OK
		       : STSE_PLATFORM_INVALID_PARAMETER;
}

/**
 * @brief Wake the device. Nothing to do: STSELib calls it for the STSAFE-L only. The STSAFE-A120
 * wakes from standby on a START condition that it does not acknowledge, and STSELib retries.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 * @param speed I2C speed, unused.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device.
 */
stse_ReturnCode_t stse_platform_i2c_wake(uint8_t bus_identifier, uint8_t device_address,
					 uint16_t speed)
{
	ARG_UNUSED(speed);

	return stsafe_a120_platform_is_device(bus_identifier, device_address)
		       ? STSE_OK
		       : STSE_PLATFORM_INVALID_PARAMETER;
}

/**
 * @brief Start a request.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 * @param speed I2C speed, unused.
 * @param frame_length Length of the request in bytes, CRC included.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device.
 * @retval STSE_PLATFORM_BUFFER_ERR        Longer than the longest transaction.
 */
stse_ReturnCode_t stse_platform_i2c_send_start(uint8_t bus_identifier, uint8_t device_address,
					       uint16_t speed, uint16_t frame_length)
{
	ARG_UNUSED(speed);

	if (!stsafe_a120_platform_is_device(bus_identifier, device_address)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	return stsafe_a120_platform_start(frame_length);
}

/**
 * @brief Append an element to the request.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 * @param speed I2C speed, unused.
 * @param element Bytes of the element.
 * @param element_size Number of bytes.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device, or no bytes for a non-empty element.
 * @retval STSE_PLATFORM_BUFFER_ERR        Beyond the length given at the start of the request.
 */
stse_ReturnCode_t stse_platform_i2c_send_continue(uint8_t bus_identifier, uint8_t device_address,
						  uint16_t speed, uint8_t *element,
						  uint16_t element_size)
{
	ARG_UNUSED(speed);

	if (!stsafe_a120_platform_is_device(bus_identifier, device_address)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	return stsafe_a120_platform_gather(element, element_size);
}

/**
 * @brief Append the last element to the request and write the request to the device.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 * @param speed I2C speed, unused.
 * @param element Bytes of the last element.
 * @param element_size Number of bytes.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device, or no bytes for a non-empty element.
 * @retval STSE_PLATFORM_BUFFER_ERR        The elements do not fill the length given at the start
 *                                         of the request. Nothing is written.
 * @retval STSE_PLATFORM_BUS_ACK_ERROR     The device did not acknowledge.
 * @retval STSE_PLATFORM_POWER_ERROR       The device is not active.
 * @retval STSE_PLATFORM_BUS_ERR           Other error of the I2C driver.
 */
stse_ReturnCode_t stse_platform_i2c_send_stop(uint8_t bus_identifier, uint8_t device_address,
					      uint16_t speed, uint8_t *element,
					      uint16_t element_size)
{
	struct stsafe_a120_platform_transaction *transaction = &stsafe_a120_platform_transaction;
	stse_ReturnCode_t result;

	ARG_UNUSED(speed);

	if (!stsafe_a120_platform_is_device(bus_identifier, device_address)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	result = stsafe_a120_platform_gather(element, element_size);
	if (result != STSE_OK) {
		return result;
	}
	if (transaction->offset != transaction->length) {
		return STSE_PLATFORM_BUFFER_ERR;
	}

	return stsafe_a120_platform_transfer_result(stsafe_a120_send(
		stsafe_a120_platform_device, transaction->data, transaction->length));
}

/**
 * @brief Read a response from the device.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 * @param speed I2C speed, unused.
 * @param frame_length Number of bytes to read.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device.
 * @retval STSE_PLATFORM_BUFFER_ERR        Longer than the longest transaction. Nothing is read.
 * @retval STSE_PLATFORM_BUS_ACK_ERROR     The device did not acknowledge: it is processing a
 *                                         command, or waking from standby.
 * @retval STSE_PLATFORM_POWER_ERROR       The device is not active.
 * @retval STSE_PLATFORM_BUS_ERR           Other error of the I2C driver.
 */
stse_ReturnCode_t stse_platform_i2c_receive_start(uint8_t bus_identifier, uint8_t device_address,
						  uint16_t speed, uint16_t frame_length)
{
	struct stsafe_a120_platform_transaction *transaction = &stsafe_a120_platform_transaction;
	stse_ReturnCode_t result;

	ARG_UNUSED(speed);

	if (!stsafe_a120_platform_is_device(bus_identifier, device_address)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	result = stsafe_a120_platform_start(frame_length);
	if (result != STSE_OK) {
		return result;
	}

	result = stsafe_a120_platform_transfer_result(stsafe_a120_receive(
		stsafe_a120_platform_device, transaction->data, transaction->length));
	if (result != STSE_OK) {
		/* Nothing to hand out. */
		transaction->length = 0;
	}

	return result;
}

/**
 * @brief Hand out the next element of the response.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 * @param speed I2C speed, unused.
 * @param[out] element Bytes of the element, or NULL to skip them.
 * @param element_size Number of bytes.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device.
 * @retval STSE_PLATFORM_BUFFER_ERR        Beyond the end of the response read.
 */
stse_ReturnCode_t stse_platform_i2c_receive_continue(uint8_t bus_identifier, uint8_t device_address,
						     uint16_t speed, uint8_t *element,
						     uint16_t element_size)
{
	ARG_UNUSED(speed);

	if (!stsafe_a120_platform_is_device(bus_identifier, device_address)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	return stsafe_a120_platform_hand_out(element, element_size);
}

/**
 * @brief Hand out the last element of the response.
 *
 * @param bus_identifier Bus identifier of the device.
 * @param device_address I2C address of the device.
 * @param speed I2C speed, unused.
 * @param[out] element Bytes of the element, or NULL to skip them.
 * @param element_size Number of bytes.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Not the device.
 * @retval STSE_PLATFORM_BUFFER_ERR        Beyond the end of the response read.
 */
stse_ReturnCode_t stse_platform_i2c_receive_stop(uint8_t bus_identifier, uint8_t device_address,
						 uint16_t speed, uint8_t *element,
						 uint16_t element_size)
{
	ARG_UNUSED(speed);

	if (!stsafe_a120_platform_is_device(bus_identifier, device_address)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	return stsafe_a120_platform_hand_out(element, element_size);
}
