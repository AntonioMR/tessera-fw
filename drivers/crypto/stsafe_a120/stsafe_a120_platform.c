/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief STSAFE-A120 driver: platform layer of STSELib, the STSAFE-A middleware of
 * STMicroelectronics ("core/stse_platform.h" of STSELib).
 *
 * It holds the platform functions of the services in use: I2C, delay, CRC, power, and the host-side
 * cryptography of the host session. A service that needs more host-side cryptography comes with its
 * own.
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
 *
 * Host session. The command MAC (C-MAC), the response MAC (R-MAC) and the encrypted command and
 * response data use AES-CMAC, AES-CBC and AES-ECB of the PSA Crypto API, with the host keys that
 * STSELib passes in plain. Each operation imports its key as a volatile PSA key and destroys it at
 * its end, so no key stays in the PSA key store between two operations. STSELib computes a CMAC in
 * pieces (init, append, then compute or verify), one at a time: the computation in progress is
 * kept here. The tag is the full CMAC truncated to the length that STSELib expects (4 bytes for
 * the STSAFE-A120), and a verification compares it in constant time. Blocks are processed one by
 * one through local buffers, because STSELib encrypts and decrypts in place. Local copies of key
 * material and data are erased after use.
 */

/** Devicetree compatible of the STSAFE-A120. */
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

#include <psa/crypto.h>

#include "core/stse_frame.h"
#include "core/stse_platform.h"
#include "services/stsafea/stsafea_commands.h"

#include "stsafe_a120_bus.h"

BUILD_ASSERT(DT_NUM_INST_STATUS_OKAY(DT_DRV_COMPAT) == 1,
	     "st,stsafe-a120: the platform layer of STSELib supports one device");

/** I2C address of the device. */
#define STSAFE_A120_PLATFORM_ADDRESS DT_INST_REG_ADDR(0)

/** Longest I2C transaction: a response of the longest frame, with its length and its CRC. */
#define STSAFE_A120_PLATFORM_TRANSACTION_SIZE_MAX                                                  \
	(STSE_FRAME_LENGTH_SIZE + STSAFEA_MAX_FRAME_LENGTH_A120 + STSE_FRAME_CRC_SIZE)

/** Seed of the CRC of the frames, CRC-16/X-25: polynomial 0x1021 reflected. */
#define STSAFE_A120_PLATFORM_CRC_SEED      0xFFFFU
/** Final XOR of the CRC of the frames. */
#define STSAFE_A120_PLATFORM_CRC_FINAL_XOR 0xFFFFU

/** AES block size. */
#define STSAFE_A120_PLATFORM_AES_BLOCK_SIZE PSA_BLOCK_CIPHER_BLOCK_LENGTH(PSA_KEY_TYPE_AES)
/** Size of a full AES-CMAC tag. */
#define STSAFE_A120_PLATFORM_CMAC_SIZE      STSAFE_A120_PLATFORM_AES_BLOCK_SIZE

/** I2C transaction gathered (request) or read (response) by the platform layer. */
struct stsafe_a120_platform_transaction {
	/** Bytes of the transaction. */
	uint8_t data[STSAFE_A120_PLATFORM_TRANSACTION_SIZE_MAX];
	/** Length of the transaction, given at its start. */
	size_t length;
	/** Bytes gathered or handed out so far. */
	size_t offset;
};

/** AES-CMAC computation in progress, from stse_platform_aes_cmac_init() to its finish. */
struct stsafe_a120_platform_cmac {
	/** PSA MAC operation. */
	psa_mac_operation_t operation;
	/** Volatile PSA key of the computation, PSA_KEY_ID_NULL when none is in progress. */
	psa_key_id_t key;
	/** Length of the tag that STSELib expects, in bytes. */
	size_t tag_size;
};

/** The device. */
static const struct device *const stsafe_a120_platform_device = DEVICE_DT_GET(DT_DRV_INST(0));

/** Transaction in progress. */
static struct stsafe_a120_platform_transaction stsafe_a120_platform_transaction;

/** CRC accumulated so far, before the final XOR. */
static uint16_t stsafe_a120_platform_crc;

/** AES-CMAC computation in progress. */
static struct stsafe_a120_platform_cmac stsafe_a120_platform_cmac;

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
	return (bus_identifier == STSAFE_A120_BUS_IDENTIFIER) &&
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
 * @brief Erase a buffer that held key material or data of the host session.
 *
 * Volatile accesses: the compiler cannot drop the stores to a buffer that is not used again.
 *
 * @param buffer Buffer to erase.
 * @param length Length of the buffer in bytes.
 */
static void stsafe_a120_platform_erase(uint8_t *buffer, size_t length)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0; index < length; index++) {
		byte[index] = 0;
	}
}

/**
 * @brief Compare two byte strings in constant time: the time does not depend on their contents.
 *
 * @param left First byte string.
 * @param right Second byte string.
 * @param length Number of bytes of each.
 *
 * @retval true  The byte strings are equal.
 * @retval false They differ.
 */
static bool stsafe_a120_platform_is_equal(const uint8_t *left, const uint8_t *right, size_t length)
{
	volatile uint8_t difference = 0U;

	for (size_t index = 0; index < length; index++) {
		difference |= left[index] ^ right[index];
	}

	return difference == 0U;
}

/**
 * @brief Check the length of a host key.
 *
 * @param key_length Length of the key in bytes.
 *
 * @retval true  AES-128 or AES-256 key: the host keys of the STSAFE-A120.
 * @retval false Any other length.
 */
static bool stsafe_a120_platform_is_key_length(uint16_t key_length)
{
	return (key_length == STSE_AES_128_KEY_SIZE) || (key_length == STSE_AES_256_KEY_SIZE);
}

/**
 * @brief Import a host key as a volatile PSA key for one operation.
 *
 * @param key Key material.
 * @param key_length Length of the key in bytes: AES-128 or AES-256.
 * @param usage Usage of the key in the operation.
 * @param algorithm Algorithm of the operation.
 * @param[out] key_identifier Identifier of the imported key, to destroy at the end of the
 *                            operation.
 *
 * @return Status of psa_import_key().
 */
static psa_status_t stsafe_a120_platform_import_key(const uint8_t *key, uint16_t key_length,
						    psa_key_usage_t usage,
						    psa_algorithm_t algorithm,
						    psa_key_id_t *key_identifier)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t status;

	psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attributes, PSA_BYTES_TO_BITS(key_length));
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, algorithm);

	status = psa_import_key(&attributes, key, key_length, key_identifier);
	psa_reset_key_attributes(&attributes);

	return status;
}

/**
 * @brief End the AES-CMAC computation in progress, if any: abort it and destroy its key.
 */
static void stsafe_a120_platform_cmac_end(void)
{
	struct stsafe_a120_platform_cmac *cmac = &stsafe_a120_platform_cmac;

	(void)psa_mac_abort(&cmac->operation);
	(void)psa_destroy_key(cmac->key);
	cmac->key = PSA_KEY_ID_NULL;
	cmac->tag_size = 0;
}

/**
 * @brief Finish the AES-CMAC computation in progress and end it.
 *
 * @param[out] tag Full CMAC, STSAFE_A120_PLATFORM_CMAC_SIZE bytes.
 * @param[out] tag_size Length of the tag that STSELib expects, in bytes.
 * @param error Status to return when the computation fails.
 *
 * @retval STSE_OK Success.
 * @retval error   No computation in progress, or PSA failed.
 */
static stse_ReturnCode_t stsafe_a120_platform_cmac_finish(uint8_t *tag, size_t *tag_size,
							  stse_ReturnCode_t error)
{
	struct stsafe_a120_platform_cmac *cmac = &stsafe_a120_platform_cmac;
	psa_status_t status = PSA_ERROR_BAD_STATE;
	size_t length = 0;

	*tag_size = cmac->tag_size;
	if (cmac->key != PSA_KEY_ID_NULL) {
		status = psa_mac_sign_finish(&cmac->operation, tag, STSAFE_A120_PLATFORM_CMAC_SIZE,
					     &length);
	}
	stsafe_a120_platform_cmac_end();

	return ((status == PSA_SUCCESS) && (length == STSAFE_A120_PLATFORM_CMAC_SIZE)) ? STSE_OK
										       : error;
}

/**
 * @brief Encrypt or decrypt whole AES blocks with a host key.
 *
 * The blocks go one by one through local buffers, so the output may be the input (in place).
 *
 * @param algorithm PSA_ALG_CBC_NO_PADDING or PSA_ALG_ECB_NO_PADDING.
 * @param encrypt True to encrypt, false to decrypt.
 * @param key Key material.
 * @param key_length Length of the key in bytes: AES-128 or AES-256.
 * @param initial_value Initial value of CBC, one block. Unused by ECB.
 * @param input Input blocks.
 * @param input_length Length of the input in bytes, a multiple of the block size.
 * @param[out] output Output blocks.
 * @param[in,out] output_length Size of the output buffer in bytes, then length of the output.
 * @param error Status to return when PSA fails.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER Missing buffer, key length, input not made of whole
 *                                         blocks, or output buffer smaller than the input.
 * @retval error                           PSA failed. The output is undefined.
 */
static stse_ReturnCode_t stsafe_a120_platform_cipher(psa_algorithm_t algorithm, bool encrypt,
						     const uint8_t *key, uint16_t key_length,
						     const uint8_t *initial_value,
						     const uint8_t *input, uint16_t input_length,
						     uint8_t *output, uint16_t *output_length,
						     stse_ReturnCode_t error)
{
	psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
	psa_key_id_t key_identifier = PSA_KEY_ID_NULL;
	uint8_t block[STSAFE_A120_PLATFORM_AES_BLOCK_SIZE];
	/* Output of one step: a block, and a block held back by the previous step if any. */
	uint8_t step_output[2U * STSAFE_A120_PLATFORM_AES_BLOCK_SIZE];
	size_t produced = 0;
	size_t step_length = 0;
	psa_status_t status;

	if ((key == NULL) || !stsafe_a120_platform_is_key_length(key_length) || (input == NULL) ||
	    (output == NULL) || (output_length == NULL) ||
	    ((algorithm == PSA_ALG_CBC_NO_PADDING) && (initial_value == NULL)) ||
	    ((input_length % STSAFE_A120_PLATFORM_AES_BLOCK_SIZE) != 0U) ||
	    (*output_length < input_length)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	status = stsafe_a120_platform_import_key(
		key, key_length, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT, algorithm,
		&key_identifier);
	if (status == PSA_SUCCESS) {
		status = encrypt ? psa_cipher_encrypt_setup(&operation, key_identifier, algorithm)
				 : psa_cipher_decrypt_setup(&operation, key_identifier, algorithm);
	}
	if ((status == PSA_SUCCESS) && (algorithm == PSA_ALG_CBC_NO_PADDING)) {
		status = psa_cipher_set_iv(&operation, initial_value,
					   STSAFE_A120_PLATFORM_AES_BLOCK_SIZE);
	}

	for (size_t offset = 0; (status == PSA_SUCCESS) && (offset <= input_length);
	     offset += STSAFE_A120_PLATFORM_AES_BLOCK_SIZE) {
		if (offset < input_length) {
			/* The block is copied before any output is written over it. */
			memcpy(block, &input[offset], sizeof(block));
			status = psa_cipher_update(&operation, block, sizeof(block), step_output,
						   sizeof(step_output), &step_length);
		} else {
			status = psa_cipher_finish(&operation, step_output, sizeof(step_output),
						   &step_length);
		}
		if (status != PSA_SUCCESS) {
			break;
		}
		/* Never more output than input: it only lands on input already copied. */
		if (step_length > (input_length - produced)) {
			status = PSA_ERROR_CORRUPTION_DETECTED;
			break;
		}
		memcpy(&output[produced], step_output, step_length);
		produced += step_length;
	}
	if ((status == PSA_SUCCESS) && (produced != input_length)) {
		status = PSA_ERROR_CORRUPTION_DETECTED;
	}

	(void)psa_cipher_abort(&operation);
	(void)psa_destroy_key(key_identifier);
	stsafe_a120_platform_erase(block, sizeof(block));
	stsafe_a120_platform_erase(step_output, sizeof(step_output));

	if (status != PSA_SUCCESS) {
		return error;
	}
	*output_length = (uint16_t)produced;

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
 * @brief Initialise the host-side cryptography: the PSA Crypto API.
 *
 * psa_crypto_init() may be called again: STSELib calls this function at each identification.
 *
 * @retval STSE_OK                         Success.
 * @retval STSE_PLATFORM_CRYPTO_INIT_ERROR PSA failed to initialise.
 */
stse_ReturnCode_t stse_platform_crypto_init(void)
{
	return (psa_crypto_init() == PSA_SUCCESS) ? STSE_OK : STSE_PLATFORM_CRYPTO_INIT_ERROR;
}

/**
 * @brief Start an AES-CMAC computation.
 *
 * A computation left unfinished by STSELib is abandoned.
 *
 * @param key Key material: the host MAC key.
 * @param key_length Length of the key in bytes: AES-128 or AES-256.
 * @param tag_size Length of the tag expected at the finish, 1 to 16 bytes.
 *
 * @retval STSE_OK                              Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER      Missing key, key length or tag length.
 * @retval STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR PSA failed.
 */
stse_ReturnCode_t stse_platform_aes_cmac_init(const uint8_t *key, uint16_t key_length,
					      uint16_t tag_size)
{
	struct stsafe_a120_platform_cmac *cmac = &stsafe_a120_platform_cmac;
	psa_status_t status;

	stsafe_a120_platform_cmac_end();

	if ((key == NULL) || !stsafe_a120_platform_is_key_length(key_length) || (tag_size == 0U) ||
	    (tag_size > STSAFE_A120_PLATFORM_CMAC_SIZE)) {
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	status = stsafe_a120_platform_import_key(key, key_length, PSA_KEY_USAGE_SIGN_MESSAGE,
						 PSA_ALG_CMAC, &cmac->key);
	if (status == PSA_SUCCESS) {
		status = psa_mac_sign_setup(&cmac->operation, cmac->key, PSA_ALG_CMAC);
	}
	if (status != PSA_SUCCESS) {
		stsafe_a120_platform_cmac_end();
		return STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR;
	}
	cmac->tag_size = tag_size;

	return STSE_OK;
}

/**
 * @brief Append bytes to the AES-CMAC computation in progress.
 *
 * @param input Bytes.
 * @param length Number of bytes.
 *
 * @retval STSE_OK                              Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER      No bytes given for a non-empty input. The
 *                                              computation ends.
 * @retval STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR No computation in progress, or PSA failed. The
 *                                              computation ends.
 */
stse_ReturnCode_t stse_platform_aes_cmac_append(uint8_t *input, uint16_t length)
{
	struct stsafe_a120_platform_cmac *cmac = &stsafe_a120_platform_cmac;

	if ((input == NULL) && (length != 0U)) {
		stsafe_a120_platform_cmac_end();
		return STSE_PLATFORM_INVALID_PARAMETER;
	}
	if ((cmac->key == PSA_KEY_ID_NULL) ||
	    (psa_mac_update(&cmac->operation, input, length) != PSA_SUCCESS)) {
		stsafe_a120_platform_cmac_end();
		return STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR;
	}

	return STSE_OK;
}

/**
 * @brief Finish the AES-CMAC computation in progress and give its tag.
 *
 * @param[out] tag Tag: the CMAC truncated to the length given at the start.
 * @param[out] tag_length Length of the tag in bytes.
 *
 * @retval STSE_OK                              Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER      Missing buffer. The computation ends.
 * @retval STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR No computation in progress, or PSA failed.
 */
stse_ReturnCode_t stse_platform_aes_cmac_compute_finish(uint8_t *tag, uint8_t *tag_length)
{
	uint8_t full_tag[STSAFE_A120_PLATFORM_CMAC_SIZE];
	size_t tag_size = 0;
	stse_ReturnCode_t result;

	if ((tag == NULL) || (tag_length == NULL)) {
		stsafe_a120_platform_cmac_end();
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	result = stsafe_a120_platform_cmac_finish(full_tag, &tag_size,
						  STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR);
	if (result == STSE_OK) {
		memcpy(tag, full_tag, tag_size);
		*tag_length = (uint8_t)tag_size;
	}
	stsafe_a120_platform_erase(full_tag, sizeof(full_tag));

	return result;
}

/**
 * @brief Finish the AES-CMAC computation in progress and check a tag against it.
 *
 * The comparison takes the same time whatever the tag.
 *
 * @param tag Tag to check, of the length given at the start.
 *
 * @retval STSE_OK                             The tag is the CMAC truncated to its length.
 * @retval STSE_PLATFORM_INVALID_PARAMETER     Missing tag. The computation ends.
 * @retval STSE_PLATFORM_AES_CMAC_VERIFY_ERROR Wrong tag, no computation in progress, or PSA
 *                                             failed.
 */
stse_ReturnCode_t stse_platform_aes_cmac_verify_finish(uint8_t *tag)
{
	uint8_t full_tag[STSAFE_A120_PLATFORM_CMAC_SIZE];
	size_t tag_size = 0;
	stse_ReturnCode_t result;

	if (tag == NULL) {
		stsafe_a120_platform_cmac_end();
		return STSE_PLATFORM_INVALID_PARAMETER;
	}

	result = stsafe_a120_platform_cmac_finish(full_tag, &tag_size,
						  STSE_PLATFORM_AES_CMAC_VERIFY_ERROR);
	if ((result == STSE_OK) && !stsafe_a120_platform_is_equal(full_tag, tag, tag_size)) {
		result = STSE_PLATFORM_AES_CMAC_VERIFY_ERROR;
	}
	stsafe_a120_platform_erase(full_tag, sizeof(full_tag));

	return result;
}

/**
 * @brief Encrypt with AES-CBC, without padding: STSELib pads the data itself.
 *
 * @param plaintext Plaintext, whole blocks.
 * @param plaintext_length Length of the plaintext in bytes.
 * @param initial_value Initial value, one block.
 * @param key Key material: the host cipher key.
 * @param key_length Length of the key in bytes: AES-128 or AES-256.
 * @param[out] ciphertext Ciphertext. May be the plaintext buffer.
 * @param[in,out] ciphertext_length Size of the ciphertext buffer in bytes, then length of the
 *                                  ciphertext.
 *
 * @retval STSE_OK                             Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER     Missing buffer, key length, plaintext not made of
 *                                             whole blocks, or ciphertext buffer too small.
 * @retval STSE_PLATFORM_AES_CBC_ENCRYPT_ERROR PSA failed.
 */
stse_ReturnCode_t stse_platform_aes_cbc_enc(const uint8_t *plaintext, uint16_t plaintext_length,
					    uint8_t *initial_value, const uint8_t *key,
					    uint16_t key_length, uint8_t *ciphertext,
					    uint16_t *ciphertext_length)
{
	return stsafe_a120_platform_cipher(PSA_ALG_CBC_NO_PADDING, true, key, key_length,
					   initial_value, plaintext, plaintext_length, ciphertext,
					   ciphertext_length, STSE_PLATFORM_AES_CBC_ENCRYPT_ERROR);
}

/**
 * @brief Decrypt with AES-CBC, without padding: STSELib removes the padding itself.
 *
 * @param ciphertext Ciphertext, whole blocks.
 * @param ciphertext_length Length of the ciphertext in bytes.
 * @param initial_value Initial value, one block.
 * @param key Key material: the host cipher key.
 * @param key_length Length of the key in bytes: AES-128 or AES-256.
 * @param[out] plaintext Plaintext. May be the ciphertext buffer.
 * @param[in,out] plaintext_length Size of the plaintext buffer in bytes, then length of the
 *                                 plaintext.
 *
 * @retval STSE_OK                             Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER     Missing buffer, key length, ciphertext not made of
 *                                             whole blocks, or plaintext buffer too small.
 * @retval STSE_PLATFORM_AES_CBC_DECRYPT_ERROR PSA failed.
 */
stse_ReturnCode_t stse_platform_aes_cbc_dec(const uint8_t *ciphertext, uint16_t ciphertext_length,
					    uint8_t *initial_value, const uint8_t *key,
					    uint16_t key_length, uint8_t *plaintext,
					    uint16_t *plaintext_length)
{
	return stsafe_a120_platform_cipher(PSA_ALG_CBC_NO_PADDING, false, key, key_length,
					   initial_value, ciphertext, ciphertext_length, plaintext,
					   plaintext_length, STSE_PLATFORM_AES_CBC_DECRYPT_ERROR);
}

/**
 * @brief Encrypt with AES-ECB, without padding. STSELib encrypts one block: the initial value of
 * the session encryption.
 *
 * @param plaintext Plaintext, whole blocks.
 * @param plaintext_length Length of the plaintext in bytes.
 * @param key Key material: the host cipher key.
 * @param key_length Length of the key in bytes: AES-128 or AES-256.
 * @param[out] ciphertext Ciphertext. May be the plaintext buffer.
 * @param[in,out] ciphertext_length Size of the ciphertext buffer in bytes, then length of the
 *                                  ciphertext.
 *
 * @retval STSE_OK                             Success.
 * @retval STSE_PLATFORM_INVALID_PARAMETER     Missing buffer, key length, plaintext not made of
 *                                             whole blocks, or ciphertext buffer too small.
 * @retval STSE_PLATFORM_AES_ECB_ENCRYPT_ERROR PSA failed.
 */
stse_ReturnCode_t stse_platform_aes_ecb_enc(const uint8_t *plaintext, uint16_t plaintext_length,
					    const uint8_t *key, uint16_t key_length,
					    uint8_t *ciphertext, uint16_t *ciphertext_length)
{
	return stsafe_a120_platform_cipher(PSA_ALG_ECB_NO_PADDING, true, key, key_length, NULL,
					   plaintext, plaintext_length, ciphertext,
					   ciphertext_length, STSE_PLATFORM_AES_ECB_ENCRYPT_ERROR);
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
	return (bus_identifier == STSAFE_A120_BUS_IDENTIFIER) ? STSE_OK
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
