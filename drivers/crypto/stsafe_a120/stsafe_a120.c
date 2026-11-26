/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief STSAFE-A120 driver: power and reset sequencing of the switched supply, frame transfers
 * (see "stsafe_a120_bus.h"), and the driver API (<tessera/drivers/stsafe_a120.h>) over STSELib,
 * whose platform layer is "stsafe_a120_platform.c".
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
 *
 * Host session. Each call reads the host keys from the provisioning data into a buffer of the
 * driver, which the session of STSELib points to, and erases it at its end. The session holds
 * the MAC sequence counter, which the device keeps across power cycles: the driver reads it from
 * the host key slot of the device (Query) at the first call after boot, and again after a failed
 * call, since the device may have counted a command whose response was lost. A device whose slot
 * is empty is not paired: its slot is read again only by stsafe_a120_pair(). STSELib protects the
 * commands that the access conditions of the device mark; the driver itself authenticates an
 * Echo to check the pairing. C-MACs refused in a row stop the session until the next boot, before
 * the device blocks its host MAC key.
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
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/pm/device.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/stsafe_a120.h>

#include "api/stse_data_storage.h"
#include "api/stse_device_management.h"
#include "api/stse_random.h"
#include "core/stse_device.h"
#include "core/stse_frame.h"
#include "core/stse_generic_typedef.h"
#include "services/stsafea/stsafea_asymmetric_key_slots.h"
#include "services/stsafea/stsafea_commands.h"
#include "services/stsafea/stsafea_data_partition.h"
#include "services/stsafea/stsafea_ecc.h"
#include "services/stsafea/stsafea_host_key_slot.h"
#include "services/stsafea/stsafea_sessions.h"
#include "services/stsafea/stsafea_timings.h"

#include "stsafe_a120_bus.h"
#include "stsafe_a120_device.h"
#include "stsafe_a120_symmetric.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(stsafe_a120, CONFIG_TESSERA_STSAFE_A120_LOG_LEVEL);

/** Delay from the release of RESET to the first accepted I2C command: tI2C_READY, maximum. */
#define STSAFE_A120_I2C_READY_TIME_MS 20U

/**
 * Offset of the serial number in the device certificate: the device identifier of STSELib
 * (STSE_CERTIFICATE_DEVICE_ID_OFFSET, private to api/stse_device_authentication.c).
 */
#define STSAFE_A120_SERIAL_NUMBER_OFFSET 15U

/** Longest read of one Read command: the longest response frame without its status. */
#define STSAFE_A120_READ_CHUNK_SIZE (STSAFEA_MAX_FRAME_LENGTH_A120 - 1U)

/** Length of the C-MAC and of the R-MAC of the host session. */
#define STSAFE_A120_MAC_SIZE 4U

/** Longest read of one Read command with the host session: the R-MAC follows the data. */
#define STSAFE_A120_PROTECTED_READ_CHUNK_SIZE (STSAFE_A120_READ_CHUNK_SIZE - STSAFE_A120_MAC_SIZE)

/** Update command before its data: command code, option, zone and offset (2 bytes). */
#define STSAFE_A120_UPDATE_HEADER_SIZE 5U

/** Longest write of one Update command: the longest command frame without its header. */
#define STSAFE_A120_UPDATE_CHUNK_SIZE                                                              \
	(STSAFEA_MAX_FRAME_LENGTH_A120 - STSAFE_A120_UPDATE_HEADER_SIZE)

/** Longest write of one Update command with the host session: the C-MAC follows the data. */
#define STSAFE_A120_PROTECTED_UPDATE_CHUNK_SIZE                                                    \
	(STSAFE_A120_UPDATE_CHUNK_SIZE - STSAFE_A120_MAC_SIZE)

/** Longest digest of Generate Signature: SHA-512. */
#define STSAFE_A120_DIGEST_SIZE_MAX 64U

/** Most data zones that the driver reads from the data partition: 12 in the SPL05 profile. */
#define STSAFE_A120_ZONE_COUNT_MAX 16U

/**
 * Longest record of the data partition: index, type, access conditions, size (2 bytes) and, for a
 * counter zone, the counter (4 bytes).
 */
#define STSAFE_A120_PARTITION_RECORD_SIZE_MAX 9U

/**
 * Usage limit of a generated key pair: the largest value. The documentation does not say whether
 * the device counts the uses of a key, nor what the value means.
 */
#define STSAFE_A120_KEY_USAGE_LIMIT 0xffffU

/** First byte of an uncompressed point. */
#define STSAFE_A120_UNCOMPRESSED_POINT 0x04U

/** Bus speed passed to STSELib when the bus node has no clock-frequency, in hertz. */
#define STSAFE_A120_DEFAULT_BUS_SPEED_HZ 100000U

/** Size of one host key: the host MAC key comes first, then the host cipher key. */
#define STSAFE_A120_HOST_KEY_SIZE PROVISIONING_DATA_STSAFE_A120_HOST_KEY_SIZE

/** Provisioning data of the unit, which holds the host keys: none without the chosen node. */
#define STSAFE_A120_PROVISIONING_DATA_DEVICE                                                       \
	COND_CODE_1(DT_HAS_CHOSEN(tessera_provisioning_data),                                      \
		    (DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data))), (NULL))

/** A pin group of a pin control state has the pull-up bias. */
#define STSAFE_A120_GROUP_HAS_PULL_UP(group) DT_PROP_OR(group, bias_pull_up, 0)

/** A pin of the pin control state state_index of an I2C bus has the pull-up bias. */
#define STSAFE_A120_BUS_STATE_HAS_PULL_UP(bus, state_index)                                        \
	COND_CODE_1(DT_PINCTRL_HAS_IDX(bus, state_index),                                          \
		    ((DT_FOREACH_CHILD_SEP(DT_PINCTRL_BY_IDX(bus, state_index, 0),                 \
					   STSAFE_A120_GROUP_HAS_PULL_UP, (||)))),                 \
		    (0))

/** Provisioning data of the unit, or NULL. */
static const struct device *const stsafe_a120_provisioning_data =
	STSAFE_A120_PROVISIONING_DATA_DEVICE;

/** Message of the Echo that checks the pairing: its C-MAC and R-MAC differ at each call. */
static const uint8_t stsafe_a120_pairing_message[] = {'p', 'a', 'i', 'r', 'i', 'n', 'g'};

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
int stsafe_a120_send(const struct device *dev, const uint8_t *frame, size_t length)
{
	const struct stsafe_a120_configuration *configuration = dev->config;

	if (!stsafe_a120_is_active(dev)) {
		return -EPERM;
	}

	return i2c_write_dt(&configuration->i2c, frame, length);
}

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
 * @retval -EACCES  Access condition not satisfied, command not authorised, key usage forbidden by
 *                  its slot, or host session refused or not open: wrong C-MAC, host MAC key blocked
 *                  or missing, counter at its maximum.
 * @retval -ENOENT  No such entry, for example no such zone.
 * @retval -EINVAL  Inconsistent command data, wrong zone type, value out of range or beyond a
 *                  boundary.
 * @retval -ENOTSUP Command not supported by the device.
 * @retval -EBADMSG Corrupted response: wrong CRC, inconsistent frame or length, or wrong R-MAC.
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
	case STSE_WRONG_KEY_USAGE:
	case STSE_INVALID_C_MAC:
	case STSE_KEY_BLOCKED:
	case STSE_KEY_NOT_FOUND:
	case STSE_C_MAC_COUNTER_MAXIMUM_REACHED:
	case STSE_SESSION_ERROR:
	case STSE_SERVICE_SESSION_ERROR:
		result = -EACCES;
		break;
	case STSE_ENTRY_NOT_FOUND:
		result = -ENOENT;
		break;
	case STSE_INCONSISTENT_COMMAND_DATA:
	case STSE_WRONG_ZONE_TYPE:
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
	case STSE_PLATFORM_AES_CMAC_VERIFY_ERROR:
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
 * @brief Erase a buffer that held host keys, so that no copy stays in memory.
 *
 * Volatile accesses: the compiler cannot drop the stores to a buffer that is not used again.
 *
 * @param buffer Buffer to erase.
 * @param length Length of the buffer in bytes.
 */
static void stsafe_a120_erase(uint8_t *buffer, size_t length)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0; index < length; index++) {
		byte[index] = 0;
	}
}

/**
 * @brief Load the host keys of the provisioning data for the call.
 *
 * Without provisioning data, or without the host keys item, no key is loaded: the call has no
 * host session.
 *
 * @param data Device data.
 */
static void stsafe_a120_load_host_keys(struct stsafe_a120_data *data)
{
	int result;

	data->host_keys_loaded = false;
	if ((stsafe_a120_provisioning_data == NULL) ||
	    !device_is_ready(stsafe_a120_provisioning_data)) {
		return;
	}

	result = provisioning_data_read(stsafe_a120_provisioning_data,
					PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS,
					data->host_keys, sizeof(data->host_keys));
	if (result == 0) {
		data->host_keys_loaded = true;
	} else if (result != -ENOENT) {
		LOG_WRN("Cannot read the host keys (%d)", result);
	}
}

/**
 * @brief Prepare the host session for the call: read the MAC sequence counter from the device if
 * it is unknown, and make the session active in STSELib if it is open.
 *
 * @param data Device data, host keys loaded or not.
 */
static void stsafe_a120_open_session(struct stsafe_a120_data *data)
{
	stse_ReturnCode_t status;

	data->handler.pActive_host_session = NULL;
	if (!data->host_keys_loaded) {
		return;
	}

	if (data->session_state == STSAFE_A120_SESSION_UNKNOWN) {
		/* Reads the host key slot: presence, key type and counter. */
		status = stsafea_open_host_session(&data->handler, &data->session,
						   &data->host_keys[0],
						   &data->host_keys[STSAFE_A120_HOST_KEY_SIZE]);
		data->handler.pActive_host_session = NULL;
		if (status == STSE_SERVICE_SESSION_ERROR) {
			data->session_state = STSAFE_A120_SESSION_NOT_PAIRED;
		} else if (status != STSE_OK) {
			LOG_WRN("Cannot read the host key slot: STSELib status 0x%04x",
				(unsigned int)status);
		} else if (data->session.context.host.key_type != STSE_AES_128_KT) {
			/* The key buffer holds two AES-128 keys only. */
			LOG_ERR("Host keys of the device are not AES-128: no host session");
			stsafea_session_clear_context(&data->session);
			data->session_state = STSAFE_A120_SESSION_STOPPED;
		} else {
			data->session_state = STSAFE_A120_SESSION_OPEN;
		}
	}

	if (data->session_state == STSAFE_A120_SESSION_OPEN) {
		data->handler.pActive_host_session = &data->session;
		data->counter_at_start = data->session.context.host.MAC_counter;
	}
}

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
			 const char *operation)
{
	if (data->session_state == STSAFE_A120_SESSION_OPEN) {
		if (status == STSE_OK) {
			if (data->session.context.host.MAC_counter != data->counter_at_start) {
				data->consecutive_c_mac_refusals = 0;
			}
		} else {
			data->session_state = STSAFE_A120_SESSION_UNKNOWN;
			if ((status == STSE_INVALID_C_MAC) || (status == STSE_KEY_BLOCKED)) {
				data->consecutive_c_mac_refusals++;
			}
			if ((status == STSE_KEY_BLOCKED) ||
			    (data->consecutive_c_mac_refusals >=
			     CONFIG_TESSERA_STSAFE_A120_C_MAC_REFUSAL_LIMIT)) {
				LOG_ERR("Host session stopped until the next boot: %u C-MACs "
					"refused",
					data->consecutive_c_mac_refusals);
				data->session_state = STSAFE_A120_SESSION_STOPPED;
			}
		}
	}

	return stsafe_a120_result(status, operation);
}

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
int stsafe_a120_acquire(const struct device *dev)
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

	stsafe_a120_load_host_keys(data);
	stsafe_a120_open_session(data);

	return 0;
}

/**
 * @brief Release the device taken by stsafe_a120_acquire(): erase the host keys, then release
 * the power and the lock.
 *
 * @param dev STSAFE-A120 device.
 */
void stsafe_a120_release(const struct device *dev)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	data->handler.pActive_host_session = NULL;
	stsafe_a120_erase(data->host_keys, sizeof(data->host_keys));
	data->host_keys_loaded = false;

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
 * @param protection Protection of the Read commands.
 *
 * @return 0 on success, or the error of stsafe_a120_complete().
 */
static int stsafe_a120_read_zone_taken(struct stsafe_a120_data *data, uint8_t zone, uint16_t offset,
				       void *buffer, uint16_t length,
				       enum stsafe_a120_protection protection)
{
	const bool authenticated = (protection == STSAFE_A120_PROTECTION_HOST_MAC);

	return stsafe_a120_complete(data,
				    stse_data_storage_read_data_zone(
					    &data->handler, zone, offset, buffer, length,
					    authenticated ? STSAFE_A120_PROTECTED_READ_CHUNK_SIZE
							  : STSAFE_A120_READ_CHUNK_SIZE,
					    authenticated ? STSE_HOST_C_MAC_R_MAC : STSE_NO_PROT),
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
	result = stsafe_a120_complete(data,
				      stse_device_echo(&data->handler, (uint8_t *)message,
						       echoed_message, (uint16_t)length),
				      "Echo");

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: generate random bytes with the random number generator of the device.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] random Random bytes.
 * @param size Number of bytes.
 *
 * @return See stsafe_a120_generate_random().
 */
static int stsafe_a120_api_generate_random(const struct device *dev, uint8_t *random, size_t size)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	if ((random == NULL) || (size == 0U) || (size > STSAFE_A120_RANDOM_SIZE_MAX)) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete(
		data, stse_generate_random(&data->handler, random, (uint16_t)size), "Random");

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

	result = stsafe_a120_read_zone_taken(
		data, STSAFE_A120_CERTIFICATE_ZONE, STSAFE_A120_SERIAL_NUMBER_OFFSET, serial_number,
		STSAFE_A120_SERIAL_NUMBER_SIZE, STSAFE_A120_PROTECTION_NONE);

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
 * @param protection Protection of the Read commands.
 *
 * @return See stsafe_a120_read_zone().
 */
static int stsafe_a120_api_read_zone(const struct device *dev, uint8_t zone, uint16_t offset,
				     void *buffer, size_t length,
				     enum stsafe_a120_protection protection)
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

	result = stsafe_a120_read_zone_taken(data, zone, offset, buffer, (uint16_t)length,
					     protection);

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: write bytes of a data zone, in Update commands of at most one frame each.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param bytes Bytes to write.
 * @param length Number of bytes.
 * @param protection Protection of the Update commands.
 *
 * @return See stsafe_a120_update_zone().
 */
static int stsafe_a120_api_update_zone(const struct device *dev, uint8_t zone, uint16_t offset,
				       const void *bytes, size_t length,
				       enum stsafe_a120_protection protection)
{
	struct stsafe_a120_data *data = dev->data;
	const bool authenticated = (protection == STSAFE_A120_PROTECTION_HOST_MAC);
	const size_t chunk_size_max = authenticated ? STSAFE_A120_PROTECTED_UPDATE_CHUNK_SIZE
						    : STSAFE_A120_UPDATE_CHUNK_SIZE;
	/* STSELib does not write the bytes: its parameter is not const only. */
	uint8_t *next = (uint8_t *)bytes;
	size_t remaining = length;
	int result;

	/* The offsets of the chunks are 16-bit: no zone goes beyond offset 65535. */
	if ((length == 0U) || (length > (UINT16_MAX + 1U - offset))) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	while ((result == 0) && (remaining > 0U)) {
		const size_t chunk_size = MIN(remaining, chunk_size_max);

		result = stsafe_a120_complete(
			data,
			stse_data_storage_update_data_zone(
				&data->handler, zone, (uint16_t)(offset + (length - remaining)),
				next, (uint16_t)chunk_size, STSE_ATOMIC_ACCESS,
				authenticated ? STSE_HOST_C_MAC_R_MAC : STSE_NO_PROT),
			"Update");
		next += chunk_size;
		remaining -= chunk_size;
	}

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Protection by the host session that an access condition requires.
 *
 * @param access Access condition of a data zone.
 *
 * @return STSAFE_A120_PROTECTION_HOST_MAC for the access conditions with the host session,
 *         STSAFE_A120_PROTECTION_NONE otherwise.
 */
static enum stsafe_a120_protection
stsafe_a120_protection_for(enum stsafe_a120_access_condition access)
{
	return ((access == STSAFE_A120_ACCESS_HOST) ||
		(access == STSAFE_A120_ACCESS_AUTHENTICATION_AND_HOST))
		       ? STSAFE_A120_PROTECTION_HOST_MAC
		       : STSAFE_A120_PROTECTION_NONE;
}

/**
 * @brief Read the access conditions of a data zone, the device taken: the number of zones, then
 * the data partition (two Query commands).
 *
 * @param data Device data.
 * @param zone Zone index.
 * @param[out] access Access conditions and change rights.
 *
 * @retval 0       Success.
 * @retval -ENOENT No such zone.
 * @retval -EIO    The device has more zones than the driver reads.
 * @retval <0      Other error of stsafe_a120_complete().
 */
static int stsafe_a120_read_zone_access_taken(struct stsafe_a120_data *data, uint8_t zone,
					      struct stsafe_a120_zone_access *access)
{
	stsafea_data_partition_record_t records[STSAFE_A120_ZONE_COUNT_MAX];
	uint8_t zone_count = 0;
	int result;

	result = stsafe_a120_complete(
		data, stsafea_get_total_partition_count(&data->handler, &zone_count),
		"Data partition count");
	if ((result == 0) && (zone_count > ARRAY_SIZE(records))) {
		LOG_ERR("%u data zones: more than expected", zone_count);
		result = -EIO;
	}
	if (result == 0) {
		result = stsafe_a120_complete(
			data,
			stsafea_get_data_partitions_configuration(
				&data->handler, zone_count, records,
				(uint16_t)(1U +
					   (zone_count * STSAFE_A120_PARTITION_RECORD_SIZE_MAX))),
			"Data partition");
	}
	if (result != 0) {
		return result;
	}

	for (size_t index = 0; index < zone_count; index++) {
		if (records[index].index == zone) {
			access->read = (enum stsafe_a120_access_condition)records[index].read_ac;
			access->read_change_right = (records[index].read_ac_cr == STSE_ACCR_ENABLE);
			access->update =
				(enum stsafe_a120_access_condition)records[index].update_ac;
			access->update_change_right =
				(records[index].update_ac_cr == STSE_ACCR_ENABLE);
			return 0;
		}
	}

	return -ENOENT;
}

/**
 * @brief Driver API: read the access conditions of a data zone.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param[out] access Access conditions and change rights.
 *
 * @return See stsafe_a120_read_zone_access().
 */
static int stsafe_a120_api_read_zone_access(const struct device *dev, uint8_t zone,
					    struct stsafe_a120_zone_access *access)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_read_zone_access_taken(data, zone, access);

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: change the access condition of Update of a data zone to a stricter one, and
 * give up its change right.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param access New access condition of Update.
 *
 * @return See stsafe_a120_restrict_zone_update().
 */
static int stsafe_a120_api_restrict_zone_update(const struct device *dev, uint8_t zone,
						enum stsafe_a120_access_condition access)
{
	struct stsafe_a120_data *data = dev->data;
	struct stsafe_a120_zone_access current = {0};
	uint8_t first_byte = 0;
	int result;

	if ((access != STSAFE_A120_ACCESS_ALWAYS) && (access != STSAFE_A120_ACCESS_HOST) &&
	    (access != STSAFE_A120_ACCESS_AUTHENTICATION_AND_HOST) &&
	    (access != STSAFE_A120_ACCESS_NEVER)) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_read_zone_access_taken(data, zone, &current);
	if ((result == 0) && (access < current.update)) {
		/* The codes of the access conditions grow with their strictness. */
		result = -EINVAL;
	} else if ((result == 0) && (access == current.update) && !current.update_change_right) {
		/* Already done: nothing to write. */
	} else if ((result == 0) && !current.update_change_right) {
		result = -EACCES;
	} else if (result == 0) {
		/* The change rides on an Update, which writes the first byte back. */
		result = stsafe_a120_read_zone_taken(data, zone, 0, &first_byte, sizeof(first_byte),
						     stsafe_a120_protection_for(current.read));
		if (result == 0) {
			result = stsafe_a120_complete(
				data,
				stse_data_storage_change_update_access_condition(
					&data->handler, zone, (stse_zone_ac_t)access,
					STSE_ACCR_DISABLED, 0, &first_byte, sizeof(first_byte),
					STSE_ATOMIC_ACCESS,
					(stsafe_a120_protection_for(current.update) ==
					 STSAFE_A120_PROTECTION_HOST_MAC)
						? STSE_HOST_C_MAC_R_MAC
						: STSE_NO_PROT),
				"Update access change");
		}
	} else {
		/* The error of the read of the access conditions. */
	}

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Send an Echo authenticated by the open host session: C-MAC on the command, R-MAC on the
 * response.
 *
 * STSELib protects only the commands that the access conditions of the device mark, so the
 * driver builds this one itself and sends it through the session.
 *
 * @param data Device data, session open.
 *
 * @retval STSE_OK                    The device accepted the C-MAC, the R-MAC is valid and the
 *                                    message came back.
 * @retval STSE_SERVICE_INVALID_FRAME The message came back different.
 * @retval Other                      Status of the session transfer.
 */
static stse_ReturnCode_t stsafe_a120_authenticated_echo(struct stsafe_a120_data *data)
{
	uint8_t command_header = STSAFEA_CMD_ECHO;
	uint8_t response_header = 0;
	uint8_t echoed_message[sizeof(stsafe_a120_pairing_message)] = {0};
	stse_frame_t command_frame = {0};
	stse_frame_t response_frame = {0};
	/* STSELib does not write the message: its element is not const only. */
	stse_frame_element_t command_elements[] = {
		{.length = STSAFEA_HEADER_SIZE, .pData = &command_header},
		{.length = sizeof(stsafe_a120_pairing_message),
		 .pData = (uint8_t *)stsafe_a120_pairing_message},
	};
	stse_frame_element_t response_elements[] = {
		{.length = STSAFEA_HEADER_SIZE, .pData = &response_header},
		{.length = sizeof(echoed_message), .pData = echoed_message},
	};
	stse_ReturnCode_t status;

	for (size_t index = 0; index < ARRAY_SIZE(command_elements); index++) {
		stse_frame_push_element(&command_frame, &command_elements[index]);
		stse_frame_push_element(&response_frame, &response_elements[index]);
	}

	status = stsafea_session_authenticated_transfer(
		&data->session, &command_frame, &response_frame, STSE_CMD_AC_HOST,
		stsafea_cmd_timings[data->handler.device_type][STSAFEA_CMD_ECHO]);
	if ((status == STSE_OK) &&
	    (memcmp(echoed_message, stsafe_a120_pairing_message, sizeof(echoed_message)) != 0)) {
		status = STSE_SERVICE_INVALID_FRAME;
	}

	return status;
}

/**
 * @brief Write the host keys in a device that holds none, then check them, the device taken.
 *
 * @param data Device data, host keys loaded, device not paired.
 *
 * @retval 0       Paired and checked.
 * @retval -EACCES Plaintext provisioning forbidden by the device, or the check refused.
 * @retval -EIO    The host session did not open after the write.
 * @retval <0      Other error of stsafe_a120_complete().
 */
static int stsafe_a120_write_host_keys(struct stsafe_a120_data *data)
{
	stsafea_host_key_provisioning_ctrl_fields_t control_fields = {0};
	stsafea_host_keys_t host_keys;
	stse_ReturnCode_t status;
	int result;

	status = stsafea_query_host_key_provisioning_ctrl_fields(&data->handler, &control_fields);
	if (status != STSE_OK) {
		return stsafe_a120_complete(data, status, "Host key provisioning query");
	}
	if (control_fields.plaintext == 0U) {
		LOG_ERR("The device forbids writing host keys in plaintext");
		return -EACCES;
	}

	memset(&host_keys, 0, sizeof(host_keys));
	memcpy(host_keys.aes_128_key.host_mac_key, &data->host_keys[0], STSAFE_A120_HOST_KEY_SIZE);
	memcpy(host_keys.aes_128_key.host_cipher_key, &data->host_keys[STSAFE_A120_HOST_KEY_SIZE],
	       STSAFE_A120_HOST_KEY_SIZE);
	status =
		stsafea_host_key_provisioning(&data->handler, STSAFEA_AES_128_HOST_KEY, &host_keys);
	stsafe_a120_erase((uint8_t *)&host_keys, sizeof(host_keys));
	if (status != STSE_OK) {
		return stsafe_a120_complete(data, status, "Write host key");
	}

	/* Read the new host key slot and its counter, then check the keys. */
	data->session_state = STSAFE_A120_SESSION_UNKNOWN;
	stsafe_a120_open_session(data);
	if (data->session_state != STSAFE_A120_SESSION_OPEN) {
		LOG_ERR("No host session after writing the host keys");
		return -EIO;
	}

	result = stsafe_a120_complete(data, stsafe_a120_authenticated_echo(data), "Pairing check");
	if (result == 0) {
		LOG_INF("Paired with the host keys of the provisioning data");
	}

	return result;
}

/**
 * @brief Driver API: pair the device with the unit.
 *
 * @param dev STSAFE-A120 device.
 *
 * @return See stsafe_a120_pair().
 */
static int stsafe_a120_api_pair(const struct device *dev)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	if (!data->host_keys_loaded) {
		result = -ENOENT;
	} else if (data->session_state == STSAFE_A120_SESSION_NOT_PAIRED) {
		result = stsafe_a120_write_host_keys(data);
	} else if (data->session_state == STSAFE_A120_SESSION_UNKNOWN) {
		/* The host key slot could not be read. */
		result = -EIO;
	} else {
		/* Open or stopped: the device holds host keys. */
		result = -EALREADY;
	}

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: check that the device is paired with the unit.
 *
 * @param dev STSAFE-A120 device.
 *
 * @return See stsafe_a120_check_pairing().
 */
static int stsafe_a120_api_check_pairing(const struct device *dev)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	if (!data->host_keys_loaded) {
		result = -ENOENT;
	} else {
		switch (data->session_state) {
		case STSAFE_A120_SESSION_OPEN:
			result = stsafe_a120_complete(data, stsafe_a120_authenticated_echo(data),
						      "Pairing check");
			break;
		case STSAFE_A120_SESSION_NOT_PAIRED:
			result = -ENOTCONN;
			break;
		case STSAFE_A120_SESSION_STOPPED:
			result = -EACCES;
			break;
		default:
			/* The host key slot could not be read. */
			result = -EIO;
			break;
		}
	}

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Key type of STSELib of a curve.
 *
 * @param curve Curve of the driver API.
 *
 * @return Key type, or STSE_ECC_KT_INVALID for a curve that is not supported.
 */
static stse_ecc_key_type_t stsafe_a120_key_type(enum stsafe_a120_curve curve)
{
	switch (curve) {
	case STSAFE_A120_CURVE_NIST_P256:
		return STSE_ECC_KT_NIST_P_256;
	case STSAFE_A120_CURVE_NIST_P384:
		return STSE_ECC_KT_NIST_P_384;
	case STSAFE_A120_CURVE_NIST_P521:
		return STSE_ECC_KT_NIST_P_521;
	default:
		return STSE_ECC_KT_INVALID;
	}
}

/**
 * @brief Curve of the driver API of a curve identifier of the private key table.
 *
 * @param curve_id Curve identifier: length (2 bytes, most significant first) and OID.
 *
 * @return Curve, STSAFE_A120_CURVE_OTHER for a curve that is not supported.
 */
static enum stsafe_a120_curve stsafe_a120_curve_of(const stsafea_ecc_curve_id_t *curve_id)
{
	stse_ecc_key_type_t key_type = STSE_ECC_KT_INVALID;
	const uint16_t length = sys_get_be16(curve_id->length);

	if (length > sizeof(curve_id->value)) {
		return STSAFE_A120_CURVE_OTHER;
	}

	(void)stse_get_ecc_key_type_from_curve_id((uint8_t)length, curve_id->value, &key_type);

	switch (key_type) {
	case STSE_ECC_KT_NIST_P_256:
		return STSAFE_A120_CURVE_NIST_P256;
	case STSE_ECC_KT_NIST_P_384:
		return STSAFE_A120_CURVE_NIST_P384;
	case STSE_ECC_KT_NIST_P_521:
		return STSAFE_A120_CURVE_NIST_P521;
	default:
		return STSAFE_A120_CURVE_OTHER;
	}
}

/**
 * @brief Driver API: read the private key table.
 *
 * Two Query commands: the number of slots, then the table.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] slots Slots.
 * @param size Number of entries of the array.
 * @param[out] count Number of slots of the device.
 *
 * @return See stsafe_a120_read_private_key_table().
 */
static int stsafe_a120_api_read_private_key_table(const struct device *dev,
						  struct stsafe_a120_private_key_slot *slots,
						  size_t size, size_t *count)
{
	struct stsafe_a120_data *data = dev->data;
	stsafea_private_key_slot_information_t table[STSAFE_A120_PRIVATE_KEY_SLOT_COUNT];
	uint16_t global_usage_limit = 0;
	uint8_t slot_count = 0;
	int result;

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete(
		data, stsafea_query_private_key_slots_count(&data->handler, &slot_count),
		"Private key slot count");
	if ((result == 0) && ((slot_count > ARRAY_SIZE(table)) || (slot_count > size))) {
		LOG_ERR("%u private key slots: more than expected", slot_count);
		result = -ENOBUFS;
	}
	if (result == 0) {
		result = stsafe_a120_complete(
			data,
			stsafea_query_private_key_table(&data->handler, slot_count,
							&global_usage_limit, table),
			"Private key table");
	}

	stsafe_a120_release(dev);

	if (result != 0) {
		return result;
	}

	for (size_t index = 0; index < slot_count; index++) {
		slots[index].slot = table[index].slot_number;
		slots[index].present = (table[index].presence_flag != 0U);
		slots[index].curve = slots[index].present
					     ? stsafe_a120_curve_of(&table[index].curve_id)
					     : STSAFE_A120_CURVE_OTHER;
	}
	*count = slot_count;

	return 0;
}

/**
 * @brief Driver API: generate a key pair in a private key slot.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param curve Curve of the key pair.
 * @param[out] public_key Uncompressed point.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @return See stsafe_a120_generate_key_pair().
 */
static int stsafe_a120_api_generate_key_pair(const struct device *dev, uint8_t slot,
					     enum stsafe_a120_curve curve, uint8_t *public_key,
					     size_t size, size_t *length)
{
	struct stsafe_a120_data *data = dev->data;
	const stse_ecc_key_type_t key_type = stsafe_a120_key_type(curve);
	size_t public_key_length;
	int result;

	if (key_type == STSE_ECC_KT_INVALID) {
		return -EINVAL;
	}

	/* The point representation, then X and Y, which STSELib writes. */
	public_key_length = 1U + stse_ecc_info_table[key_type].public_key_size;
	if (size < public_key_length) {
		return -ENOBUFS;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete(data,
				      stsafea_generate_ecc_key_pair(&data->handler, slot, key_type,
								    STSAFE_A120_KEY_USAGE_LIMIT,
								    &public_key[1]),
				      "Generate key");

	stsafe_a120_release(dev);

	if (result == 0) {
		public_key[0] = STSAFE_A120_UNCOMPRESSED_POINT;
		*length = public_key_length;
	}

	return result;
}

/**
 * @brief Driver API: sign a digest with the key pair of a private key slot.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param curve Curve of the key pair of the slot.
 * @param digest Digest to sign.
 * @param digest_length Length of the digest.
 * @param[out] signature R, then S.
 * @param size Size of the buffer.
 * @param[out] length Length of the signature.
 *
 * @return See stsafe_a120_sign_digest().
 */
static int stsafe_a120_api_sign_digest(const struct device *dev, uint8_t slot,
				       enum stsafe_a120_curve curve, const uint8_t *digest,
				       size_t digest_length, uint8_t *signature, size_t size,
				       size_t *length)
{
	struct stsafe_a120_data *data = dev->data;
	const stse_ecc_key_type_t key_type = stsafe_a120_key_type(curve);
	stse_ReturnCode_t status;
	size_t signature_length;
	int result;

	if ((key_type == STSE_ECC_KT_INVALID) || (digest_length == 0U) ||
	    (digest_length > STSAFE_A120_DIGEST_SIZE_MAX)) {
		return -EINVAL;
	}

	signature_length = stse_ecc_info_table[key_type].signature_size;
	if (size < signature_length) {
		return -ENOBUFS;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	status = stsafea_ecc_generate_signature(&data->handler, slot, key_type, digest,
						(uint16_t)digest_length, signature);
	result = stsafe_a120_complete(data, status, "Generate signature");
	if ((status == STSE_KEY_NOT_FOUND) || (status == STSE_ENTRY_NOT_FOUND)) {
		/* An empty slot, not a missing host key: the session sends no C-MAC without one. */
		result = -ENOENT;
	}

	stsafe_a120_release(dev);

	if (result == 0) {
		*length = signature_length;
	}

	return result;
}

/**
 * @brief Forget what the driver has learnt about the device, as a reboot would: its
 * identification, the host session and the count of refused C-MACs. For the tests.
 *
 * @param dev STSAFE-A120 device.
 */
void stsafe_a120_forget_device(const struct device *dev)
{
	struct stsafe_a120_data *data = dev->data;

	(void)k_mutex_lock(&data->lock, K_FOREVER);
	data->identified = false;
	stsafea_session_clear_context(&data->session);
	data->session_state = STSAFE_A120_SESSION_UNKNOWN;
	data->consecutive_c_mac_refusals = 0;
	data->handler.pActive_host_session = NULL;
	(void)k_mutex_unlock(&data->lock);
}

/**
 * @brief Check whether the driver holds the host keys in memory. For the tests: the keys are
 * erased at the end of each call.
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval true  A byte of the host key buffer is not zero.
 * @retval false The buffer is erased.
 */
bool stsafe_a120_holds_host_keys(const struct device *dev)
{
	struct stsafe_a120_data *data = dev->data;
	bool holds = false;

	(void)k_mutex_lock(&data->lock, K_FOREVER);
	for (size_t index = 0; index < sizeof(data->host_keys); index++) {
		holds = holds || (data->host_keys[index] != 0U);
	}
	holds = holds || data->host_keys_loaded;
	(void)k_mutex_unlock(&data->lock);

	return holds;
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
	data->session_state = STSAFE_A120_SESSION_UNKNOWN;
	data->consecutive_c_mac_refusals = 0;
	data->host_keys_loaded = false;

	result = gpio_pin_configure_dt(&configuration->reset, GPIO_OUTPUT_ACTIVE);
	if (result < 0) {
		return result;
	}

	return pm_device_driver_init(dev, stsafe_a120_pm_action);
}

/** Driver API of the STSAFE-A120. */
static DEVICE_API(stsafe_a120, stsafe_a120_api) = {
	.echo = stsafe_a120_api_echo,
	.read_serial_number = stsafe_a120_api_read_serial_number,
	.read_zone = stsafe_a120_api_read_zone,
	.update_zone = stsafe_a120_api_update_zone,
	.pair = stsafe_a120_api_pair,
	.check_pairing = stsafe_a120_api_check_pairing,
	.read_private_key_table = stsafe_a120_api_read_private_key_table,
	.generate_key_pair = stsafe_a120_api_generate_key_pair,
	.sign_digest = stsafe_a120_api_sign_digest,
	.read_zone_access = stsafe_a120_api_read_zone_access,
	.restrict_zone_update = stsafe_a120_api_restrict_zone_update,
	.read_symmetric_key_provisioning = stsafe_a120_api_read_symmetric_key_provisioning,
	.allow_symmetric_key_plaintext = stsafe_a120_api_allow_symmetric_key_plaintext,
	.read_symmetric_key_table = stsafe_a120_api_read_symmetric_key_table,
	.write_symmetric_key = stsafe_a120_api_write_symmetric_key,
	.erase_symmetric_key = stsafe_a120_api_erase_symmetric_key,
	.ecb = stsafe_a120_api_ecb,
	.encrypt_aead = stsafe_a120_api_encrypt_aead,
	.decrypt_aead = stsafe_a120_api_decrypt_aead,
	.compute_mac = stsafe_a120_api_compute_mac,
	.verify_mac = stsafe_a120_api_verify_mac,
	.derive_key = stsafe_a120_api_derive_key,
	.generate_random = stsafe_a120_api_generate_random,
};

/**
 * @brief Define the device of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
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
