/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 emulator: backend API for the tests (native_sim). The emulator answers on the I2C
 * emulation controller in place of the device of the "st,stsafe-a120" devicetree node, and
 * watches its supply switch and RESET line on the GPIO emulator. Get it with EMUL_DT_GET(). What
 * it models is described in drivers/crypto/stsafe_a120/emulator/README.md.
 */

#ifndef TESSERA_DRIVERS_STSAFE_A120_EMULATOR_H_
#define TESSERA_DRIVERS_STSAFE_A120_EMULATOR_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/drivers/emul.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Command codes of the emulator: the first byte of a command frame. */
enum stsafe_a120_emulator_command {
	/** Echo: answers the bytes of the command. */
	STSAFE_A120_EMULATOR_COMMAND_ECHO = 0x00,
	/** Reset: ends the volatile state of the device. */
	STSAFE_A120_EMULATOR_COMMAND_RESET = 0x01,
	/** Generate random: subject 0x00, then the number of bytes. */
	STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM = 0x02,
	/** Read a data zone: option, zone, offset (2 bytes) and length (2 bytes). */
	STSAFE_A120_EMULATOR_COMMAND_READ = 0x05,
	/** Update a data zone: option, zone, offset (2 bytes) and data. */
	STSAFE_A120_EMULATOR_COMMAND_UPDATE = 0x06,
	/** Query: subject tag. */
	STSAFE_A120_EMULATOR_COMMAND_QUERY = 0x14,
};

/** Subject tags of the Query command modelled by the emulator. */
enum stsafe_a120_emulator_query_tag {
	/** Product data: a list of entries, the first one the mask identification. */
	STSAFE_A120_EMULATOR_QUERY_PRODUCT_DATA = 0x11,
	/** Data partition: number of zones, then one record per zone. */
	STSAFE_A120_EMULATOR_QUERY_DATA_PARTITION = 0x12,
	/** Command authorization: change rights, number of records, then one record per command. */
	STSAFE_A120_EMULATOR_QUERY_COMMAND_AUTHORIZATION = 0x24,
};

/** Response status codes of the emulator: the first byte of a response frame. */
enum stsafe_a120_emulator_status {
	/** Success. */
	STSAFE_A120_EMULATOR_STATUS_OK = 0x00,
	/** The command frame is shorter than a command code and its CRC, or its CRC is wrong. */
	STSAFE_A120_EMULATOR_STATUS_COMMUNICATION_ERROR = 0x01,
	/** The command data has the wrong length or a wrong value. */
	STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA = 0x02,
	/** Command, subject or option not modelled by the emulator. */
	STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED = 0x04,
	/** The response would not fit in a frame. */
	STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED = 0x06,
	/** No such data zone. */
	STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND = 0x10,
	/** The access condition of the zone is not satisfied. */
	STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED = 0x11,
	/** The access goes beyond the end of the zone. */
	STSAFE_A120_EMULATOR_STATUS_BOUNDARY_EXCEEDED = 0x14,
};

/** Zone 0: device certificate, read always granted, update never granted. */
#define STSAFE_A120_EMULATOR_CERTIFICATE_ZONE 0U

/** Size of the certificate zone. */
#define STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE 1024U

/** Zone 1: data, read and update always granted. */
#define STSAFE_A120_EMULATOR_DATA_ZONE 1U

/** Size of the data zone. */
#define STSAFE_A120_EMULATOR_DATA_ZONE_SIZE 512U

/** Zone 2: data protected by the host session, which the emulator does not model. */
#define STSAFE_A120_EMULATOR_PROTECTED_ZONE 2U

/** Size of the protected zone. */
#define STSAFE_A120_EMULATOR_PROTECTED_ZONE_SIZE 64U

/** Number of data zones. */
#define STSAFE_A120_EMULATOR_ZONE_COUNT 3U

/** Counters since the last reset: I2C traffic, commands and power sequence violations. */
struct stsafe_a120_emulator_statistics {
	/** Transfers acknowledged. */
	unsigned int accepted_transfers;
	/** Transfers not acknowledged: device not powered, in reset or before tI2C_READY. */
	unsigned int refused_transfers;
	/**
	 * Transfers not acknowledged because the device processes a command, or because a read
	 * has no response to return.
	 */
	unsigned int refused_while_processing;
	/** Transfers not acknowledged because the device wakes from standby. */
	unsigned int refused_in_standby;
	/** Transfers refused by stsafe_a120_emulator_refuse_next_transfers(). */
	unsigned int refused_by_injection;
	/** Command frames processed, valid or not. */
	unsigned int commands;
	/** Command frames too short or with a wrong CRC. */
	unsigned int invalid_frames;
	/** The supply was switched on while RESET was high: RESET must be low before VCC. */
	unsigned int supply_on_with_reset_released;
	/** The supply was switched on before VCC fell to 0.3 V after the previous power-off. */
	unsigned int supply_on_before_discharge;
	/** The supply was switched off while RESET was high: RESET must be low while VCC falls. */
	unsigned int supply_off_with_reset_released;
	/** RESET was driven high while the supply was off: the line powers the device. */
	unsigned int reset_released_without_supply;
};

/**
 * @brief Reset the emulator to a new device.
 *
 * Restores the content of the data zones, disables standby, drops the response in progress,
 * clears the injected conditions and the statistics. The power state follows the supply switch
 * and RESET lines.
 *
 * @param target STSAFE-A120 emulator.
 */
void stsafe_a120_emulator_reset(const struct emul *target);

/**
 * @brief Get the statistics since the last reset.
 *
 * @param target STSAFE-A120 emulator.
 * @param[out] statistics Counters.
 */
void stsafe_a120_emulator_get_statistics(const struct emul *target,
					 struct stsafe_a120_emulator_statistics *statistics);

/**
 * @brief Number of power sequence violations since the last reset.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @return Sum of the violation counters of the statistics.
 */
unsigned int stsafe_a120_emulator_violations(const struct emul *target);

/**
 * @brief Check whether the supply of the device is on.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @retval true  The supply switch is on.
 * @retval false The supply switch is off.
 */
bool stsafe_a120_emulator_is_powered(const struct emul *target);

/**
 * @brief Check whether RESET is low.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @retval true  RESET is driven low, or not driven (board pull-down).
 * @retval false RESET is driven high.
 */
bool stsafe_a120_emulator_is_in_reset(const struct emul *target);

/**
 * @brief Read a data zone directly, without access conditions.
 *
 * @param target STSAFE-A120 emulator.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param[out] buffer Data read.
 * @param length Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such zone, or beyond its end.
 */
int stsafe_a120_emulator_read_zone(const struct emul *target, uint8_t zone, size_t offset,
				   uint8_t *buffer, size_t length);

/**
 * @brief Write a data zone directly, without access conditions.
 *
 * @param target STSAFE-A120 emulator.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param content Bytes to write.
 * @param length Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such zone, or beyond its end.
 */
int stsafe_a120_emulator_write_zone(const struct emul *target, uint8_t zone, size_t offset,
				    const uint8_t *content, size_t length);

/**
 * @brief Enable or disable the standby mode, as the LOW POWER MODE attribute would.
 *
 * With standby enabled, the device enters standby when the bus has been idle for the idle time,
 * after the processing of the last command. In standby it does not acknowledge the first
 * transfer, and wakes up in tWAKE-STDBY (60 us).
 *
 * @param target STSAFE-A120 emulator.
 * @param enabled Standby mode enabled.
 * @param idle_time_ms Idle bus time to standby (IDLE BUS TIME TO STANDBY), in milliseconds.
 */
void stsafe_a120_emulator_set_standby(const struct emul *target, bool enabled,
				      uint32_t idle_time_ms);

/**
 * @brief Refuse the next transfers, as a bus fault would.
 *
 * @param target STSAFE-A120 emulator.
 * @param count Number of transfers to refuse.
 */
void stsafe_a120_emulator_refuse_next_transfers(const struct emul *target, unsigned int count);

/**
 * @brief Send the next response with a wrong CRC, as a corrupted transfer would.
 *
 * @param target STSAFE-A120 emulator.
 */
void stsafe_a120_emulator_corrupt_next_response(const struct emul *target);

/** Mask number of a new device: an STSAFE-A120 (0x6000 and above in STSELib). */
#define STSAFE_A120_EMULATOR_DEFAULT_MASK_NUMBER 0x6010U

/**
 * @brief Change the mask number of the product data, to emulate another model.
 *
 * STSELib takes the model from it: STSAFE-A100 from 0x4000, STSAFE-A110 from 0x4600, STSAFE-A120
 * from 0x6000, and no known model below 0x4000.
 *
 * @param target STSAFE-A120 emulator.
 * @param mask_number Mask number.
 */
void stsafe_a120_emulator_set_mask_number(const struct emul *target, uint16_t mask_number);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_STSAFE_A120_EMULATOR_H_ */
