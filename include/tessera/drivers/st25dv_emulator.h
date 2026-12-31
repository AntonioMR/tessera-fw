/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup st25dv_emulator
 * @brief ST25DV emulator: public interface.
 */

#ifndef TESSERA_DRIVERS_ST25DV_EMULATOR_H_
#define TESSERA_DRIVERS_ST25DV_EMULATOR_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/drivers/emul.h>

#include <tessera/drivers/st25dv.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup st25dv_emulator ST25DV emulator
 * @ingroup st25dv
 * @brief Backend API for the tests (native_sim).
 *
 * The emulator answers on the I2C emulation controller in place of the device of the "st,st25dv"
 * devicetree node. Get it with EMUL_DT_GET(). What it models is described in
 * drivers/nfc/st25dv/emulator/README.md.
 * @{
 */

/** Emulated variant. */
enum st25dv_emulator_variant {
	/** ST25DV04KC: 512 bytes of user memory. */
	ST25DV_EMULATOR_VARIANT_04KC,
	/** ST25DV16KC: 2048 bytes of user memory. */
	ST25DV_EMULATOR_VARIANT_16KC,
	/** ST25DV64KC: 8192 bytes of user memory, the part of the bill of materials. */
	ST25DV_EMULATOR_VARIANT_64KC,
};

/** Number of static registers of the system configuration area. */
#define ST25DV_EMULATOR_STATIC_REGISTER_COUNT 0x24U

/** Non-volatile content of the device: what a power loss keeps. */
struct st25dv_emulator_content {
	/** User memory size of the variant, in bytes. */
	uint16_t memory_size;
	/** User memory, sized for the largest variant. */
	uint8_t user_memory[ST25DV_MEMORY_SIZE_64KC];
	/** Static registers of the system configuration area. */
	uint8_t static_registers[ST25DV_EMULATOR_STATIC_REGISTER_COUNT];
	/** I2C password, most significant byte first. */
	uint8_t password[ST25DV_PASSWORD_SIZE];
};

/** Counters of the I2C traffic since the last reset. */
struct st25dv_emulator_statistics {
	/**
	 * Accepted write transfers that carried data, password commands included (device selects
	 * alone are not counted).
	 */
	unsigned int write_transfers;
	/** EEPROM write cycles: user memory rows, static registers and password writes. */
	unsigned int programmed_rows;
	/** Largest number of data bytes in one accepted write transfer. */
	size_t largest_write;
	/** Accepted read transfers (current or random address reads). */
	unsigned int read_transfers;
	/** Largest number of bytes in one accepted read transfer. */
	size_t largest_read;
	/** Transfers not acknowledged, for any reason. */
	unsigned int refused_transfers;
	/** Pulses emitted on the GPO line. */
	unsigned int gpo_pulses;
};

/**
 * @brief Reset the emulator to a factory-new device of a variant.
 *
 * Restores the factory values of every register, fills the user memory with 0x00, ends any write
 * cycle, clears the injected conditions and the statistics. The power state follows the
 * low-power-down line.
 *
 * @param target ST25DV emulator.
 * @param variant Variant to emulate.
 */
void st25dv_emulator_reset(const struct emul *target, enum st25dv_emulator_variant variant);

/**
 * @brief Get the non-volatile content of the device.
 *
 * @param target ST25DV emulator.
 * @param[out] content Content.
 */
void st25dv_emulator_get_content(const struct emul *target,
				 struct st25dv_emulator_content *content);

/**
 * @brief Start the emulator again with the content of another run, as after a power loss.
 *
 * The rest of the state is the one of st25dv_emulator_reset(): security session closed, no RF
 * field, no write cycle, no injected condition. The dynamic registers are loaded from the static
 * registers of the content.
 *
 * @param target ST25DV emulator.
 * @param content Content, from st25dv_emulator_get_content().
 *
 * @retval 0       Success.
 * @retval -EINVAL The memory size is not the one of a variant. The device is unchanged.
 */
int st25dv_emulator_set_content(const struct emul *target,
				const struct st25dv_emulator_content *content);

/**
 * @brief Read the user memory directly, as the RF side would see it without protection.
 *
 * @param target ST25DV emulator.
 * @param offset Offset of the first byte.
 * @param[out] buffer Data read.
 * @param length Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL The range is outside the user memory.
 */
int st25dv_emulator_read_memory(const struct emul *target, uint16_t offset, void *buffer,
				size_t length);

/**
 * @brief Write the user memory directly, without protection checks or write cycle.
 *
 * @param target ST25DV emulator.
 * @param offset Offset of the first byte.
 * @param data Data to write.
 * @param length Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL The range is outside the user memory.
 */
int st25dv_emulator_write_memory(const struct emul *target, uint16_t offset, const void *data,
				 size_t length);

/**
 * @brief Set a static register directly, without access checks or write cycle.
 *
 * Used to prepare unusual or protected states, for example an unknown IC reference.
 *
 * @param target ST25DV emulator.
 * @param address Address of the register in the system configuration area (0x0000–0x0023).
 * @param value New value.
 *
 * @retval 0       Success.
 * @retval -EINVAL No static register at this address.
 */
int st25dv_emulator_set_static_register(const struct emul *target, uint16_t address, uint8_t value);

/**
 * @brief Set the I2C password directly, as a provisioned unit would have it.
 *
 * The factory password is 0x00 in every byte.
 *
 * @param target ST25DV emulator.
 * @param password Password, ST25DV_PASSWORD_SIZE bytes, most significant byte first.
 */
void st25dv_emulator_set_password(const struct emul *target, const uint8_t *password);

/**
 * @brief Check whether the I2C security session is open.
 *
 * @param target ST25DV emulator.
 *
 * @retval true  The session is open.
 * @retval false The session is closed.
 */
bool st25dv_emulator_is_session_open(const struct emul *target);

/**
 * @brief Make the RF interface busy or free.
 *
 * While the RF interface is busy the device acknowledges no I2C transfer.
 *
 * @param target ST25DV emulator.
 * @param busy true while an RF request is in progress.
 */
void st25dv_emulator_set_rf_busy(const struct emul *target, bool busy);

/**
 * @brief Make an RF field appear or disappear.
 *
 * The field powers the device, also in low power down. Reports FIELD_RISING, or FIELD_FALLING
 * when VCC powers the device, if GPO1 enables FIELD_CHANGE: interrupt status and GPO pulse
 * (see the fidelity sheet for the RF modes).
 *
 * @param target ST25DV emulator.
 * @param present true while a reader field couples to the antenna.
 */
void st25dv_emulator_set_rf_field(const struct emul *target, bool present);

/**
 * @brief Write the user memory as an RF reader would (Write Single or Multiple Blocks).
 *
 * Needs the RF field. Refused in the RF disable, sleep and off modes, while the fast transfer
 * mode is enabled, across an area border, in an area protected for RF (the RF user session is
 * not modelled) and in a block locked by LOCK_CCFILE. Reports RF_WRITE if GPO1 enables it.
 *
 * @param target ST25DV emulator.
 * @param offset Offset of the first byte, a multiple of the 4-byte RF block.
 * @param data Data, one to four RF blocks.
 * @param length Number of bytes.
 *
 * @retval 0       The data is written.
 * @retval -ENODEV No RF field.
 * @retval -EINVAL Not whole RF blocks, more than four blocks, or outside the user memory.
 * @retval -EACCES The device refuses the write.
 */
int st25dv_emulator_rf_write(const struct emul *target, uint16_t offset, const void *data,
			     size_t length);

/**
 * @brief Set the write time of one EEPROM row.
 *
 * The default is the datasheet maximum (tW, 5 ms).
 *
 * @param target ST25DV emulator.
 * @param write_time_us Write time of one row, in microseconds.
 */
void st25dv_emulator_set_write_time(const struct emul *target, uint32_t write_time_us);

/**
 * @brief Refuse the next transfers, as a bus fault would.
 *
 * Device selects without data count as transfers.
 *
 * @param target ST25DV emulator.
 * @param count Number of transfers to refuse.
 */
void st25dv_emulator_refuse_next_transfers(const struct emul *target, unsigned int count);

/**
 * @brief Check whether the device is in low power down.
 *
 * @param target ST25DV emulator.
 *
 * @retval true  The low-power-down line is high: the device is not powered from VCC.
 * @retval false The device is powered from VCC.
 */
bool st25dv_emulator_is_low_power_down(const struct emul *target);

/**
 * @brief Read the I2C traffic counters since the last reset.
 *
 * @param target ST25DV emulator.
 * @param[out] statistics Counters.
 */
void st25dv_emulator_get_statistics(const struct emul *target,
				    struct st25dv_emulator_statistics *statistics);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_ST25DV_EMULATOR_H_ */
