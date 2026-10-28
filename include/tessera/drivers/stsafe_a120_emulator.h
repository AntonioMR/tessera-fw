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

#include <zephyr/drivers/emul.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Counters since the last reset: I2C traffic and power sequence violations (DS14609 7.2). */
struct stsafe_a120_emulator_statistics {
	/** Transfers acknowledged. */
	unsigned int accepted_transfers;
	/** Transfers not acknowledged: device not powered, in reset or before tI2C_READY. */
	unsigned int refused_transfers;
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
 * @brief Reset the statistics and the last frame written.
 *
 * The power state follows the supply switch and RESET lines.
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

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_STSAFE_A120_EMULATOR_H_ */
