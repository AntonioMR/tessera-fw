/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup update_report
 * @brief Update report: public interface.
 */

#ifndef TESSERA_UPDATE_REPORT_H_
#define TESSERA_UPDATE_REPORT_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup update_report Update report
 * @ingroup bootloader_hooks
 * @brief Report of MCUboot to the application on the last update.
 *
 * After a revert MCUboot marks the previous image as confirmed, so the application it starts
 * cannot tell that an update was reverted. MCUboot records the revert in one byte of retained
 * memory, the devicetree node update_report, and the application reads and clears it at
 * start-up. The byte is kept across resets and lost at a power-on reset.
 * @{
 */

/** Value of the report after a revert. Any other value, 0 after a power-on reset, is no report. */
#define UPDATE_REPORT_REVERTED 0x52U

/**
 * @brief Record that MCUboot reverted the application. Called by MCUboot.
 *
 * @retval 0  The revert is recorded.
 * @retval <0 Error from the retention API.
 */
int update_report_record_revert(void);

/**
 * @brief Read the report and clear it. Called by the application at start-up.
 *
 * @param[out] reverted true if MCUboot reverted an update before this start-up.
 *
 * @retval 0  The report is read and cleared.
 * @retval <0 Error from the retention API: *reverted is false.
 */
int update_report_take(bool *reverted);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_UPDATE_REPORT_H_ */
