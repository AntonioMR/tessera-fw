/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * User data of the integration test of the erase: data of every service, and the checks that
 * nothing of them remains.
 */

#ifndef USER_DATA_H_
#define USER_DATA_H_

#include <stdbool.h>
#include <stdint.h>

/**
 * @brief Stop the test with a message when a step fails.
 *
 * @param message What failed.
 * @param passed The step passed.
 */
void test_require(const char *message, bool passed);

/**
 * @brief Provision the unit as production does, then keep the content of both devices as its
 * factory default state. The application is in Run.
 */
void user_data_provision(void);

/**
 * @brief Write user data in every service, through the services: vCard, passwords, credentials and
 * PIN of the security key, keys, PINs and data of the OpenPGP card, trusted public key,
 * certificates, runtime parameters, BLE bond and fault report.
 */
void user_data_write(void);

/**
 * @brief Keep the content of both devices before and after user_data_write() across the restarts.
 */
void user_data_save_snapshots(void);

/**
 * @brief Read back what user_data_save_snapshots() kept: the checks compare with it.
 */
void user_data_load_snapshots(void);

/**
 * @brief Check that both devices are in the factory default state of user_data_provision(), that
 * the settings partition holds nothing of the user, and that the fault record is empty.
 *
 * @param tag_erased The NFC tag is erased too. Otherwise it did not answer: it must hold the vCard.
 */
void user_data_check_erased(bool tag_erased);

/**
 * @brief Check that nothing is erased: both devices as user_data_write() left them, and the BLE
 * bond in the settings partition.
 */
void user_data_check_kept(void);

/**
 * @brief Make the NFC tag refuse every transfer, or answer again.
 *
 * @param silent The tag does not answer.
 */
void user_data_set_tag_silent(bool silent);

/**
 * @brief Check that the security event log holds one erase and nothing else.
 *
 * @param failed_parts Failed parts in the event.
 * @param numbers_go_on The numbers of the log go on after the erase. A power loss between the
 *                      erase of the storage and the event loses the last number.
 */
void user_data_check_log(uint8_t failed_parts, bool numbers_go_on);

/**
 * @brief Check that every service starts as on a new unit.
 */
void user_data_check_factory_state(void);

/**
 * @brief Press BOOT once, for the confirmation that waits.
 */
void user_data_press_boot(void);

#endif /* USER_DATA_H_ */
