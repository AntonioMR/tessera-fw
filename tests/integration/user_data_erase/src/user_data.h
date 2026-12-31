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
 * @brief Check that both devices are in the factory default state of user_data_provision(), that
 * the settings partition holds nothing of the user, and that the fault record is empty.
 */
void user_data_check_erased(void);

/**
 * @brief Check that every service starts as on a new unit, and that the security event log holds
 * the erase and nothing else.
 */
void user_data_check_factory_state(void);

/**
 * @brief Press BOOT once, for the confirmation that waits.
 */
void user_data_press_boot(void);

#endif /* USER_DATA_H_ */
