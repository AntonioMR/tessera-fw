/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the password keyboard service: shared definitions.
 */

#ifndef PASSWORD_TEST_H_
#define PASSWORD_TEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>

#include <tessera/application.h>
#include <tessera/password.h>

#include "password_slot.h"

/** Longest wait for a request or an outcome of the service. */
#define PASSWORD_TEST_TIMEOUT K_SECONDS(2)

/** Longest wait for a service to react, in milliseconds. */
#define PASSWORD_TEST_REACTION_TIMEOUT_MS 2000

/** Zone of the STSAFE-A120 that is data zone 1 of the crypto service. */
#define PASSWORD_TEST_DEVICE_ZONE 11U

/** Size of the area header and the four records. */
#define PASSWORD_TEST_AREA_USED_SIZE 552U

/** "Contraseña-1": 12 characters in 13 bytes; its first 9 characters are 10 bytes. */
extern const uint8_t password_test_password[13];

/** Its settings: Spanish (Spain), 3 characters left out, Enter. */
extern const struct password_slot_settings password_test_settings;

/** Header of its record: flags, size, characters, left out, prefix, layout, reserved. */
extern const uint8_t password_test_record_header[PASSWORD_SLOT_RECORD_HEADER_SIZE];

/** Results of list, write, clear and clear all, called before the module was started. */
extern int password_test_results_before_start[4];

/** Emulator of the STSAFE-A120. */
extern const struct emul *const password_test_emulator;

/**
 * @brief Publish an application state, as the application does.
 *
 * @param lifecycle_state Lifecycle state.
 * @param run_substate Run substate, APPLICATION_RUN_SUBSTATE_NONE outside Run.
 */
void password_test_publish_application_state(enum application_lifecycle_state lifecycle_state,
					     enum application_run_substate run_substate);

/**
 * @brief Wait until the crypto service reports a health.
 *
 * @param healthy Health expected.
 *
 * @retval true  The service reports it.
 * @retval false It does not, within PASSWORD_TEST_REACTION_TIMEOUT_MS.
 */
bool password_test_wait_for_crypto_health(bool healthy);

/**
 * @brief Put a new secure element in the unit, paired with it or not, then return to Run on USB
 * power.
 *
 * @param paired Provision the unit and pair the secure element with the same host keys.
 */
void password_test_new_secure_element(bool paired);

/**
 * @brief Read the state of the service.
 *
 * @return Last state published on password_state_channel.
 */
struct password_state_message password_test_read_state(void);

/**
 * @brief Check the health, availability and stored slots of the state of the service.
 *
 * @param healthy Health expected.
 * @param available Availability expected.
 * @param stored_slots Mask of the slots that hold a password.
 */
void password_test_assert_state(bool healthy, bool available, uint8_t stored_slots);

/**
 * @brief Read bytes of data zone 1 from the emulator, as the secure element holds them.
 *
 * @param offset Offset in the zone.
 * @param[out] buffer Bytes.
 * @param size Number of bytes.
 */
void password_test_read_zone(size_t offset, uint8_t *buffer, size_t size);

/**
 * @brief Check that bytes of data zone 1 are all zero.
 *
 * @param offset Offset in the zone.
 * @param size Number of bytes.
 */
void password_test_assert_zone_zero(size_t offset, size_t size);

/**
 * @brief Write the test password to a slot.
 *
 * @param slot Slot.
 */
void password_test_write(uint8_t slot);

/**
 * @brief Number of commands that the secure element processed since its last reset.
 *
 * @return Command frames processed.
 */
unsigned int password_test_commands(void);

/**
 * @brief Bytes of the data zones that Read commands returned since the last reset.
 *
 * @return Bytes read.
 */
unsigned int password_test_read_bytes(void);

/**
 * @brief Suite setup: start the crypto and password keyboard modules, once for every suite.
 *
 * @return NULL: no fixture.
 */
void *password_test_setup(void);

/**
 * @brief Before each test: a new secure element, paired with the unit, with zones of zeros, in
 * Run on USB power.
 *
 * @param fixture Unused.
 */
void password_test_before(void *fixture);

#endif /* PASSWORD_TEST_H_ */
