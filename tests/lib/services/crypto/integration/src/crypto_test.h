/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service on the STSAFE-A120 driver and its emulator: shared
 * definitions.
 */

#ifndef CRYPTO_TEST_H_
#define CRYPTO_TEST_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/drivers/emul.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/drivers/provisioning_data.h>
#include <tessera/user_data_erase.h>

/** Longest wait for the service to react to an application state or to end an operation. */
#define CRYPTO_TEST_REACTION_TIMEOUT_MS 2000

/** Host keys of the unit: the host MAC key, then the host cipher key. */
extern const uint8_t crypto_test_unit_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE];

/** Host keys of another unit. */
extern const uint8_t crypto_test_other_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE];

/** Emulator of the STSAFE-A120. */
extern const struct emul *const crypto_test_emulator;

/** Status of an operation called before the module was started. */
extern psa_status_t crypto_test_status_before_start;

/**
 * @brief Suite setup: call an operation, then start the crypto module, once for every suite.
 *
 * @return NULL: no fixture.
 */
void *crypto_test_start_module(void);

/**
 * @brief Suite setup before each test: the service quiesced then back in Run, a new secure element
 * that the driver does not know yet, and a unit without provisioning data.
 *
 * @param fixture Unused.
 */
void crypto_test_reset(void *fixture);

/**
 * @brief Write host keys in the provisioning data of the unit.
 *
 * @param keys Host MAC key, then host cipher key.
 */
void crypto_test_provision_unit(const uint8_t *keys);

/**
 * @brief Write host keys in the emulated secure element, as for a device paired before the test.
 *
 * @param keys Host MAC key, then host cipher key.
 */
void crypto_test_pair_device(const uint8_t *keys);

/**
 * @brief Provision the unit and pair its secure element with the same host keys.
 */
void crypto_test_prepare_paired_unit(void);

/**
 * @brief Publish an application lifecycle state, as the application does.
 *
 * @param lifecycle_state Lifecycle state.
 */
void crypto_test_publish_application_state(enum application_lifecycle_state lifecycle_state);

/**
 * @brief Publish the Init lifecycle state, as the application does at start-up.
 *
 * @param image_in_test_mode The image runs in test mode: the service runs its self-test.
 */
void crypto_test_publish_init(bool image_in_test_mode);

/**
 * @brief Publish the Erase lifecycle state with a step of the erase of the user data.
 *
 * @param step Step.
 */
void crypto_test_publish_erase(enum user_data_erase_step step);

/**
 * @brief Read the state of the service.
 *
 * @return Last state published on crypto_state_channel.
 */
struct crypto_state_message crypto_test_read_state(void);

/**
 * @brief Wait until the service reports a quiesce state.
 *
 * @param quiesced Quiesce state expected.
 *
 * @retval true  The service reports it.
 * @retval false It does not, within CRYPTO_TEST_REACTION_TIMEOUT_MS.
 */
bool crypto_test_wait_for_quiesced(bool quiesced);

/**
 * @brief Wait until the service reports whether the self-test of Init has run.
 *
 * @param self_test_done Report expected.
 *
 * @retval true  The service reports it.
 * @retval false It does not, within CRYPTO_TEST_REACTION_TIMEOUT_MS.
 */
bool crypto_test_wait_for_self_test(bool self_test_done);

/**
 * @brief Wait until the service reports a health.
 *
 * @param healthy Health expected.
 *
 * @retval true  The service reports it.
 * @retval false It does not, within CRYPTO_TEST_REACTION_TIMEOUT_MS.
 */
bool crypto_test_wait_for_health(bool healthy);

/**
 * @brief Wait until the supply of the secure element is in a state.
 *
 * @param powered Supply state expected.
 * @param timeout_ms Longest wait, in milliseconds.
 *
 * @retval true  The supply is in that state.
 * @retval false It is not, within the timeout.
 */
bool crypto_test_wait_for_power(bool powered, int timeout_ms);

/**
 * @brief Number of states published as busy since the last reset.
 *
 * @return Publications of crypto_state_channel with CRYPTO_ACTIVITY_BUSY.
 */
unsigned int crypto_test_busy_publications(void);

/**
 * @brief Number of power-ups of the secure element since the last reset.
 *
 * @return Times the supply was switched on.
 */
unsigned int crypto_test_power_ups(void);

/**
 * @brief Number of commands that the emulated secure element has processed since its reset.
 *
 * @return Number of command frames, valid or not.
 */
unsigned int crypto_test_commands(void);

#endif /* CRYPTO_TEST_H_ */
