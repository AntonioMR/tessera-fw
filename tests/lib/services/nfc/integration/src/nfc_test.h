/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC content service on the ST25DV driver and its emulator: shared
 * definitions.
 */

#ifndef NFC_TEST_H_
#define NFC_TEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>

#include <tessera/application.h>
#include <tessera/drivers/st25dv.h>
#include <tessera/nfc.h>

/** Longest wait for a request of the service. */
#define NFC_TEST_TIMEOUT K_SECONDS(5)

/** Longest wait for the service to react to an application state. */
#define NFC_TEST_REACTION_TIMEOUT_MS 1000

/**
 * Longest time past CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS before a request refused by a busy
 * RF interface ends: one pause and one attempt on the emulator.
 */
#define NFC_TEST_RETRY_END_MARGIN_MS 100

/** I2C password of a provisioned unit. */
extern const uint8_t nfc_test_unit_password[ST25DV_PASSWORD_SIZE];

/** Another I2C password. */
extern const uint8_t nfc_test_other_password[ST25DV_PASSWORD_SIZE];

/** A vCard with the content of FR-03, for a fictitious person. */
extern const uint8_t nfc_test_vcard[];

/** Length of nfc_test_vcard. */
extern const size_t nfc_test_vcard_length;

/** Emulator of the ST25DV. */
extern const struct emul *const nfc_test_emulator;

/** Emulated provisioning data. */
extern const struct device *const nfc_test_provisioning_data;

/**
 * @brief Suite setup: start the NFC content module, once for every suite.
 *
 * @return NULL: no fixture.
 */
void *nfc_test_start_module(void);

/**
 * @brief Suite setup before each test: a factory-new ST25DV64KC on a unit without provisioning
 * data, and a service that knows it.
 *
 * @param fixture Unused.
 */
void nfc_test_reset(void *fixture);

/**
 * @brief Provision the unit: the password in the provisioning data and in the tag.
 *
 * @param provisioned_password Password in the provisioning data.
 * @param tag_password Password of the tag.
 */
void nfc_test_provision(const uint8_t *provisioned_password, const uint8_t *tag_password);

/**
 * @brief Read the state of the service.
 *
 * @return Last state published on nfc_state_channel.
 */
struct nfc_state_message nfc_test_read_state(void);

/**
 * @brief Publish an application lifecycle state, as the application does.
 *
 * @param lifecycle_state Lifecycle state. Run comes with the battery substate.
 */
void nfc_test_publish_application_state(enum application_lifecycle_state lifecycle_state);

/**
 * @brief Wait until the service reports a quiesce state.
 *
 * @param quiesced Quiesce state expected.
 *
 * @retval true  The service reports it.
 * @retval false It does not, within NFC_TEST_REACTION_TIMEOUT_MS.
 */
bool nfc_test_wait_for_quiesced(bool quiesced);

/**
 * @brief Check that a request refused by a busy RF interface ended once the retry time was over,
 * and not much later.
 *
 * @param start_ms Uptime at the start of the request.
 */
void nfc_test_check_retry_time_over(int64_t start_ms);

/**
 * @brief Read a static register of the tag, from the emulator.
 *
 * @param address Register address.
 *
 * @return Register value.
 */
uint8_t nfc_test_read_register(uint16_t address);

/**
 * @brief Count the EEPROM write cycles of the tag since the emulator reset.
 *
 * @return Programmed rows: user memory rows, static registers and passwords.
 */
unsigned int nfc_test_programmed_rows(void);

/**
 * @brief Fill a buffer with a pattern of printable characters that differs for every seed.
 *
 * @param[out] buffer Buffer to fill.
 * @param length Length of the buffer.
 * @param seed Seed of the pattern.
 */
void nfc_test_fill_pattern(uint8_t *buffer, size_t length, uint8_t seed);

#endif /* NFC_TEST_H_ */
