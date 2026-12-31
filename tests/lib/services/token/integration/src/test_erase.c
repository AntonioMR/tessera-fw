/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service: erase of the card in the erase of the user data, on the
 * raw content of the emulated secure element.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/token.h>
#include <tessera/user_data_erase.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_integration.h"
#include "token_key.h"
#include "token_openpgp.h"
#include "token_pin.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* Longest wait for the result: each part without an answer takes a while. */
#define TEST_ERASE_TIMEOUT_MS 15000

/* More refusals than the transfers of a test: the secure element does not answer. */
#define TEST_SILENT_TRANSFERS 100000U

/* Zone of the STSAFE-A120 that is data zone 0 of the crypto service: the OpenPGP area. */
#define TEST_AREA_DEVICE_ZONE 9U

/* Zone of the STSAFE-A120 that is data zone 1 of the crypto service: the certificates. */
#define TEST_CERTIFICATES_DEVICE_ZONE 11U

/* Size of the certificate places. */
#define TEST_CERTIFICATES_SIZE (TOKEN_STORE_CERTIFICATE_COUNT * TOKEN_STORE_CERTIFICATE_PLACE_SIZE)

/* Byte of an area that the token did not write. */
#define TEST_FOREIGN_BYTE 0xA5U

/* GENERATE ASYMMETRIC KEY PAIR of the signature key, then of the decryption key. */
static const uint8_t test_generate_signature[] = {0x00,
						  TOKEN_OPENPGP_INSTRUCTION_GENERATE,
						  TOKEN_OPENPGP_GENERATE_NEW,
						  0x00,
						  0x02,
						  0xB6,
						  0x00,
						  0x00};
static const uint8_t test_generate_decryption[] = {0x00,
						   TOKEN_OPENPGP_INSTRUCTION_GENERATE,
						   TOKEN_OPENPGP_GENERATE_NEW,
						   0x00,
						   0x02,
						   0xB8,
						   0x00,
						   0x00};

/* Bytes of a zone of the emulated secure element. */
static uint8_t test_zone[MAX(TOKEN_AREA_SIZE, TEST_CERTIFICATES_SIZE)];

/**
 * @brief Publish a step of the erase of the user data, as the application does.
 *
 * @param step Step.
 */
static void test_publish_erase(enum user_data_erase_step step)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.user_data_erase_step = (uint8_t)step,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Read the result of the token in the erase.
 *
 * @return Result.
 */
static enum user_data_erase_result test_erase_result(void)
{
	struct token_state_message state;

	zassert_ok(zbus_chan_read(&token_state_channel, &state, K_MSEC(100)));

	return state.erase_result;
}

/**
 * @brief Wait for the result of the token in the erase.
 *
 * @return Result, USER_DATA_ERASE_RESULT_NONE without one in time.
 */
static enum user_data_erase_result test_wait_for_erase(void)
{
	for (int elapsed = 0; elapsed < TEST_ERASE_TIMEOUT_MS; elapsed++) {
		const enum user_data_erase_result result = test_erase_result();

		if (result != USER_DATA_ERASE_RESULT_NONE) {
			return result;
		}
		k_sleep(K_MSEC(1));
	}

	return USER_DATA_ERASE_RESULT_NONE;
}

/**
 * @brief Tell whether bytes of a zone of the emulated secure element are zeros.
 *
 * @param zone Zone of the device.
 * @param offset Offset of the first byte.
 * @param size Number of bytes.
 *
 * @retval true  They are.
 * @retval false The zone holds data.
 */
static bool test_zone_is_zero(uint8_t zone, size_t offset, size_t size)
{
	zassert_ok(stsafe_a120_emulator_read_zone(token_integration_emulator, zone, offset,
						  test_zone, size));
	for (size_t index = 0U; index < size; index++) {
		if (test_zone[index] != 0U) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Tell whether a symmetric key slot of the emulated secure element holds a key.
 *
 * @param slot Slot.
 *
 * @retval true  It does.
 * @retval false It is empty.
 */
static bool test_symmetric_key_is_present(uint8_t slot)
{
	struct stsafe_a120_emulator_symmetric_key_slot content;

	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(token_integration_emulator, slot,
							       &content));

	return content.present;
}

/**
 * @brief Read the public key of the key pair that a private key slot of the emulated secure
 * element holds.
 *
 * @param slot Slot.
 * @param[out] public_key Public key, TOKEN_AREA_PUBLIC_KEY_SIZE_MAX bytes.
 *
 * @return Length of the public key.
 */
static size_t test_read_key_pair(uint8_t slot, uint8_t *public_key)
{
	size_t length = 0U;

	zassert_ok(stsafe_a120_emulator_get_public_key(token_integration_emulator, slot, public_key,
						       TOKEN_AREA_PUBLIC_KEY_SIZE_MAX, &length));

	return length;
}

/**
 * @brief Run a command that must succeed.
 *
 * @param command Command APDU.
 * @param length Length of the command.
 */
static void test_command_succeeds(const uint8_t *command, size_t length)
{
	zassert_ok(token_integration_run(TOKEN_OPERATION_COMMAND, command, length));
	zassert_true(token_integration_answer_length >= TOKEN_APDU_STATUS_WORD_SIZE);
	zassert_equal(sys_get_be16(&token_integration_answer[token_integration_answer_length -
							     TOKEN_APDU_STATUS_WORD_SIZE]),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/**
 * @brief Start the modules once.
 *
 * @return Unused fixture.
 */
static void *erase_setup(void)
{
	token_integration_start_modules();

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired and configured, with a card that holds
 * PINs, a signature key, a decryption key and a certificate.
 *
 * @param fixture Unused.
 */
static void erase_before(void *fixture)
{
	static const uint8_t certificate[] = {0x30, 0x03, 0x02, 0x01, 0x01};

	ARG_UNUSED(fixture);

	token_integration_new_secure_element(true, true);
	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
	token_integration_open_session();
	zassert_equal(token_integration_verify(TOKEN_OPENPGP_REFERENCE_ADMIN_PIN, TEST_ADMIN_PIN),
		      TOKEN_APDU_STATUS_SUCCESS);
	test_command_succeeds(test_generate_signature, sizeof(test_generate_signature));
	test_command_succeeds(test_generate_decryption, sizeof(test_generate_decryption));
	zassert_ok(token_store_write_certificate(TOKEN_STORE_CERTIFICATE_COUNT - 1U, certificate,
						 sizeof(certificate)));
}

/**
 * @brief After each test: the secure element answers, the application is in Run, no session.
 *
 * @param fixture Unused.
 */
static void erase_after(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_refuse_next_transfers(token_integration_emulator, 0U);
	token_integration_publish_application_state(false);
	(void)token_release(TOKEN_TRANSPORT_USB);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	token_integration_purge_events();
}

/**
 * @brief Check that the emulated secure element holds nothing of the card.
 */
static void test_check_erased(void)
{
	zassert_true(
		test_zone_is_zero(TEST_AREA_DEVICE_ZONE, TOKEN_AREA_ZONE_OFFSET, TOKEN_AREA_SIZE));
	zassert_true(test_zone_is_zero(TEST_CERTIFICATES_DEVICE_ZONE,
				       TOKEN_STORE_CERTIFICATES_OFFSET, TEST_CERTIFICATES_SIZE));
	zassert_false(test_symmetric_key_is_present(TOKEN_KEY_WRAPPING_SLOT));
	zassert_false(test_symmetric_key_is_present(TOKEN_PIN_KEY_SLOT));
}

ZTEST_SUITE(token_erase, NULL, erase_setup, erase_before, erase_after, NULL);

/** @verifies REG-08, FW-26 */
ZTEST(token_erase, test_services_step_erases_the_card)
{
	uint8_t before[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX] = {0};
	uint8_t after[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX] = {0};
	size_t length;

	length = test_read_key_pair(TOKEN_KEY_SLOT_SIGNATURE, before);
	zassert_true(test_symmetric_key_is_present(TOKEN_KEY_WRAPPING_SLOT));

	test_publish_erase(USER_DATA_ERASE_STEP_BEGIN);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	zassert_equal(test_erase_result(), USER_DATA_ERASE_RESULT_NONE);
	zassert_true(test_symmetric_key_is_present(TOKEN_PIN_KEY_SLOT), "nothing erased yet");

	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	test_check_erased();

	/* The private key of the user was replaced in the secure element. */
	(void)test_read_key_pair(TOKEN_KEY_SLOT_SIGNATURE, after);
	zassert_true(memcmp(before, after, length) != 0);

	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	zassert_equal(test_erase_result(), USER_DATA_ERASE_RESULT_NONE);

	/* As a new badge: the card takes its first PINs again. */
	token_integration_publish_application_state(false);
	token_integration_wait_for_availability(true);
	zassert_true(token_integration_read_setup().factory);
	token_integration_set_up(TEST_USER_PIN, TEST_ADMIN_PIN, NULL);
}

/** @verifies REG-08, FW-26 */
ZTEST(token_erase, test_area_that_is_not_valid_is_erased)
{
	(void)memset(test_zone, TEST_FOREIGN_BYTE, TOKEN_AREA_SIZE);
	zassert_ok(stsafe_a120_emulator_write_zone(token_integration_emulator,
						   TEST_AREA_DEVICE_ZONE, TOKEN_AREA_ZONE_OFFSET,
						   test_zone, TOKEN_AREA_SIZE));

	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	test_check_erased();
}

/** @verifies REG-08, FW-26 */
ZTEST(token_erase, test_empty_secure_element_is_erased)
{
	/* Paired, but its symmetric key slots were never configured. */
	token_integration_new_secure_element(true, false);

	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	test_check_erased();
}

/** @verifies REG-08, FW-26 */
ZTEST(token_erase, test_part_that_fails_does_not_stop_the_others)
{
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		token_integration_emulator, STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_NEVER, false, false));

	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);

	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_FAILED);
	zassert_true(test_symmetric_key_is_present(TOKEN_KEY_WRAPPING_SLOT));
	zassert_true(
		test_zone_is_zero(TEST_AREA_DEVICE_ZONE, TOKEN_AREA_ZONE_OFFSET, TOKEN_AREA_SIZE));
	zassert_true(test_zone_is_zero(TEST_CERTIFICATES_DEVICE_ZONE,
				       TOKEN_STORE_CERTIFICATES_OFFSET, TEST_CERTIFICATES_SIZE));
}

/** @verifies REG-08, FW-26 */
ZTEST(token_erase, test_secure_element_without_an_answer_fails_and_a_later_erase_succeeds)
{
	struct crypto_state_message crypto_state;

	stsafe_a120_emulator_refuse_next_transfers(token_integration_emulator,
						   TEST_SILENT_TRANSFERS);
	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_FAILED);
	zassert_true(token_integration_wait_for_health(false));
	zassert_ok(zbus_chan_read(&crypto_state_channel, &crypto_state, K_MSEC(100)));
	zassert_false(crypto_state.healthy);

	stsafe_a120_emulator_refuse_next_transfers(token_integration_emulator, 0U);
	token_integration_publish_application_state(false);
	token_integration_wait_for_availability(true);
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	zassert_equal(test_erase_result(), USER_DATA_ERASE_RESULT_NONE);

	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	test_check_erased();
	zassert_true(token_integration_wait_for_health(true));
}

/** @verifies REG-08, FW-26 */
ZTEST(token_erase, test_setup_is_refused_until_the_erase_ends)
{
	test_publish_erase(USER_DATA_ERASE_STEP_SERVICES);
	zassert_equal(test_wait_for_erase(), USER_DATA_ERASE_RESULT_DONE);
	test_publish_erase(USER_DATA_ERASE_STEP_STORAGE);

	zassert_equal(token_integration_request_setup(TEST_USER_PIN, TEST_ADMIN_PIN, NULL, NULL),
		      -ESHUTDOWN);
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U),
		      -EACCES);
	test_check_erased();
}
