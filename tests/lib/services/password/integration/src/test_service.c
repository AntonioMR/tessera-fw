/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the password keyboard service on the crypto service, the STSAFE-A120
 * driver and its emulator: the slots in data zone 1 of a paired secure element.
 *
 * The expected bytes follow the layout of password_slot.h: "Contraseña-1" is 12 characters in 13
 * bytes, and its first 9 characters are 10 bytes.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/module_runtime.h>
#include <tessera/password.h>

#include "password_slot.h"
#include "stsafe_a120_bus.h"

MODULE_RUNTIME_DECLARE(crypto);
MODULE_RUNTIME_DECLARE(password);

/* Longest wait for a request of the service. */
#define PASSWORD_TEST_TIMEOUT K_SECONDS(2)

/* Longest wait for the crypto service to react to an application state. */
#define PASSWORD_TEST_REACTION_TIMEOUT_MS 2000

/* Zone of the STSAFE-A120 that is data zone 1 of the crypto service. */
#define PASSWORD_TEST_DEVICE_ZONE 11U

/* Size of the area header and the four records. */
#define PASSWORD_TEST_AREA_USED_SIZE 552U

/* Host keys of the unit: the host MAC key, then the host cipher key. */
static const uint8_t password_test_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
	0xa7, 0x1c, 0x52, 0xe9, 0x30, 0x8b, 0xf6, 0x4d, 0x19, 0xc2, 0x75,
	0x0e, 0xbd, 0x63, 0x98, 0x2f, 0x44, 0xd1, 0x0a, 0xb7, 0x6e, 0x25,
	0xfc, 0x83, 0x5f, 0x3a, 0xe0, 0x17, 0xc9, 0x76, 0x0b, 0x92,
};

/* "Contraseña-1". */
static const uint8_t password_test_password[] = {
	0x43, 0x6f, 0x6e, 0x74, 0x72, 0x61, 0x73, 0x65, 0xc3, 0xb1, 0x61, 0x2d, 0x31,
};

/* Its settings: Spanish (Spain), 3 characters left out, Enter. */
static const struct password_slot_settings password_test_settings = {
	.layout = PASSWORD_LAYOUT_SPANISH_SPAIN,
	.omitted_count = 3U,
	.enter = true,
};

/* Header of its record: flags, size, characters, left out, prefix, layout, reserved. */
static const uint8_t password_test_record_header[PASSWORD_SLOT_RECORD_HEADER_SIZE] = {
	0x03, 0x0d, 0x0c, 0x03, 0x0a, 0x00, 0x00, 0x00,
};

/* Results of the four requests made before the module was started. */
static int password_test_results_before_start[4];

/* Emulator of the STSAFE-A120. */
static const struct emul *const password_test_emulator = EMUL_DT_GET(DT_NODELABEL(stsafe));

/* The secure element. */
static const struct device *const password_test_device = DEVICE_DT_GET(DT_NODELABEL(stsafe));

/* Emulated provisioning data. */
static const struct device *const password_test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/**
 * @brief Publish an application lifecycle state, as the application does.
 *
 * @param lifecycle_state Lifecycle state.
 */
static void
password_test_publish_application_state(enum application_lifecycle_state lifecycle_state)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_USB_POWERED
					: APPLICATION_RUN_SUBSTATE_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Wait until the crypto service reports a quiesce state.
 *
 * @param quiesced Quiesce state expected.
 *
 * @retval true  The service reports it.
 * @retval false It does not, within PASSWORD_TEST_REACTION_TIMEOUT_MS.
 */
static bool password_test_wait_for_crypto_quiesced(bool quiesced)
{
	struct crypto_state_message state;

	for (int elapsed = 0; elapsed < PASSWORD_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		zassert_ok(zbus_chan_read(&crypto_state_channel, &state, K_MSEC(100)));
		if (state.quiesced == quiesced) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

/**
 * @brief Wait until the crypto service reports a health.
 *
 * @param healthy Health expected.
 *
 * @retval true  The service reports it.
 * @retval false It does not, within PASSWORD_TEST_REACTION_TIMEOUT_MS.
 */
static bool password_test_wait_for_crypto_health(bool healthy)
{
	struct crypto_state_message state;

	for (int elapsed = 0; elapsed < PASSWORD_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		zassert_ok(zbus_chan_read(&crypto_state_channel, &state, K_MSEC(100)));
		if (state.healthy == healthy) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

/**
 * @brief Put a new secure element in the unit, paired with it or not.
 *
 * @param paired Provision the unit and pair the secure element with the same host keys.
 */
static void password_test_new_secure_element(bool paired)
{
	/* The crypto service releases the secure element. */
	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(password_test_wait_for_crypto_quiesced(true));

	stsafe_a120_emulator_reset(password_test_emulator);
	stsafe_a120_forget_device(password_test_device);
	provisioning_data_emulated_erase(password_test_provisioning_data);

	if (paired) {
		zassert_ok(provisioning_data_emulated_write(
			password_test_provisioning_data,
			PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS, password_test_host_keys,
			sizeof(password_test_host_keys)));
		zassert_ok(stsafe_a120_emulator_provision_host_keys(
			password_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128,
			password_test_host_keys, sizeof(password_test_host_keys), 0));
	}

	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_true(password_test_wait_for_crypto_quiesced(false));
}

/**
 * @brief Read the state of the service.
 *
 * @return Last state published on password_state_channel.
 */
static struct password_state_message password_test_read_state(void)
{
	struct password_state_message state = {0};

	zassert_ok(zbus_chan_read(&password_state_channel, &state, K_MSEC(100)));

	return state;
}

/**
 * @brief Check the state of the service.
 *
 * @param healthy Health expected.
 * @param available Availability expected.
 * @param stored_slots Mask of the slots that hold a password.
 */
static void password_test_assert_state(bool healthy, bool available, uint8_t stored_slots)
{
	struct password_state_message state = password_test_read_state();

	zassert_equal(state.healthy, healthy);
	zassert_equal(state.available, available);
	zassert_equal(state.stored_slots, stored_slots);
}

/**
 * @brief Read bytes of data zone 1 from the emulator, as the secure element holds them.
 *
 * @param offset Offset in the zone.
 * @param[out] buffer Bytes.
 * @param size Number of bytes.
 */
static void password_test_read_zone(size_t offset, uint8_t *buffer, size_t size)
{
	zassert_ok(stsafe_a120_emulator_read_zone(password_test_emulator, PASSWORD_TEST_DEVICE_ZONE,
						  offset, buffer, size));
}

/**
 * @brief Check that bytes of data zone 1 are all zero.
 *
 * @param offset Offset in the zone.
 * @param size Number of bytes.
 */
static void password_test_assert_zone_zero(size_t offset, size_t size)
{
	uint8_t bytes[PASSWORD_TEST_AREA_USED_SIZE];

	zassert_true(size <= sizeof(bytes));
	password_test_read_zone(offset, bytes, size);
	for (size_t index = 0U; index < size; index++) {
		zassert_equal(bytes[index], 0U, "byte %zu", offset + index);
	}
}

/**
 * @brief Write the test password to a slot.
 *
 * @param slot Slot.
 */
static void password_test_write(uint8_t slot)
{
	zassert_ok(password_write(slot, password_test_password, sizeof(password_test_password),
				  password_test_settings, NULL, PASSWORD_TEST_TIMEOUT));
}

/**
 * @brief Number of commands that the secure element processed since its last reset.
 *
 * @return Command frames processed.
 */
static unsigned int password_test_commands(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(password_test_emulator, &statistics);
	return statistics.commands;
}

/**
 * @brief Suite setup: start the crypto and password keyboard modules, once for every suite.
 *
 * @return NULL: no fixture.
 */
static void *password_test_setup(void)
{
	static bool started;

	if (!started) {
		struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

		started = true;
		password_test_results_before_start[0] = password_list(statuses, K_NO_WAIT);
		password_test_results_before_start[1] =
			password_write(0U, password_test_password, sizeof(password_test_password),
				       password_test_settings, NULL, K_NO_WAIT);
		password_test_results_before_start[2] = password_clear(0U, K_NO_WAIT);
		password_test_results_before_start[3] = password_clear_all(K_NO_WAIT);

		zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(crypto)));
		zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(crypto), K_SECONDS(1)));
		zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(password)));
		zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(password), K_SECONDS(1)));
	}

	return NULL;
}

/**
 * @brief Before each test: a new secure element, paired with the unit, with zones of zeros.
 *
 * @param fixture Unused.
 */
static void password_test_before(void *fixture)
{
	ARG_UNUSED(fixture);
	password_test_new_secure_element(true);
}

ZTEST_SUITE(password_service, NULL, password_test_setup, password_test_before, NULL, NULL);

ZTEST(password_service, test_a_zone_of_zeros_holds_empty_slots)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	memset(statuses, 0xa5, sizeof(statuses));
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	for (size_t slot = 0U; slot < PASSWORD_SLOT_COUNT; slot++) {
		zassert_false(statuses[slot].stored, "slot %zu", slot);
		zassert_equal(statuses[slot].settings.omitted_count, 0U, "slot %zu", slot);
		zassert_false(statuses[slot].settings.enter, "slot %zu", slot);
	}
	password_test_assert_state(true, true, 0U);
}

/** @verifies FR-15 */
ZTEST(password_service, test_write_stores_the_record_in_the_secure_element)
{
	uint8_t record[PASSWORD_SLOT_RECORD_SIZE];
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	password_test_write(1U);

	password_test_read_zone(PASSWORD_SLOT_RECORD_OFFSET(1U), record, sizeof(record));
	zassert_mem_equal(record, password_test_record_header, PASSWORD_SLOT_RECORD_HEADER_SIZE);
	zassert_mem_equal(&record[PASSWORD_SLOT_RECORD_HEADER_SIZE], password_test_password,
			  sizeof(password_test_password));
	for (size_t index = PASSWORD_SLOT_RECORD_HEADER_SIZE + sizeof(password_test_password);
	     index < sizeof(record); index++) {
		zassert_equal(record[index], 0U, "byte %zu", index);
	}
	password_test_assert_state(true, true, BIT(1));

	/* The list gives the settings, never the password. */
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_true(statuses[1].stored);
	zassert_equal(statuses[1].settings.layout, PASSWORD_LAYOUT_SPANISH_SPAIN);
	zassert_equal(statuses[1].settings.omitted_count, 3U);
	zassert_true(statuses[1].settings.enter);
	zassert_false(statuses[0].stored);
	zassert_false(statuses[2].stored);
	zassert_false(statuses[3].stored);

	/* A new password replaces the previous one, with its own settings. */
	zassert_ok(password_write(1U, (const uint8_t *)"Pa~ss", 5U,
				  (struct password_slot_settings){
					  .layout = PASSWORD_LAYOUT_ENGLISH_UNITED_STATES,
					  .omitted_count = 1U,
				  },
				  NULL, PASSWORD_TEST_TIMEOUT));
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_equal(statuses[1].settings.layout, PASSWORD_LAYOUT_ENGLISH_UNITED_STATES);
	zassert_equal(statuses[1].settings.omitted_count, 1U);
	zassert_false(statuses[1].settings.enter);
	password_test_assert_zone_zero(PASSWORD_SLOT_PASSWORD_OFFSET(1U) + 5U,
				       PASSWORD_SLOT_RECORD_SIZE -
					       PASSWORD_SLOT_RECORD_HEADER_SIZE - 5U);
}

/** @verifies FR-15 */
ZTEST(password_service, test_write_checks_the_password_before_the_secure_element)
{
	static const uint8_t too_long[PASSWORD_SIZE_MAX + 1U] = {0x61};
	const unsigned int commands = password_test_commands();
	size_t error_position = SIZE_MAX;

	zassert_equal(password_write(0U, (const uint8_t *)"Pa~ss", 5U, password_test_settings,
				     &error_position, PASSWORD_TEST_TIMEOUT),
		      -ENOTSUP);
	zassert_equal(error_position, 2U);
	zassert_equal(password_write(0U, (const uint8_t *)"ab\xc3", 3U, password_test_settings,
				     &error_position, PASSWORD_TEST_TIMEOUT),
		      -EILSEQ);
	zassert_equal(error_position, 2U);
	zassert_equal(password_write(0U, (const uint8_t *)"abc", 3U, password_test_settings,
				     &error_position, PASSWORD_TEST_TIMEOUT),
		      -ERANGE);
	zassert_equal(password_write(0U, password_test_password, 0U, password_test_settings, NULL,
				     PASSWORD_TEST_TIMEOUT),
		      -ENODATA);
	zassert_equal(password_write(0U, too_long, sizeof(too_long), password_test_settings, NULL,
				     PASSWORD_TEST_TIMEOUT),
		      -EMSGSIZE);
	zassert_equal(password_write(PASSWORD_SLOT_COUNT, password_test_password,
				     sizeof(password_test_password), password_test_settings, NULL,
				     PASSWORD_TEST_TIMEOUT),
		      -EINVAL);
	zassert_equal(
		password_write(0U, NULL, 1U, password_test_settings, NULL, PASSWORD_TEST_TIMEOUT),
		-EINVAL);
	zassert_equal(
		password_write(0U, password_test_password, sizeof(password_test_password),
			       (struct password_slot_settings){.layout = PASSWORD_LAYOUT_COUNT},
			       NULL, PASSWORD_TEST_TIMEOUT),
		-EINVAL);

	/* None of them reached the secure element. */
	zassert_equal(password_test_commands(), commands);
	password_test_assert_zone_zero(PASSWORD_SLOT_AREA_OFFSET, PASSWORD_TEST_AREA_USED_SIZE);
}

/** @verifies FR-15 */
ZTEST(password_service, test_clear_erases_one_slot)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];
	uint8_t record[PASSWORD_SLOT_RECORD_SIZE];

	password_test_write(0U);
	password_test_write(2U);
	password_test_assert_state(true, true, BIT(0) | BIT(2));

	zassert_ok(password_clear(0U, PASSWORD_TEST_TIMEOUT));
	password_test_assert_zone_zero(PASSWORD_SLOT_RECORD_OFFSET(0U), PASSWORD_SLOT_RECORD_SIZE);
	password_test_read_zone(PASSWORD_SLOT_RECORD_OFFSET(2U), record, sizeof(record));
	zassert_mem_equal(record, password_test_record_header, PASSWORD_SLOT_RECORD_HEADER_SIZE);
	password_test_assert_state(true, true, BIT(2));

	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_false(statuses[0].stored);
	zassert_true(statuses[2].stored);

	/* An empty slot, and a slot that does not exist. */
	zassert_ok(password_clear(0U, PASSWORD_TEST_TIMEOUT));
	zassert_equal(password_clear(PASSWORD_SLOT_COUNT, PASSWORD_TEST_TIMEOUT), -EINVAL);
}

/** @verifies FR-15 */
ZTEST(password_service, test_clear_all_erases_every_slot_and_formats_the_area)
{
	static const uint8_t foreign[PASSWORD_SLOT_AREA_HEADER_SIZE] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	};
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];
	uint8_t record[PASSWORD_SLOT_RECORD_SIZE];

	password_test_write(3U);

	/* Data of another format: the service reads nothing and writes nothing over it. */
	zassert_ok(stsafe_a120_emulator_write_zone(
		password_test_emulator, PASSWORD_TEST_DEVICE_ZONE, PASSWORD_SLOT_AREA_OFFSET,
		foreign, sizeof(foreign)));
	zassert_equal(password_list(statuses, PASSWORD_TEST_TIMEOUT), -EBADMSG);
	password_test_assert_state(false, false, 0U);
	zassert_equal(password_clear(3U, PASSWORD_TEST_TIMEOUT), -EBADMSG);
	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, PASSWORD_TEST_TIMEOUT),
		      -EBADMSG);
	password_test_assert_zone_zero(PASSWORD_SLOT_RECORD_OFFSET(0U), PASSWORD_SLOT_RECORD_SIZE);
	password_test_read_zone(PASSWORD_SLOT_RECORD_OFFSET(3U), record, sizeof(record));
	zassert_mem_equal(record, password_test_record_header, PASSWORD_SLOT_RECORD_HEADER_SIZE);

	/* Clearing all formats the area again. */
	zassert_ok(password_clear_all(PASSWORD_TEST_TIMEOUT));
	password_test_assert_zone_zero(PASSWORD_SLOT_AREA_OFFSET, PASSWORD_TEST_AREA_USED_SIZE);
	password_test_assert_state(true, true, 0U);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	for (size_t slot = 0U; slot < PASSWORD_SLOT_COUNT; slot++) {
		zassert_false(statuses[slot].stored, "slot %zu", slot);
	}
}

ZTEST(password_service, test_a_damaged_record_is_reported_and_cleared)
{
	/* 12 characters in 5 bytes. */
	static const uint8_t damaged[PASSWORD_SLOT_RECORD_HEADER_SIZE] = {
		0x01, 0x05, 0x0c, 0x00, 0x05, 0x00, 0x00, 0x00,
	};
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	zassert_ok(stsafe_a120_emulator_write_zone(
		password_test_emulator, PASSWORD_TEST_DEVICE_ZONE, PASSWORD_SLOT_RECORD_OFFSET(2U),
		damaged, sizeof(damaged)));
	zassert_equal(password_list(statuses, PASSWORD_TEST_TIMEOUT), -EBADMSG);
	password_test_assert_state(false, false, 0U);

	zassert_ok(password_clear(2U, PASSWORD_TEST_TIMEOUT));
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_false(statuses[2].stored);
	password_test_assert_state(true, true, 0U);
}

ZTEST(password_service, test_an_unpaired_unit_has_no_slots)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	password_test_new_secure_element(false);

	zassert_equal(password_list(statuses, PASSWORD_TEST_TIMEOUT), -EPERM);
	password_test_assert_state(true, false, 0U);
	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, PASSWORD_TEST_TIMEOUT),
		      -EPERM);
	zassert_equal(password_clear_all(PASSWORD_TEST_TIMEOUT), -EPERM);
}

ZTEST(password_service, test_a_secure_element_that_does_not_answer)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	password_test_write(0U);

	stsafe_a120_emulator_refuse_next_transfers(password_test_emulator,
						   CONFIG_TESSERA_STSAFE_A120_RETRY_COUNT + 1U);
	zassert_equal(password_list(statuses, PASSWORD_TEST_TIMEOUT), -EIO);
	password_test_assert_state(false, false, 0U);

	/* The crypto service gave up on the read, which still runs to its end: wait for it. */
	zassert_true(password_test_wait_for_crypto_health(false));

	/* The next access succeeds and sets the health again. */
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_true(statuses[0].stored);
	password_test_assert_state(true, true, BIT(0));
}

ZTEST(password_service, test_list_refuses_no_output)
{
	zassert_equal(password_list(NULL, PASSWORD_TEST_TIMEOUT), -EINVAL);
}

ZTEST(password_service, test_requests_before_the_start_are_refused)
{
	ARRAY_FOR_EACH(password_test_results_before_start, index) {
		zassert_equal(password_test_results_before_start[index], -ENODEV, "request %zu",
			      index);
	}
}

/** @verifies FR-15 */
ZTEST(password_service, test_a_request_runs_to_its_end_when_its_caller_gives_up)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	/*
	 * The test thread is cooperative: a caller that does not wait gives up before the
	 * request runs, and the next caller finds the request slot still held.
	 */
	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, K_NO_WAIT),
		      -EAGAIN);
	zassert_equal(password_clear(0U, K_NO_WAIT), -EAGAIN);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_true(statuses[0].stored);

	zassert_equal(password_clear(0U, K_NO_WAIT), -EAGAIN);
	zassert_equal(password_clear_all(K_NO_WAIT), -EAGAIN);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_false(statuses[0].stored);

	password_test_write(1U);
	zassert_equal(password_clear_all(K_NO_WAIT), -EAGAIN);
	zassert_equal(password_list(statuses, K_NO_WAIT), -EAGAIN);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	zassert_false(statuses[1].stored);

	zassert_equal(password_list(statuses, K_NO_WAIT), -EAGAIN);
	zassert_equal(password_write(0U, password_test_password, sizeof(password_test_password),
				     password_test_settings, NULL, K_NO_WAIT),
		      -EAGAIN);
	zassert_ok(password_list(statuses, PASSWORD_TEST_TIMEOUT));
	password_test_assert_state(true, true, 0U);
}
