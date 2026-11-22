/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the password keyboard service: shared test support.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>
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
#include "password_test.h"
#include "stsafe_a120_bus.h"

MODULE_RUNTIME_DECLARE(crypto);
MODULE_RUNTIME_DECLARE(password);

/* Host keys of the unit: the host MAC key, then the host cipher key. */
static const uint8_t password_test_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
	0xa7, 0x1c, 0x52, 0xe9, 0x30, 0x8b, 0xf6, 0x4d, 0x19, 0xc2, 0x75,
	0x0e, 0xbd, 0x63, 0x98, 0x2f, 0x44, 0xd1, 0x0a, 0xb7, 0x6e, 0x25,
	0xfc, 0x83, 0x5f, 0x3a, 0xe0, 0x17, 0xc9, 0x76, 0x0b, 0x92,
};

const uint8_t password_test_password[13] = {
	0x43, 0x6f, 0x6e, 0x74, 0x72, 0x61, 0x73, 0x65, 0xc3, 0xb1, 0x61, 0x2d, 0x31,
};

const struct password_slot_settings password_test_settings = {
	.layout = PASSWORD_LAYOUT_SPANISH_SPAIN,
	.omitted_count = 3U,
	.enter = true,
};

const uint8_t password_test_record_header[PASSWORD_SLOT_RECORD_HEADER_SIZE] = {
	0x03, 0x0d, 0x0c, 0x03, 0x0a, 0x00, 0x00, 0x00,
};

int password_test_results_before_start[4];

const struct emul *const password_test_emulator = EMUL_DT_GET(DT_NODELABEL(stsafe));

/* The secure element. */
static const struct device *const password_test_device = DEVICE_DT_GET(DT_NODELABEL(stsafe));

/* Emulated provisioning data. */
static const struct device *const password_test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

void password_test_publish_application_state(enum application_lifecycle_state lifecycle_state,
					     enum application_run_substate run_substate)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = run_substate,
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

bool password_test_wait_for_crypto_health(bool healthy)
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

void password_test_new_secure_element(bool paired)
{
	/* The crypto service releases the secure element. */
	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
						APPLICATION_RUN_SUBSTATE_NONE);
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

	password_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN,
						APPLICATION_RUN_SUBSTATE_USB_POWERED);
	zassert_true(password_test_wait_for_crypto_quiesced(false));
}

struct password_state_message password_test_read_state(void)
{
	struct password_state_message state = {0};

	zassert_ok(zbus_chan_read(&password_state_channel, &state, K_MSEC(100)));

	return state;
}

void password_test_assert_state(bool healthy, bool available, uint8_t stored_slots)
{
	struct password_state_message state = password_test_read_state();

	zassert_equal(state.healthy, healthy);
	zassert_equal(state.available, available);
	zassert_equal(state.stored_slots, stored_slots);
}

void password_test_read_zone(size_t offset, uint8_t *buffer, size_t size)
{
	zassert_ok(stsafe_a120_emulator_read_zone(password_test_emulator, PASSWORD_TEST_DEVICE_ZONE,
						  offset, buffer, size));
}

void password_test_assert_zone_zero(size_t offset, size_t size)
{
	uint8_t bytes[PASSWORD_TEST_AREA_USED_SIZE];

	zassert_true(size <= sizeof(bytes));
	password_test_read_zone(offset, bytes, size);
	for (size_t index = 0U; index < size; index++) {
		zassert_equal(bytes[index], 0U, "byte %zu", offset + index);
	}
}

void password_test_write(uint8_t slot)
{
	zassert_ok(password_write(slot, password_test_password, sizeof(password_test_password),
				  password_test_settings, NULL, PASSWORD_TEST_TIMEOUT));
}

unsigned int password_test_commands(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(password_test_emulator, &statistics);
	return statistics.commands;
}

unsigned int password_test_read_bytes(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(password_test_emulator, &statistics);
	return statistics.read_bytes;
}

void *password_test_setup(void)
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

void password_test_before(void *fixture)
{
	ARG_UNUSED(fixture);
	password_test_new_secure_element(true);
}
