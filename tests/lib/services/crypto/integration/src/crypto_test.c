/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the crypto service: shared test support.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/module_runtime.h>

#include "stsafe_a120_bus.h"
#include "crypto_test.h"

MODULE_RUNTIME_DECLARE(crypto);

/** Notification priority of the state listener of the tests, after the modules. */
#define CRYPTO_TEST_OBSERVER_PRIORITY 2

const uint8_t crypto_test_unit_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
	0xa7, 0x1c, 0x52, 0xe9, 0x30, 0x8b, 0xf6, 0x4d, 0x19, 0xc2, 0x75,
	0x0e, 0xbd, 0x63, 0x98, 0x2f, 0x44, 0xd1, 0x0a, 0xb7, 0x6e, 0x25,
	0xfc, 0x83, 0x5f, 0x3a, 0xe0, 0x17, 0xc9, 0x76, 0x0b, 0x92,
};

const uint8_t crypto_test_other_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
	0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05,
	0x04, 0x03, 0x02, 0x01, 0x00, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5,
	0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
};

const struct emul *const crypto_test_emulator = EMUL_DT_GET(DT_NODELABEL(stsafe));

psa_status_t crypto_test_status_before_start;

/** The secure element. */
static const struct device *const crypto_test_device = DEVICE_DT_GET(DT_NODELABEL(stsafe));

/** Emulated provisioning data. */
static const struct device *const crypto_test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/** States published as busy since the last reset. */
static atomic_t crypto_test_busy_count;

/**
 * @brief Listener of crypto_state_channel: count the states published as busy.
 *
 * Runs in the context of the publisher, the crypto queue.
 *
 * @param channel crypto_state_channel.
 */
static void crypto_test_on_state(const struct zbus_channel *channel)
{
	const struct crypto_state_message *state = zbus_chan_const_msg(channel);

	if (state->activity == CRYPTO_ACTIVITY_BUSY) {
		(void)atomic_inc(&crypto_test_busy_count);
	}
}

ZBUS_LISTENER_DEFINE(crypto_test_state_listener, crypto_test_on_state);

ZBUS_CHAN_ADD_OBS(crypto_state_channel, crypto_test_state_listener, CRYPTO_TEST_OBSERVER_PRIORITY);

void *crypto_test_start_module(void)
{
	static bool started;
	int result;

	if (!started) {
		started = true;

		crypto_test_status_before_start = tessera_crypto_check_secure_element_pairing();

		result = module_runtime_prepare(MODULE_RUNTIME_GET(crypto));
		__ASSERT(result == 0, "module not prepared (%d)", result);

		result = module_runtime_start(MODULE_RUNTIME_GET(crypto), K_SECONDS(1));
		__ASSERT(result == 0, "module not started (%d)", result);
	}

	return NULL;
}

void crypto_test_reset(void *fixture)
{
	ARG_UNUSED(fixture);

	/* The service releases its power reference. */
	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(crypto_test_wait_for_quiesced(true));

	/* A start-up without host keys: the service forgets the marker of an erase of the previous
	 * test.
	 */
	provisioning_data_emulated_erase(crypto_test_provisioning_data);
	crypto_test_publish_init(false);
	zassert_true(crypto_test_wait_for_quiesced(false));
	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(crypto_test_wait_for_quiesced(true));

	stsafe_a120_emulator_reset(crypto_test_emulator);
	stsafe_a120_forget_device(crypto_test_device);

	crypto_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_true(crypto_test_wait_for_quiesced(false));

	atomic_clear(&crypto_test_busy_count);
}

void crypto_test_provision_unit(const uint8_t *keys)
{
	zassert_ok(provisioning_data_emulated_write(
		crypto_test_provisioning_data, PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS, keys,
		PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE));
}

void crypto_test_pair_device(const uint8_t *keys)
{
	zassert_ok(stsafe_a120_emulator_provision_host_keys(
		crypto_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128, keys,
		PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE, 0));
}

void crypto_test_prepare_paired_unit(void)
{
	crypto_test_provision_unit(crypto_test_unit_host_keys);
	crypto_test_pair_device(crypto_test_unit_host_keys);
}

void crypto_test_publish_application_state(enum application_lifecycle_state lifecycle_state)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_BATTERY
					: APPLICATION_RUN_SUBSTATE_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

void crypto_test_publish_init(bool image_in_test_mode)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.image_in_test_mode = image_in_test_mode,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

void crypto_test_publish_erase(enum user_data_erase_step step)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_ERASE,
		.run_substate = APPLICATION_RUN_SUBSTATE_NONE,
		.user_data_erase_step = (uint8_t)step,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

struct crypto_state_message crypto_test_read_state(void)
{
	struct crypto_state_message state = {0};

	zassert_ok(zbus_chan_read(&crypto_state_channel, &state, K_MSEC(100)));

	return state;
}

bool crypto_test_wait_for_quiesced(bool quiesced)
{
	for (int elapsed = 0; elapsed < CRYPTO_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		if (crypto_test_read_state().quiesced == quiesced) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

bool crypto_test_wait_for_self_test(bool self_test_done)
{
	for (int elapsed = 0; elapsed < CRYPTO_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		if (crypto_test_read_state().self_test_done == self_test_done) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

bool crypto_test_wait_for_health(bool healthy)
{
	for (int elapsed = 0; elapsed < CRYPTO_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		if (crypto_test_read_state().healthy == healthy) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

bool crypto_test_wait_for_power(bool powered, int timeout_ms)
{
	for (int elapsed = 0; elapsed < timeout_ms; elapsed++) {
		if (stsafe_a120_emulator_is_powered(crypto_test_emulator) == powered) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return stsafe_a120_emulator_is_powered(crypto_test_emulator) == powered;
}

unsigned int crypto_test_busy_publications(void)
{
	return (unsigned int)atomic_get(&crypto_test_busy_count);
}

unsigned int crypto_test_power_ups(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(crypto_test_emulator, &statistics);

	return statistics.power_ups;
}

unsigned int crypto_test_commands(void)
{
	struct stsafe_a120_emulator_statistics statistics;

	stsafe_a120_emulator_get_statistics(crypto_test_emulator, &statistics);

	return statistics.commands;
}
