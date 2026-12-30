/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared code of the integration tests of the security key service.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/module_runtime.h>
#include <tessera/security_key.h>

#include "fake_security_key_hid.h"
#include "security_key_ctaphid.h"
#include "security_key_test.h"
#include "stsafe_a120_bus.h"

MODULE_RUNTIME_DECLARE(crypto);
MODULE_RUNTIME_DECLARE(security_key);

/* Message received by the last security_key_test_receive(). */
struct security_key_test_message security_key_test_received;

/**
 * @brief Send a message as the host does.
 *
 * @param channel Channel.
 * @param command Command.
 * @param data Data. May be NULL if length is 0.
 * @param length Length.
 */
void security_key_test_send(uint32_t channel, uint8_t command, const uint8_t *data, size_t length)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];

	for (size_t index = 0U; index < security_key_ctaphid_report_count(length); index++) {
		zassert_ok(security_key_ctaphid_write_report(channel, command, data, length, index,
							     report));
		fake_security_key_hid_host_send(report);
	}
}

/**
 * @brief Receive the next message other than a keepalive, as the host does, into
 * security_key_test_received.
 *
 * @param timeout Longest wait for each report.
 *
 * @retval 0       A message.
 * @retval -EAGAIN No report within the timeout.
 */
int security_key_test_receive(k_timeout_t timeout)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	size_t received;

	(void)memset(&security_key_test_received, 0, sizeof(security_key_test_received));

	for (;;) {
		if (fake_security_key_hid_host_take(report, timeout) != 0) {
			return -EAGAIN;
		}
		zassert_true((report[4] & 0x80U) != 0U, "continuation packet without a message");
		if (report[4] != SECURITY_KEY_CTAPHID_COMMAND_KEEPALIVE) {
			break;
		}
		security_key_test_received.keepalives++;
		zassert_true(security_key_test_received.keepalives <=
				     SECURITY_KEY_TEST_KEEPALIVE_COUNT_MAX,
			     "the command still waits for the user");
		security_key_test_received.keepalive_status = report[7];
	}

	security_key_test_received.channel = sys_get_be32(&report[0]);
	security_key_test_received.command = report[4];
	security_key_test_received.length = sys_get_be16(&report[5]);
	zassert_true(security_key_test_received.length <= sizeof(security_key_test_received.data));
	received = MIN(security_key_test_received.length,
		       (size_t)SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE);
	(void)memcpy(security_key_test_received.data, &report[7], received);

	for (uint8_t sequence = 0U; received < security_key_test_received.length; sequence++) {
		const size_t part = MIN(security_key_test_received.length - received,
					(size_t)SECURITY_KEY_CTAPHID_CONTINUATION_DATA_SIZE);

		zassert_ok(fake_security_key_hid_host_take(report, timeout), "continuation lost");
		zassert_equal(sys_get_be32(&report[0]), security_key_test_received.channel);
		zassert_equal(report[4], sequence, "sequence %u, expected %u", report[4], sequence);
		(void)memcpy(&security_key_test_received.data[received], &report[5], part);
		received += part;
	}

	return 0;
}

/**
 * @brief Check the error message received last.
 *
 * @param channel Expected channel.
 * @param error Expected error.
 */
void security_key_test_assert_error(uint32_t channel, enum security_key_ctaphid_error error)
{
	zassert_equal(security_key_test_received.channel, channel, "channel 0x%08x",
		      security_key_test_received.channel);
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_ERROR);
	zassert_equal(security_key_test_received.length, 1U);
	zassert_equal(security_key_test_received.data[0], error, "error 0x%02x, expected 0x%02x",
		      security_key_test_received.data[0], error);
}

/**
 * @brief Check that the CBOR response received last holds a status only.
 *
 * @param channel Expected channel.
 * @param status Expected status.
 */
void security_key_test_assert_cbor_status(uint32_t channel, enum security_key_ctap_status status)
{
	zassert_equal(security_key_test_received.channel, channel);
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_CBOR,
		      "command 0x%02x", security_key_test_received.command);
	zassert_equal(security_key_test_received.length, 1U, "length %zu",
		      security_key_test_received.length);
	zassert_equal(security_key_test_received.data[0], status, "status 0x%02x, expected 0x%02x",
		      security_key_test_received.data[0], status);
}

/**
 * @brief Allocate a channel with INIT on the broadcast channel.
 *
 * @return The channel.
 */
uint32_t security_key_test_allocate_channel(void)
{
	static const uint8_t nonce[SECURITY_KEY_CTAPHID_NONCE_SIZE] = {9, 8, 7, 6, 5, 4, 3, 2};

	security_key_test_send(SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL,
			       SECURITY_KEY_CTAPHID_COMMAND_INIT, nonce, sizeof(nonce));
	zassert_ok(security_key_test_receive(SECURITY_KEY_TEST_RESPONSE_TIMEOUT),
		   "no response to INIT");
	zassert_equal(security_key_test_received.channel, SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL);
	zassert_equal(security_key_test_received.command, SECURITY_KEY_CTAPHID_COMMAND_INIT);
	zassert_equal(security_key_test_received.length, SECURITY_KEY_CTAPHID_INIT_RESPONSE_SIZE);
	zassert_mem_equal(security_key_test_received.data, nonce, sizeof(nonce));

	return sys_get_be32(&security_key_test_received.data[8]);
}

/**
 * @brief Wait until the service announces a request on security_key_state_channel.
 *
 * @param request Expected request.
 */
void security_key_test_wait_for_announcement(enum application_confirmation_request request)
{
	struct security_key_state_message state;

	for (int elapsed = 0; elapsed < SECURITY_KEY_TEST_STATE_TIMEOUT_MS; elapsed += 10) {
		zassert_ok(zbus_chan_read(&security_key_state_channel, &state, K_MSEC(100)));
		if (state.confirmation_request == request) {
			return;
		}
		k_sleep(K_MSEC(10));
	}

	zassert_unreachable("request %d not announced", request);
}

/**
 * @brief Publish the state of the application, with or without a pending confirmation of the
 * USB transport.
 *
 * @param other_pending A confirmation of another requester is pending.
 */
void security_key_test_publish_application_state(bool other_pending)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN,
		.run_substate = APPLICATION_RUN_SUBSTATE_USB_POWERED,
		.confirmation_requester = other_pending
						  ? APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT
						  : APPLICATION_CONFIRMATION_REQUESTER_NONE,
		.confirmation_request = other_pending
						? APPLICATION_CONFIRMATION_REQUEST_UPLOAD_WINDOW
						: APPLICATION_CONFIRMATION_REQUEST_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Publish the outcome of the user presence, as the application does.
 *
 * @param type Outcome.
 */
void security_key_test_publish_outcome(enum application_event_type type)
{
	const struct application_event_message message = {
		.type = type,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY,
		.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE,
	};

	zassert_ok(zbus_chan_pub(&application_event_channel, &message, K_MSEC(100)));
}

/* Host keys of the unit: the host MAC key, then the host cipher key. */
static const uint8_t security_key_test_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
	0x3c, 0x91, 0x07, 0xd4, 0x6a, 0xe2, 0x58, 0x1f, 0xb3, 0x40, 0x9d,
	0x26, 0xc8, 0x7b, 0x05, 0xea, 0x81, 0x13, 0x6f, 0xd9, 0x2a, 0xb4,
	0x47, 0x0c, 0xf5, 0x98, 0x3e, 0x61, 0xa7, 0x1d, 0xc0, 0x52,
};

const struct emul *const security_key_test_emulator = EMUL_DT_GET(DT_NODELABEL(stsafe));

/* The secure element. */
static const struct device *const security_key_test_device = DEVICE_DT_GET(DT_NODELABEL(stsafe));

/* Emulated provisioning data. */
static const struct device *const security_key_test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/**
 * @brief Publish a lifecycle state of the application, without a pending confirmation.
 *
 * @param lifecycle_state Lifecycle state.
 */
static void security_key_test_publish_lifecycle(enum application_lifecycle_state lifecycle_state)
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
 * @retval false It does not, within SECURITY_KEY_TEST_STATE_TIMEOUT_MS.
 */
static bool security_key_test_wait_for_crypto_quiesced(bool quiesced)
{
	struct crypto_state_message state;

	for (int elapsed = 0; elapsed < SECURITY_KEY_TEST_STATE_TIMEOUT_MS; elapsed++) {
		zassert_ok(zbus_chan_read(&crypto_state_channel, &state, K_MSEC(100)));
		if (state.quiesced == quiesced) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

void security_key_test_new_secure_element(bool paired, bool configured)
{
	/* The crypto service releases the secure element. */
	security_key_test_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(security_key_test_wait_for_crypto_quiesced(true));

	stsafe_a120_emulator_reset(security_key_test_emulator);
	stsafe_a120_forget_device(security_key_test_device);
	provisioning_data_emulated_erase(security_key_test_provisioning_data);

	if (paired) {
		zassert_ok(provisioning_data_emulated_write(
			security_key_test_provisioning_data,
			PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS, security_key_test_host_keys,
			sizeof(security_key_test_host_keys)));
		zassert_ok(stsafe_a120_emulator_provision_host_keys(
			security_key_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128,
			security_key_test_host_keys, sizeof(security_key_test_host_keys), 0));
	}

	security_key_test_publish_application_state(false);
	zassert_true(security_key_test_wait_for_crypto_quiesced(false));

	if (configured) {
		zassert_equal(tessera_crypto_configure_secure_element(), PSA_SUCCESS);
	}
}

bool security_key_test_wait_for_health(bool healthy)
{
	struct security_key_state_message state;

	for (int elapsed = 0; elapsed < SECURITY_KEY_TEST_STATE_TIMEOUT_MS; elapsed += 10) {
		zassert_ok(zbus_chan_read(&security_key_state_channel, &state, K_MSEC(100)));
		if (state.healthy == healthy) {
			return true;
		}
		k_sleep(K_MSEC(10));
	}

	return false;
}

void security_key_test_start_modules(void)
{
	static bool started;

	if (started) {
		return;
	}
	started = true;

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(crypto)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(crypto), K_SECONDS(1)));
	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(security_key)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(security_key), K_SECONDS(1)));
}
