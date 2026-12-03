/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared code of the integration tests of the token service: see token_integration.h.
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
#include <tessera/token.h>

#include "stsafe_a120_bus.h"
#include "token_apdu.h"
#include "token_integration.h"
#include "token_openpgp.h"

/* Notification priority of the test listener. */
#define TOKEN_INTEGRATION_OBSERVER_PRIORITY 1

/* Poll interval of a state, in milliseconds. */
#define TOKEN_INTEGRATION_POLL_INTERVAL_MS 10

/* Polls of a state before TOKEN_INTEGRATION_TIMEOUT. */
#define TOKEN_INTEGRATION_POLL_COUNT 200

/* Longest wait to publish or read a channel. */
#define TOKEN_INTEGRATION_CHANNEL_TIMEOUT K_MSEC(100)

MODULE_RUNTIME_DECLARE(crypto);
MODULE_RUNTIME_DECLARE(token);

uint8_t token_integration_answer[TOKEN_ANSWER_SIZE_MAX];
size_t token_integration_answer_length;

/* Events published by the service. */
K_MSGQ_DEFINE(token_integration_events, sizeof(struct token_event_message), 8, 4);

/* Host keys of the unit: the host MAC key, then the host cipher key. */
static const uint8_t token_integration_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
	0x3c, 0x91, 0x07, 0xd4, 0x6a, 0xe2, 0x58, 0x1f, 0xb3, 0x40, 0x9d,
	0x26, 0xc8, 0x7b, 0x05, 0xea, 0x81, 0x13, 0x6f, 0xd9, 0x2a, 0xb4,
	0x47, 0x0c, 0xf5, 0x98, 0x3e, 0x61, 0xa7, 0x1d, 0xc0, 0x52,
};

const struct emul *const token_integration_emulator = EMUL_DT_GET(DT_NODELABEL(stsafe));

/* The secure element. */
static const struct device *const token_integration_device = DEVICE_DT_GET(DT_NODELABEL(stsafe));

/* Emulated provisioning data. */
static const struct device *const token_integration_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/**
 * @brief Listener of token_event_channel: queue each event for the test.
 *
 * Runs in the context of the publisher, the queue of the module.
 *
 * @param channel token_event_channel.
 */
static void token_integration_on_event(const struct zbus_channel *channel)
{
	const struct token_event_message *message = zbus_chan_const_msg(channel);

	(void)k_msgq_put(&token_integration_events, message, K_NO_WAIT);
}

ZBUS_LISTENER_DEFINE(token_integration_event_listener, token_integration_on_event);

ZBUS_CHAN_ADD_OBS(token_event_channel, token_integration_event_listener,
		  TOKEN_INTEGRATION_OBSERVER_PRIORITY);

/**
 * @brief Read the state of the token.
 *
 * @return The state.
 */
static struct token_state_message token_integration_state(void)
{
	struct token_state_message state;

	zassert_ok(zbus_chan_read(&token_state_channel, &state, TOKEN_INTEGRATION_CHANNEL_TIMEOUT));

	return state;
}

void token_integration_start_modules(void)
{
	static bool started;
	struct token_setup_state state;

	if (started) {
		return;
	}
	started = true;

	/* Not initialised yet: the token refuses every call. */
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U),
		      -ENODEV);
	zassert_equal(token_release(TOKEN_TRANSPORT_USB), -ENODEV);
	zassert_equal(token_read_setup(&state, K_NO_WAIT), -ENODEV);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(crypto)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(crypto), K_SECONDS(1)));
	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(token)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(token), K_SECONDS(1)));

	/* The application is still in Init. */
	zassert_false(token_integration_state().available);
	zassert_true(token_integration_state().healthy);
	zassert_equal(token_integration_state().confirmation_request,
		      APPLICATION_CONFIRMATION_REQUEST_NONE);
}

void token_integration_publish_lifecycle(enum application_lifecycle_state lifecycle_state)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_USB_POWERED
					: APPLICATION_RUN_SUBSTATE_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message,
				 TOKEN_INTEGRATION_CHANNEL_TIMEOUT));
}

void token_integration_publish_application_state(bool other_pending)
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

	zassert_ok(zbus_chan_pub(&application_state_channel, &message,
				 TOKEN_INTEGRATION_CHANNEL_TIMEOUT));
}

void token_integration_wait_for_availability(bool available)
{
	for (int poll = 0; poll < TOKEN_INTEGRATION_POLL_COUNT; poll++) {
		if (token_integration_state().available == available) {
			return;
		}
		k_msleep(TOKEN_INTEGRATION_POLL_INTERVAL_MS);
	}

	zassert_unreachable("Availability %d not announced", (int)available);
}

void token_integration_wait_for_announcement(enum application_confirmation_request request)
{
	for (int poll = 0; poll < TOKEN_INTEGRATION_POLL_COUNT; poll++) {
		if (token_integration_state().confirmation_request == request) {
			return;
		}
		k_msleep(TOKEN_INTEGRATION_POLL_INTERVAL_MS);
	}

	zassert_unreachable("Request %d not announced", (int)request);
}

bool token_integration_wait_for_health(bool healthy)
{
	for (int poll = 0; poll < TOKEN_INTEGRATION_POLL_COUNT; poll++) {
		if (token_integration_state().healthy == healthy) {
			return true;
		}
		k_msleep(TOKEN_INTEGRATION_POLL_INTERVAL_MS);
	}

	return false;
}

/**
 * @brief Publish the outcome of a request of the token, as the application does.
 *
 * @param request Request.
 * @param type Outcome.
 */
static void token_integration_publish_request_outcome(enum application_confirmation_request request,
						      enum application_event_type type)
{
	const struct application_event_message message = {
		.type = type,
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_TOKEN,
		.confirmation_request = request,
	};

	zassert_ok(zbus_chan_pub(&application_event_channel, &message,
				 TOKEN_INTEGRATION_CHANNEL_TIMEOUT));
}

void token_integration_publish_outcome(enum application_event_type type)
{
	token_integration_publish_request_outcome(APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP,
						  type);
}

void token_integration_publish_presence_outcome(enum application_event_type type)
{
	token_integration_publish_request_outcome(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE,
						  type);
}

/**
 * @brief Wait until the crypto service reports a quiesce state.
 *
 * @param quiesced Quiesce state expected.
 *
 * @return true if reported within TOKEN_INTEGRATION_TIMEOUT.
 */
static bool token_integration_wait_for_crypto_quiesced(bool quiesced)
{
	struct crypto_state_message state;

	for (int poll = 0; poll < TOKEN_INTEGRATION_POLL_COUNT; poll++) {
		zassert_ok(zbus_chan_read(&crypto_state_channel, &state,
					  TOKEN_INTEGRATION_CHANNEL_TIMEOUT));
		if (state.quiesced == quiesced) {
			return true;
		}
		k_msleep(TOKEN_INTEGRATION_POLL_INTERVAL_MS);
	}

	return false;
}

void token_integration_new_secure_element(bool paired, bool configured)
{
	/* The crypto service releases the secure element, and the token drops its copy. */
	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(token_integration_wait_for_crypto_quiesced(true));
	token_integration_wait_for_availability(false);

	stsafe_a120_emulator_reset(token_integration_emulator);
	stsafe_a120_forget_device(token_integration_device);
	provisioning_data_emulated_erase(token_integration_provisioning_data);

	if (paired) {
		zassert_ok(provisioning_data_emulated_write(
			token_integration_provisioning_data,
			PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS, token_integration_host_keys,
			sizeof(token_integration_host_keys)));
		zassert_ok(stsafe_a120_emulator_provision_host_keys(
			token_integration_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128,
			token_integration_host_keys, sizeof(token_integration_host_keys), 0));
	}

	token_integration_publish_application_state(false);
	zassert_true(token_integration_wait_for_crypto_quiesced(false));
	token_integration_wait_for_availability(true);

	if (configured) {
		zassert_equal(tessera_crypto_configure_secure_element(), PSA_SUCCESS);
	}

	token_integration_purge_events();
}

void token_integration_return_to_run(void)
{
	token_integration_publish_application_state(false);
	zassert_true(token_integration_wait_for_crypto_quiesced(false));
	token_integration_wait_for_availability(true);
}

void token_integration_purge_events(void)
{
	k_msgq_purge(&token_integration_events);
}

int token_integration_next_event(struct token_event_message *event, k_timeout_t timeout)
{
	return k_msgq_get(&token_integration_events, event, timeout);
}

int token_integration_take(void)
{
	struct token_event_message event;

	zassert_ok(k_msgq_get(&token_integration_events, &event, TOKEN_INTEGRATION_TIMEOUT),
		   "No answer announced");
	zassert_equal(event.type, TOKEN_EVENT_TYPE_ANSWERED);
	zassert_equal(event.transport, TOKEN_TRANSPORT_USB);

	return token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
				 sizeof(token_integration_answer),
				 &token_integration_answer_length);
}

int token_integration_run(enum token_operation operation, const uint8_t *command, size_t length)
{
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, operation, command, length));

	return token_integration_take();
}

uint16_t token_integration_status_word(const uint8_t *command, size_t length)
{
	zassert_ok(token_integration_run(TOKEN_OPERATION_COMMAND, command, length));
	zassert_equal(token_integration_answer_length, TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(token_integration_answer);
}

void token_integration_open_session(void)
{
	static const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2,
					 0x76, 0x00, 0x01, 0x24, 0x01};

	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(token_integration_status_word(select, sizeof(select)),
		      TOKEN_APDU_STATUS_SUCCESS);
}

uint16_t token_integration_verify(uint8_t reference, const char *pin)
{
	uint8_t command[TOKEN_COMMAND_SIZE_MAX] = {0x00, TOKEN_OPENPGP_INSTRUCTION_VERIFY,
						   TOKEN_OPENPGP_VERIFY_PRESENT, reference};
	size_t length = TOKEN_APDU_HEADER_SIZE;

	if (pin != NULL) {
		command[length] = (uint8_t)strlen(pin);
		length++;
		(void)memcpy(&command[length], pin, strlen(pin));
		length += strlen(pin);
	}

	return token_integration_status_word(command, length);
}

int token_integration_request_setup(const char *user_pin, const char *admin_pin,
				    const char *resetting_code, enum token_pin *invalid_pin)
{
	const struct token_setup_pins pins = {
		.user_pin = (const uint8_t *)user_pin,
		.user_pin_length = strlen(user_pin),
		.admin_pin = (const uint8_t *)admin_pin,
		.admin_pin_length = strlen(admin_pin),
		.resetting_code = (const uint8_t *)resetting_code,
		.resetting_code_length = (resetting_code == NULL) ? 0U : strlen(resetting_code),
	};

	return token_request_setup(&pins, invalid_pin, TOKEN_INTEGRATION_CALL_TIMEOUT);
}

struct token_setup_state token_integration_read_setup(void)
{
	struct token_setup_state state;

	zassert_ok(token_read_setup(&state, TOKEN_INTEGRATION_CALL_TIMEOUT));

	return state;
}

void token_integration_set_up(const char *user_pin, const char *admin_pin,
			      const char *resetting_code)
{
	zassert_ok(token_integration_request_setup(user_pin, admin_pin, resetting_code, NULL));
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);
	token_integration_publish_outcome(APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED);
	token_integration_wait_for_announcement(APPLICATION_CONFIRMATION_REQUEST_NONE);
	zassert_equal(token_integration_read_setup().status, TOKEN_SETUP_STATUS_DONE);
}
