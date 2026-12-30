/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared code of the integration tests of the security key service: the host side of the FIDO HID
 * interface, and the application side of its channels.
 */

#ifndef SECURITY_KEY_TEST_H_
#define SECURITY_KEY_TEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>

#include <tessera/application.h>

#include "security_key_ctap_codes.h"
#include "security_key_ctaphid.h"

/*
 * Factor of the waits of the tests. On the badge target (Renode) the cryptography runs in software
 * on the emulated CPU, and so does the emulator of the secure element: every step takes longer.
 */
#if defined(CONFIG_BOARD_TESSERA)
#define SECURITY_KEY_TEST_TIME_FACTOR 20
#else
#define SECURITY_KEY_TEST_TIME_FACTOR 1
#endif

/* Longest wait for a response that comes without the user. */
#define SECURITY_KEY_TEST_RESPONSE_TIMEOUT K_MSEC(500 * SECURITY_KEY_TEST_TIME_FACTOR)

/* Longest wait for the response of a command that computes with the secure element. */
#define SECURITY_KEY_TEST_COMMAND_TIMEOUT K_MSEC(2000 * SECURITY_KEY_TEST_TIME_FACTOR)

/* Longest wait for the response of a command whose secure element refuses every transfer. */
#define SECURITY_KEY_TEST_FAULT_TIMEOUT K_MSEC(5000 * SECURITY_KEY_TEST_TIME_FACTOR)

/* More keepalives than the tests wait for: the command waits for a user who does not come. */
#define SECURITY_KEY_TEST_KEEPALIVE_COUNT_MAX (50U * SECURITY_KEY_TEST_TIME_FACTOR)

/* Longest wait for a report that must not come. */
#define SECURITY_KEY_TEST_SILENCE K_MSEC(150)

/* Longest wait for a change of the state of the service. */
#define SECURITY_KEY_TEST_STATE_TIMEOUT_MS (500 * SECURITY_KEY_TEST_TIME_FACTOR)

/* Longest message of the tests. */
#define SECURITY_KEY_TEST_MESSAGE_SIZE_MAX CONFIG_TESSERA_SECURITY_KEY_MESSAGE_SIZE_MAX

/* A message received by the host. */
struct security_key_test_message {
	/* Channel. */
	uint32_t channel;
	/* Command. */
	uint8_t command;
	/* Data. */
	uint8_t data[SECURITY_KEY_TEST_MESSAGE_SIZE_MAX];
	/* Length of the data. */
	size_t length;
	/* Keepalive messages received before it. */
	size_t keepalives;
	/* Status of the last keepalive. */
	uint8_t keepalive_status;
};

/* Message received by the last security_key_test_receive(). */
extern struct security_key_test_message security_key_test_received;

/**
 * @brief Send a message as the host does.
 *
 * @param channel Channel.
 * @param command Command.
 * @param data Data. May be NULL if length is 0.
 * @param length Length.
 */
void security_key_test_send(uint32_t channel, uint8_t command, const uint8_t *data, size_t length);

/**
 * @brief Receive the next message other than a keepalive, as the host does, into
 * security_key_test_received.
 *
 * @param timeout Longest wait for each report.
 *
 * @retval 0       A message.
 * @retval -EAGAIN No report within the timeout.
 */
int security_key_test_receive(k_timeout_t timeout);

/**
 * @brief Check the error message received last.
 *
 * @param channel Expected channel.
 * @param error Expected error.
 */
void security_key_test_assert_error(uint32_t channel, enum security_key_ctaphid_error error);

/**
 * @brief Check that the CBOR response received last holds a status only.
 *
 * @param channel Expected channel.
 * @param status Expected status.
 */
void security_key_test_assert_cbor_status(uint32_t channel, enum security_key_ctap_status status);

/**
 * @brief Allocate a channel with INIT on the broadcast channel.
 *
 * @return The channel.
 */
uint32_t security_key_test_allocate_channel(void);

/**
 * @brief Wait until the service announces a request on security_key_state_channel.
 *
 * @param request Expected request.
 */
void security_key_test_wait_for_announcement(enum application_confirmation_request request);

/**
 * @brief Publish the state of the application, with or without a pending confirmation of the
 * USB transport.
 *
 * @param other_pending A confirmation of another requester is pending.
 */
void security_key_test_publish_application_state(bool other_pending);

/**
 * @brief Publish the outcome of the user presence, as the application does.
 *
 * @param type Outcome.
 */
void security_key_test_publish_outcome(enum application_event_type type);

/**
 * @brief Start the crypto and security key modules, once for every suite.
 */
void security_key_test_start_modules(void);

/* Emulator of the secure element. */
extern const struct emul *const security_key_test_emulator;

/**
 * @brief Replace the secure element: a new emulated device, paired with the unit or not, and
 * configured for the symmetric key slots or not.
 *
 * @param paired Pair it: host keys in the provisioning data and in the device.
 * @param configured Configure it with tessera_crypto_configure_secure_element(); needs paired.
 */
void security_key_test_new_secure_element(bool paired, bool configured);

/**
 * @brief Wait until the service publishes a health.
 *
 * @param healthy Health expected.
 *
 * @retval true  Published.
 * @retval false Not within SECURITY_KEY_TEST_STATE_TIMEOUT_MS.
 */
bool security_key_test_wait_for_health(bool healthy);

#endif /* SECURITY_KEY_TEST_H_ */
