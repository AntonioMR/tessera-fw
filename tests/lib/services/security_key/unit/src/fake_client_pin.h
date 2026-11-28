/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake ClientPIN of the unit tests of the security key service: the functions of
 * security_key_client_pin.h without cryptography nor secure element, with results that the tests
 * choose.
 */

#ifndef FAKE_CLIENT_PIN_H_
#define FAKE_CLIENT_PIN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_client_pin.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"

/** Longest result that the fake writes. */
#define FAKE_CLIENT_PIN_RESULT_SIZE_MAX 8U

/** Behaviour and record of the fake. */
struct fake_client_pin {
	/** Status of security_key_client_pin_run(). */
	enum security_key_ctap_status status;
	/** Result that it writes. */
	uint8_t result[FAKE_CLIENT_PIN_RESULT_SIZE_MAX];
	/** Length of the result. */
	size_t result_length;
	/** Health that it gives. */
	enum security_key_ctap_health health;
	/** Calls of security_key_client_pin_run(). */
	unsigned int run_count;
	/** Parameters given to the last call. */
	const uint8_t *parameters;
	/** Size of the parameters given to the last call. */
	size_t size;
	/** Size of the result buffer given to the last call. */
	size_t result_size;
	/** Calls of security_key_client_pin_power_cycle(). */
	unsigned int power_cycle_count;
	/** Status of security_key_client_pin_read_settings(). */
	enum security_key_ctap_status settings_status;
	/** Settings that it gives on success. */
	struct security_key_ctap_settings settings;
	/** Health that it gives. */
	enum security_key_ctap_health settings_health;
	/** Status of security_key_client_pin_verify(). */
	enum security_key_ctap_status verify_status;
	/** Calls of security_key_client_pin_verify(). */
	unsigned int verify_count;
	/** pin_set given to the last call. */
	bool verify_pin_set;
	/** Permission given to the last call. */
	uint32_t verify_permission;
	/** Size of the pinUvAuthParam given to the last call. */
	size_t verify_parameter_size;
	/** Size of the relying party identifier given to the last call. */
	size_t verify_relying_party_size;
	/** Calls of security_key_client_pin_spend_token(). */
	unsigned int spend_count;
	/** Status of security_key_client_pin_configure(). */
	enum security_key_ctap_status configure_status;
	/** Health that it gives. */
	enum security_key_ctap_health configure_health;
	/** Calls of security_key_client_pin_configure(). */
	unsigned int configure_count;
	/** Parameters given to the last call. */
	const uint8_t *configure_parameters;
	/** Size of the parameters given to the last call. */
	size_t configure_size;
	/** Status of security_key_client_pin_verify_management(). */
	enum security_key_ctap_status management_status;
	/** Calls of security_key_client_pin_verify_management(). */
	unsigned int management_count;
	/** Message given to the last call. */
	uint8_t management_message[16];
	/** Size of the message given to the last call. */
	size_t management_size;
	/** rpIdHash given to the last call, or NULL. */
	const uint8_t *management_relying_party_id_hash;
	/** Answer of security_key_client_pin_token_alive(). */
	bool token_alive;
};

/** The fake. */
extern struct fake_client_pin fake_client_pin;

/**
 * @brief Reset the fake: OK without a result, no PIN, no flag, health unchanged, no call.
 */
void fake_client_pin_reset(void);

#endif /* FAKE_CLIENT_PIN_H_ */
