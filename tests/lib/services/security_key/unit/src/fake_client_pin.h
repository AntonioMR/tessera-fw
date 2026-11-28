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
};

/** The fake. */
extern struct fake_client_pin fake_client_pin;

/**
 * @brief Reset the fake: OK without a result, health unchanged, no call.
 */
void fake_client_pin_reset(void);

#endif /* FAKE_CLIENT_PIN_H_ */
