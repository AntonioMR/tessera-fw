/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake ClientPIN of the unit tests of the security key service.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fake_client_pin.h"
#include "security_key_client_pin.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"

struct fake_client_pin fake_client_pin;

void fake_client_pin_reset(void)
{
	(void)memset(&fake_client_pin, 0, sizeof(fake_client_pin));
	fake_client_pin.status = SECURITY_KEY_CTAP_STATUS_OK;
	fake_client_pin.health = SECURITY_KEY_CTAP_HEALTH_UNCHANGED;
}

enum security_key_ctap_status security_key_client_pin_run(const uint8_t *parameters, size_t size,
							  uint8_t *result, size_t result_size,
							  size_t *result_length,
							  enum security_key_ctap_health *health)
{
	fake_client_pin.run_count++;
	fake_client_pin.parameters = parameters;
	fake_client_pin.size = size;
	fake_client_pin.result_size = result_size;

	*health = fake_client_pin.health;
	*result_length = 0U;
	if (fake_client_pin.status == SECURITY_KEY_CTAP_STATUS_OK) {
		(void)memcpy(result, fake_client_pin.result, fake_client_pin.result_length);
		*result_length = fake_client_pin.result_length;
	}

	return fake_client_pin.status;
}

void security_key_client_pin_power_cycle(void)
{
	fake_client_pin.power_cycle_count++;
}
