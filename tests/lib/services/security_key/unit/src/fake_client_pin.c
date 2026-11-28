/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake ClientPIN of the unit tests of the security key service.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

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
	fake_client_pin.settings_status = SECURITY_KEY_CTAP_STATUS_OK;
	fake_client_pin.settings_health = SECURITY_KEY_CTAP_HEALTH_UNCHANGED;
	fake_client_pin.verify_status = SECURITY_KEY_CTAP_STATUS_OK;
	fake_client_pin.configure_status = SECURITY_KEY_CTAP_STATUS_OK;
	fake_client_pin.configure_health = SECURITY_KEY_CTAP_HEALTH_UNCHANGED;
	fake_client_pin.management_status = SECURITY_KEY_CTAP_STATUS_OK;
	fake_client_pin.token_alive = true;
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

enum security_key_ctap_status
security_key_client_pin_read_settings(struct security_key_ctap_settings *settings,
				      enum security_key_ctap_health *health)
{
	const struct security_key_ctap_settings none = {0};

	*health = fake_client_pin.settings_health;
	*settings = (fake_client_pin.settings_status == SECURITY_KEY_CTAP_STATUS_OK)
			    ? fake_client_pin.settings
			    : none;

	return fake_client_pin.settings_status;
}

enum security_key_ctap_status
security_key_client_pin_verify(const struct security_key_ctap_pin_auth *pin_auth, bool pin_set,
			       uint32_t permission, const uint8_t *client_data_hash,
			       const struct security_key_ctap_bytes *relying_party_id,
			       enum security_key_ctap_health *health)
{
	ARG_UNUSED(client_data_hash);
	ARG_UNUSED(health);

	fake_client_pin.verify_count++;
	fake_client_pin.verify_pin_set = pin_set;
	fake_client_pin.verify_permission = permission;
	fake_client_pin.verify_parameter_size = pin_auth->parameter.size;
	fake_client_pin.verify_relying_party_size = relying_party_id->size;

	return fake_client_pin.verify_status;
}

void security_key_client_pin_spend_token(void)
{
	fake_client_pin.spend_count++;
}

enum security_key_ctap_status
security_key_client_pin_configure(const uint8_t *parameters, size_t size,
				  enum security_key_ctap_health *health)
{
	fake_client_pin.configure_count++;
	fake_client_pin.configure_parameters = parameters;
	fake_client_pin.configure_size = size;
	*health = fake_client_pin.configure_health;

	return fake_client_pin.configure_status;
}

enum security_key_ctap_status
security_key_client_pin_verify_management(const struct security_key_ctap_pin_auth *pin_auth,
					  const uint8_t *message, size_t size,
					  const uint8_t *relying_party_id_hash)
{
	ARG_UNUSED(pin_auth);

	fake_client_pin.management_count++;
	fake_client_pin.management_size = size;
	(void)memcpy(fake_client_pin.management_message, message,
		     MIN(size, sizeof(fake_client_pin.management_message)));
	fake_client_pin.management_relying_party_id_hash = relying_party_id_hash;

	return fake_client_pin.management_status;
}

bool security_key_client_pin_token_alive(void)
{
	return fake_client_pin.token_alive;
}
