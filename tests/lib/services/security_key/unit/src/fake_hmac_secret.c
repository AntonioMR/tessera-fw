/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake hmac-secret of the unit tests of the security key service.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "fake_hmac_secret.h"
#include "security_key_hmac_secret.h"

struct fake_hmac_secret fake_hmac_secret;

void fake_hmac_secret_reset(void)
{
	(void)memset(&fake_hmac_secret, 0, sizeof(fake_hmac_secret));
	fake_hmac_secret.status = SECURITY_KEY_CTAP_STATUS_OK;
	fake_hmac_secret.health = SECURITY_KEY_CTAP_HEALTH_UNCHANGED;
}

enum security_key_ctap_status security_key_hmac_secret_compute(
	const struct security_key_credential_relying_party *relying_party, const uint8_t *id,
	bool user_verified, const struct security_key_ctap_hmac_secret_input *input,
	uint8_t *output, size_t *output_length, enum security_key_ctap_health *health)
{
	ARG_UNUSED(id);
	zassert_true(relying_party->open, "relying party not open");

	fake_hmac_secret.count++;
	fake_hmac_secret.user_verified = user_verified;
	fake_hmac_secret.salt_encrypted_size = input->salt_encrypted_size;
	*health = fake_hmac_secret.health;
	*output_length = 0U;
	if (fake_hmac_secret.status != SECURITY_KEY_CTAP_STATUS_OK) {
		return fake_hmac_secret.status;
	}
	(void)memset(output, 0xe5, FAKE_HMAC_SECRET_OUTPUT_SIZE);
	*output_length = FAKE_HMAC_SECRET_OUTPUT_SIZE;

	return SECURITY_KEY_CTAP_STATUS_OK;
}
