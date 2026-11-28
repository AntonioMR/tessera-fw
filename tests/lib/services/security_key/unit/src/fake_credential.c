/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake credentials of the unit tests of the security key service.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "fake_credential.h"
#include "security_key_credential.h"
#include "security_key_ctap_response.h"

struct fake_credential fake_credential;

const uint8_t fake_credential_created_id[SECURITY_KEY_CREDENTIAL_ID_SIZE] = {
	0x01, 0x00, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
	0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26,
	0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
};

/* SEQUENCE {INTEGER 1, INTEGER 2}. */
const uint8_t fake_credential_signature[8] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};

void fake_credential_reset(void)
{
	(void)memset(&fake_credential, 0, sizeof(fake_credential));
}

void fake_credential_know(const uint8_t *id)
{
	zassert_true(fake_credential.known_count < FAKE_CREDENTIAL_KNOWN_MAX);
	(void)memcpy(fake_credential.known[fake_credential.known_count], id,
		     SECURITY_KEY_CREDENTIAL_ID_SIZE);
	fake_credential.known_count++;
}

int security_key_credential_open(const uint8_t *identifier, size_t size,
				 struct security_key_credential_relying_party *relying_party)
{
	(void)memset(relying_party, 0, sizeof(*relying_party));
	fake_credential.open_count++;
	if (fake_credential.open_result != 0) {
		return fake_credential.open_result;
	}

	/* rpIdHash: the identifier repeated. */
	for (size_t index = 0U; index < sizeof(relying_party->id_hash); index++) {
		relying_party->id_hash[index] = (size != 0U) ? identifier[index % size] : 0U;
	}
	relying_party->open = true;
	fake_credential.open_depth++;

	return 0;
}

void security_key_credential_close(struct security_key_credential_relying_party *relying_party)
{
	if (relying_party->open) {
		fake_credential.open_depth--;
	}
	(void)memset(relying_party, 0, sizeof(*relying_party));
}

bool security_key_credential_is_known(
	const struct security_key_credential_relying_party *relying_party, const uint8_t *id,
	size_t size)
{
	zassert_true(relying_party->open, "relying party not open");

	if (size != SECURITY_KEY_CREDENTIAL_ID_SIZE) {
		return false;
	}
	for (size_t index = 0U; index < fake_credential.known_count; index++) {
		if (memcmp(fake_credential.known[index], id, size) == 0) {
			return true;
		}
	}

	return false;
}

int security_key_credential_create(
	const struct security_key_credential_relying_party *relying_party, uint8_t flags,
	uint8_t *id, uint8_t *public_key)
{
	zassert_true(relying_party->open, "relying party not open");

	fake_credential.created_flags = flags;
	if (fake_credential.create_result != 0) {
		return fake_credential.create_result;
	}
	(void)memcpy(id, fake_credential_created_id, sizeof(fake_credential_created_id));
	id[SECURITY_KEY_CREDENTIAL_ID_FLAGS] = flags;
	public_key[0] = 0x04U;
	(void)memset(&public_key[1], 0x5a, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE - 1U);

	return 0;
}

int security_key_credential_sign(const struct security_key_credential_relying_party *relying_party,
				 const uint8_t *id, const uint8_t *message, size_t message_size,
				 uint8_t *signature, size_t signature_size,
				 size_t *signature_length)
{
	ARG_UNUSED(message);
	zassert_true(relying_party->open, "relying party not open");

	if (fake_credential.sign_result != 0) {
		return fake_credential.sign_result;
	}
	zassert_true(signature_size >= sizeof(fake_credential_signature));
	(void)memcpy(signature, fake_credential_signature, sizeof(fake_credential_signature));
	*signature_length = sizeof(fake_credential_signature);
	fake_credential.signed_length = message_size;
	(void)memcpy(fake_credential.signed_id, id, SECURITY_KEY_CREDENTIAL_ID_SIZE);

	return 0;
}

int security_key_credential_open_hash(const uint8_t *id_hash,
				      struct security_key_credential_relying_party *relying_party)
{
	(void)memset(relying_party, 0, sizeof(*relying_party));
	fake_credential.open_count++;
	(void)memcpy(fake_credential.opened_hash, id_hash, sizeof(fake_credential.opened_hash));
	if (fake_credential.open_result != 0) {
		return fake_credential.open_result;
	}
	(void)memcpy(relying_party->id_hash, id_hash, sizeof(relying_party->id_hash));
	relying_party->open = true;
	fake_credential.open_depth++;

	return 0;
}

int security_key_credential_public_key(
	const struct security_key_credential_relying_party *relying_party, const uint8_t *id,
	uint8_t *public_key)
{
	ARG_UNUSED(id);
	zassert_true(relying_party->open, "relying party not open");

	if (fake_credential.public_key_result != 0) {
		return fake_credential.public_key_result;
	}
	public_key[0] = 0x04U;
	(void)memset(&public_key[1], 0x6b, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE - 1U);

	return 0;
}

int security_key_credential_destroy_master_secret(void)
{
	fake_credential.destroy_count++;

	return fake_credential.destroy_result;
}
