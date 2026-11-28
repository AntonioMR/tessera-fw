/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake FIDO area of the unit tests of the security key service.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "fake_store.h"
#include "security_key_store.h"

struct fake_store fake_store;

void fake_store_reset(void)
{
	(void)memset(&fake_store, 0, sizeof(fake_store));
}

int security_key_store_read_record(size_t index, uint8_t *bytes)
{
	zassert_true(index < SECURITY_KEY_STORE_RECORD_COUNT);
	if (fake_store.read_result != 0) {
		return fake_store.read_result;
	}
	(void)memcpy(bytes, fake_store.records[index], SECURITY_KEY_STORE_RECORD_SIZE);

	return 0;
}

int security_key_store_write_record(size_t index, const uint8_t *bytes)
{
	zassert_true(index < SECURITY_KEY_STORE_RECORD_COUNT);
	fake_store.write_count++;
	if (fake_store.write_result != 0) {
		return fake_store.write_result;
	}
	(void)memcpy(fake_store.records[index], bytes, SECURITY_KEY_STORE_RECORD_SIZE);

	return 0;
}

int security_key_store_erase(void)
{
	fake_store.erase_count++;
	if (fake_store.erase_result != 0) {
		return fake_store.erase_result;
	}
	(void)memset(fake_store.records, 0, sizeof(fake_store.records));

	return 0;
}
