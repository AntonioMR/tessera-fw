/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake FIDO area of the unit tests of the security key service: the records of
 * security_key_store.h in RAM, with errors that the tests choose.
 */

#ifndef FAKE_STORE_H_
#define FAKE_STORE_H_

#include <stddef.h>
#include <stdint.h>

#include "security_key_store.h"

/** Behaviour and record of the fake. */
struct fake_store {
	/** The records. */
	uint8_t records[SECURITY_KEY_STORE_RECORD_COUNT][SECURITY_KEY_STORE_RECORD_SIZE];
	/** Result of security_key_store_read_record(). */
	int read_result;
	/** Result of security_key_store_write_record(). */
	int write_result;
	/** Result of security_key_store_erase(). */
	int erase_result;
	/** Calls of security_key_store_write_record(). */
	unsigned int write_count;
	/** Calls of security_key_store_erase(). */
	unsigned int erase_count;
};

/** The fake. */
extern struct fake_store fake_store;

/**
 * @brief Reset the fake: free records, every call succeeds.
 */
void fake_store_reset(void);

#endif /* FAKE_STORE_H_ */
