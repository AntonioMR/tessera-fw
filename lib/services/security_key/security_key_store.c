/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the FIDO area of the secure element.
 *
 * See security_key_store.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <tessera/crypto_interface.h>

#include "security_key_crypto_error.h"
#include "security_key_store.h"

/** Offset of the format version. */
#define SECURITY_KEY_STORE_VERSION_OFFSET 0U

/** Offset of the flags. */
#define SECURITY_KEY_STORE_FLAGS_OFFSET 1U

/** Offset of the reserved bytes of the header. */
#define SECURITY_KEY_STORE_HEADER_RESERVED_OFFSET 2U

/** Size of the reserved bytes of the header. */
#define SECURITY_KEY_STORE_HEADER_RESERVED_SIZE 6U

/** Offset of the PIN state. */
#define SECURITY_KEY_STORE_PIN_STATE_OFFSET 8U

/** Offset of the count of wrong PINs. */
#define SECURITY_KEY_STORE_PIN_FAILURES_OFFSET 9U

/** Offset of the PIN hash. */
#define SECURITY_KEY_STORE_PIN_HASH_OFFSET 10U

/** Offset of the reserved bytes of the PIN record. */
#define SECURITY_KEY_STORE_PIN_RESERVED_OFFSET                                                     \
	(SECURITY_KEY_STORE_PIN_HASH_OFFSET + SECURITY_KEY_STORE_PIN_HASH_SIZE)

/** Size of the reserved bytes of the PIN record: the rest of the state. */
#define SECURITY_KEY_STORE_PIN_RESERVED_SIZE                                                       \
	(SECURITY_KEY_STORE_STATE_SIZE - SECURITY_KEY_STORE_PIN_RESERVED_OFFSET)

/** Flags that the format defines. */
#define SECURITY_KEY_STORE_FLAGS_KNOWN SECURITY_KEY_STORE_FLAG_ALWAYS_UV

BUILD_ASSERT(SECURITY_KEY_STORE_PIN_RESERVED_OFFSET < SECURITY_KEY_STORE_STATE_SIZE,
	     "The PIN record fits in the state");
BUILD_ASSERT(SECURITY_KEY_STORE_AREA_OFFSET + SECURITY_KEY_STORE_AREA_SIZE <=
		     TESSERA_CRYPTO_DATA_ZONE_0_SIZE,
	     "The FIDO area fits in its data zone");
BUILD_ASSERT(SECURITY_KEY_STORE_DATA_ZONE == 0U, "The size check above is for data zone 0");

/**
 * @brief Tell whether bytes are all 0.
 *
 * @param bytes Bytes.
 * @param size Number of bytes.
 *
 * @retval true  All 0.
 * @retval false Another value.
 */
static bool security_key_store_is_zero(const uint8_t *bytes, size_t size)
{
	uint8_t any = 0U;

	for (size_t index = 0U; index < size; index++) {
		any |= bytes[index];
	}

	return any == 0U;
}

/**
 * @brief Write the bytes of a state.
 *
 * @param state State.
 * @param[out] bytes Bytes, SECURITY_KEY_STORE_STATE_SIZE.
 */
void security_key_store_encode(const struct security_key_store_state *state, uint8_t *bytes)
{
	(void)memset(bytes, 0, SECURITY_KEY_STORE_STATE_SIZE);
	bytes[SECURITY_KEY_STORE_VERSION_OFFSET] = SECURITY_KEY_STORE_VERSION;
	bytes[SECURITY_KEY_STORE_FLAGS_OFFSET] =
		state->always_uv ? SECURITY_KEY_STORE_FLAG_ALWAYS_UV : 0U;
	bytes[SECURITY_KEY_STORE_PIN_STATE_OFFSET] =
		state->pin_set ? SECURITY_KEY_STORE_PIN_SET : SECURITY_KEY_STORE_PIN_UNSET;
	bytes[SECURITY_KEY_STORE_PIN_FAILURES_OFFSET] = state->pin_failures;
	if (state->pin_set) {
		(void)memcpy(&bytes[SECURITY_KEY_STORE_PIN_HASH_OFFSET], state->pin_hash,
			     SECURITY_KEY_STORE_PIN_HASH_SIZE);
	}
}

/**
 * @brief Read a state from its bytes.
 *
 * @param bytes Bytes, SECURITY_KEY_STORE_STATE_SIZE.
 * @param[out] state State.
 *
 * @retval 0        Read, the defaults for an area never written.
 * @retval -EBADMSG Another format version, unknown flags, an unknown PIN state, more wrong PINs
 *                  than SECURITY_KEY_STORE_PIN_ATTEMPTS, or reserved bytes that are not 0.
 */
int security_key_store_decode(const uint8_t *bytes, struct security_key_store_state *state)
{
	const uint8_t version = bytes[SECURITY_KEY_STORE_VERSION_OFFSET];
	const uint8_t flags = bytes[SECURITY_KEY_STORE_FLAGS_OFFSET];
	const uint8_t pin_state = bytes[SECURITY_KEY_STORE_PIN_STATE_OFFSET];
	const uint8_t failures = bytes[SECURITY_KEY_STORE_PIN_FAILURES_OFFSET];

	(void)memset(state, 0, sizeof(*state));

	if (version == SECURITY_KEY_STORE_VERSION_NONE) {
		/* An area never written: every byte of the state must be 0. */
		return security_key_store_is_zero(bytes, SECURITY_KEY_STORE_STATE_SIZE) ? 0
											: -EBADMSG;
	}
	if ((version != SECURITY_KEY_STORE_VERSION) ||
	    ((flags & (uint8_t)~SECURITY_KEY_STORE_FLAGS_KNOWN) != 0U) ||
	    ((pin_state != SECURITY_KEY_STORE_PIN_UNSET) &&
	     (pin_state != SECURITY_KEY_STORE_PIN_SET)) ||
	    (failures > SECURITY_KEY_STORE_PIN_ATTEMPTS) ||
	    !security_key_store_is_zero(&bytes[SECURITY_KEY_STORE_HEADER_RESERVED_OFFSET],
					SECURITY_KEY_STORE_HEADER_RESERVED_SIZE) ||
	    !security_key_store_is_zero(&bytes[SECURITY_KEY_STORE_PIN_RESERVED_OFFSET],
					SECURITY_KEY_STORE_PIN_RESERVED_SIZE)) {
		return -EBADMSG;
	}

	state->always_uv = (flags & SECURITY_KEY_STORE_FLAG_ALWAYS_UV) != 0U;
	state->pin_set = (pin_state == SECURITY_KEY_STORE_PIN_SET);
	state->pin_failures = failures;
	if (state->pin_set) {
		(void)memcpy(state->pin_hash, &bytes[SECURITY_KEY_STORE_PIN_HASH_OFFSET],
			     SECURITY_KEY_STORE_PIN_HASH_SIZE);
	}

	return 0;
}

/**
 * @brief Read the state from the secure element.
 *
 * @param[out] state State.
 *
 * @return 0, or an error of the top of this file.
 */
int security_key_store_read(struct security_key_store_state *state)
{
	uint8_t bytes[SECURITY_KEY_STORE_STATE_SIZE];
	int result;

	(void)memset(state, 0, sizeof(*state));

	result = security_key_crypto_error(tessera_crypto_read_data_zone(
		SECURITY_KEY_STORE_DATA_ZONE, SECURITY_KEY_STORE_AREA_OFFSET, bytes,
		sizeof(bytes)));
	if (result == 0) {
		result = security_key_store_decode(bytes, state);
	}
	(void)memset(bytes, 0, sizeof(bytes));

	return result;
}

/**
 * @brief Write the state to the secure element, in one atomic update.
 *
 * @param state State.
 *
 * @return 0, or an error of the top of this file other than -EBADMSG.
 */
int security_key_store_write(const struct security_key_store_state *state)
{
	uint8_t bytes[SECURITY_KEY_STORE_STATE_SIZE];
	int result;

	security_key_store_encode(state, bytes);
	result = security_key_crypto_error(tessera_crypto_update_data_zone(
		SECURITY_KEY_STORE_DATA_ZONE, SECURITY_KEY_STORE_AREA_OFFSET, bytes,
		sizeof(bytes)));
	(void)memset(bytes, 0, sizeof(bytes));

	return result;
}

/**
 * @brief Retries left before the PIN is blocked.
 *
 * @param state State.
 *
 * @return SECURITY_KEY_STORE_PIN_ATTEMPTS minus the wrong PINs.
 */
uint8_t security_key_store_pin_retries(const struct security_key_store_state *state)
{
	return (uint8_t)(SECURITY_KEY_STORE_PIN_ATTEMPTS - state->pin_failures);
}
