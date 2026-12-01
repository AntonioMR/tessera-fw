/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the OpenPGP area in the secure element and its copy in RAM.
 *
 * See token_store.h. Runs on the queue of the token only.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <tessera/crypto_interface.h>

#include "token_area.h"
#include "token_crypto_error.h"
#include "token_store.h"

/** Longest atomic update of a data zone: one frame of the secure element with the host session. */
#define TOKEN_STORE_ATOMIC_UPDATE_SIZE_MAX 743U

BUILD_ASSERT(TOKEN_AREA_SETUP_SIZE <= TOKEN_STORE_ATOMIC_UPDATE_SIZE_MAX,
	     "The setup writes the header and the PIN records in one atomic update");
BUILD_ASSERT(TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_ZONE_SIZE <= TESSERA_CRYPTO_DATA_ZONE_0_SIZE,
	     "The OpenPGP area fits in its data zone");

/** Copy of the area. */
static uint8_t token_store_copy[TOKEN_AREA_SIZE];

/** The copy holds the area. */
static bool token_store_valid;

/**
 * @brief Read the area from the secure element if the copy in RAM is not valid.
 *
 * @return 0, or an error of the top of this file other than -ENOSPC.
 */
int token_store_load(void)
{
	size_t offset = 0U;
	int result = 0;

	if (token_store_valid) {
		return 0;
	}

	while ((result == 0) && (offset < sizeof(token_store_copy))) {
		const size_t length = MIN(sizeof(token_store_copy) - offset,
					  (size_t)TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX);

		result = token_crypto_error(tessera_crypto_read_data_zone(
			TOKEN_AREA_DATA_ZONE, TOKEN_AREA_ZONE_OFFSET + offset,
			&token_store_copy[offset], length));
		offset += length;
	}

	if (result == 0) {
		result = token_area_check(token_store_copy);
	}

	token_store_valid = (result == 0);

	return result;
}

/**
 * @brief The copy of the area in RAM.
 *
 * @return TOKEN_AREA_SIZE bytes, valid after token_store_load() returned 0.
 */
const uint8_t *token_store_area(void)
{
	return token_store_copy;
}

/**
 * @brief Write bytes of the area, in one atomic update of the secure element, then in the copy.
 *
 * @param offset Offset of the first byte in the area.
 * @param data Bytes.
 * @param length Number of bytes, inside the area, at most one atomic update.
 *
 * @return 0, -EINVAL for bytes outside the area or longer than one atomic update, or an error of
 *         the top of this file other than -EIO and -EBADMSG.
 */
int token_store_update(size_t offset, const uint8_t *data, size_t length)
{
	int result;

	if ((length == 0U) || (length > TOKEN_STORE_ATOMIC_UPDATE_SIZE_MAX) ||
	    (offset > sizeof(token_store_copy)) || (length > (sizeof(token_store_copy) - offset))) {
		return -EINVAL;
	}

	result = token_crypto_error(tessera_crypto_update_data_zone(
		TOKEN_AREA_DATA_ZONE, TOKEN_AREA_ZONE_OFFSET + offset, data, length));
	if (result != 0) {
		/* The secure element may hold the new bytes or the old ones: read them again. */
		token_store_valid = false;
		return (result == -EIO) ? -ENOSPC : result;
	}

	(void)memcpy(&token_store_copy[offset], data, length);

	return 0;
}

/**
 * @brief Drop the copy of the area: the next need reads it again.
 */
void token_store_forget(void)
{
	token_store_valid = false;
}
