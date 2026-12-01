/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service, internal: the OpenPGP area in the secure element and its copy in RAM.
 *
 * The token reads the OpenPGP area (token_area.h) once, at the first need, and keeps a copy in
 * RAM: its PIN records hold salts and HMACs, not PINs. Each update writes the secure element
 * first, then the copy; a failed update drops the copy, which the next need reads again.
 *
 * Errors: -EPERM when the unit is not paired, -ESHUTDOWN when the crypto service is stopped, -EIO
 * when the secure element fails a read, -ENOSPC when it does not store an update, -EBADMSG when
 * the area is not valid.
 */

#ifndef TESSERA_TOKEN_STORE_H_
#define TESSERA_TOKEN_STORE_H_

#include <stddef.h>
#include <stdint.h>

/**
 * @brief Read the area from the secure element if the copy in RAM is not valid.
 *
 * @return 0, or an error of the top of this file other than -ENOSPC.
 */
int token_store_load(void);

/**
 * @brief The copy of the area in RAM.
 *
 * @return TOKEN_AREA_SIZE bytes, valid after token_store_load() returned 0.
 */
const uint8_t *token_store_area(void);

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
int token_store_update(size_t offset, const uint8_t *data, size_t length);

/**
 * @brief Drop the copy of the area: the next need reads it again.
 */
void token_store_forget(void);

#endif /* TESSERA_TOKEN_STORE_H_ */
