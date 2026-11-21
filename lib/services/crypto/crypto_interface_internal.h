/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto_interface
 * @brief Crypto service, internal to the cryptographic interface: what its sources share.
 *
 * crypto_interface.c defines it; crypto_interface_multipart.c holds the multi-part operations,
 * crypto_interface_derivation.c the key derivation and the key agreement.
 */

#ifndef TESSERA_CRYPTO_INTERFACE_INTERNAL_H_
#define TESSERA_CRYPTO_INTERFACE_INTERNAL_H_

#include <stdbool.h>
#include <stdint.h>

#include <psa/crypto.h>

/**
 * @brief Tell whether a key identifier names a slot or a trusted public key of the secure
 * element.
 *
 * @param key Identifier of the key.
 *
 * @retval true  A key of the secure element.
 * @retval false A local key, or no key.
 */
bool crypto_interface_is_secure_element_key(psa_key_id_t key);

/**
 * @brief Find the symmetric key slot that a key identifier names.
 *
 * @param key Identifier of the key.
 * @param[out] slot Slot number.
 *
 * @retval true  A key of a symmetric key slot.
 * @retval false Another key.
 */
bool crypto_interface_find_symmetric_slot(psa_key_id_t key, uint8_t *slot);

/**
 * @brief Tell whether the attributes of a new key are those of a volatile local key.
 *
 * @param attributes Attributes of the new key.
 *
 * @retval true  A volatile local key, in the PSA engine.
 * @retval false A persistent local key, or a key of another location.
 */
bool crypto_interface_is_volatile_local_key(const psa_key_attributes_t *attributes);

#endif /* TESSERA_CRYPTO_INTERFACE_INTERNAL_H_ */
