/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Crypto service, internal to the cryptographic interface: what its sources share.
 * crypto_interface.c defines it; crypto_interface_multipart.c holds the multi-part operations.
 */

#ifndef TESSERA_CRYPTO_INTERFACE_INTERNAL_H_
#define TESSERA_CRYPTO_INTERFACE_INTERNAL_H_

#include <stdbool.h>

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

#endif /* TESSERA_CRYPTO_INTERFACE_INTERNAL_H_ */
