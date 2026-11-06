/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Crypto service: operations on the keys of the private key slots of the secure element, run as
 * requests on the queue of the module. Internal to the service: the cryptographic interface
 * (crypto_interface.c) maps them to the functions of PSA form.
 *
 * Slots 1 to 4 hold the key pairs that the service generates: a key exists when the zone of its
 * slot holds its record (crypto_key_record.h), read and written with the C-MAC and R-MAC of the
 * host session. Slot 0 holds the device key, found in the private key table of the device. Each
 * function waits at most CONFIG_TESSERA_CRYPTO_REQUEST_TIMEOUT_MS.
 *
 * Status codes common to every function: PSA_ERROR_BAD_STATE (service not initialised or
 * stopped), PSA_ERROR_COMMUNICATION_FAILURE, PSA_ERROR_HARDWARE_FAILURE, PSA_ERROR_NOT_PERMITTED
 * (host session refused or not open: a unit that is not paired), as for the operations of the
 * secure element in <tessera/crypto_interface.h>.
 */

#ifndef TESSERA_CRYPTO_MODULE_H_
#define TESSERA_CRYPTO_MODULE_H_

#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

/**
 * @brief Generate a key pair in a private key slot and record its public key.
 *
 * @param slot Slot number, 1 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 * @param bits Size of the NIST key pair: 256, 384 or 521.
 *
 * @retval PSA_SUCCESS              Generated and recorded.
 * @retval PSA_ERROR_ALREADY_EXISTS The slot holds a key: destroy it first.
 * @retval other                    Status common to every function. If the record is not written,
 *                                  the slot holds no key.
 */
psa_status_t crypto_module_generate_key(uint8_t slot, size_t bits);

/**
 * @brief Find the key of a private key slot.
 *
 * @param slot Slot number, 0 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 * @param[out] bits Size of the NIST key pair.
 *
 * @retval PSA_SUCCESS              The slot holds a key.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT   The record of the slot is not consistent.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_get_key(uint8_t slot, size_t *bits);

/**
 * @brief Read the public key of the key of a private key slot from its record.
 *
 * @param slot Slot number, 1 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 * @param[out] public_key Uncompressed point.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @retval PSA_SUCCESS                Read.
 * @retval PSA_ERROR_INVALID_HANDLE   The slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT     The record of the slot is not consistent.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The buffer is too small.
 * @retval other                      Status common to every function.
 */
psa_status_t crypto_module_export_public_key(uint8_t slot, uint8_t *public_key, size_t size,
					     size_t *length);

/**
 * @brief Sign a digest with the key of a private key slot: ECDSA, in the secure element.
 *
 * @param slot Slot number, 0 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 * @param digest Digest.
 * @param digest_length Length of the digest, 1 to 64.
 * @param[out] signature R, then S.
 * @param size Size of the buffer.
 * @param[out] length Length of the signature.
 *
 * @retval PSA_SUCCESS                Signed.
 * @retval PSA_ERROR_INVALID_HANDLE   The slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT     The record of the slot is not consistent, or the secure
 *                                    element holds no key pair in a slot that has a record.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The buffer is too small for the curve of the key.
 * @retval other                      Status common to every function.
 */
psa_status_t crypto_module_sign_digest(uint8_t slot, const uint8_t *digest, size_t digest_length,
				       uint8_t *signature, size_t size, size_t *length);

/**
 * @brief Destroy the key of a private key slot: erase its record. The key pair stays in the
 * secure element until the next generation in the slot, but the service no longer uses it.
 *
 * @param slot Slot number, 1 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 *
 * @retval PSA_SUCCESS              Destroyed.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_destroy_key(uint8_t slot);

#endif /* TESSERA_CRYPTO_MODULE_H_ */
