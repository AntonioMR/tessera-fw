/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: operations on the keys of the private and symmetric key slots of the
 * secure element, run as requests on the queue of the module.
 *
 * Internal to the service: the cryptographic interface (crypto_interface.c) maps them to the
 * functions of PSA form.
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

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#include <tessera/drivers/stsafe_a120.h>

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

/*
 * Symmetric key slots. The service keeps the symmetric key table of the device until it stops,
 * read at the first operation and updated by each import and destruction. An operation checks the
 * key of its slot first: PSA_ERROR_INVALID_HANDLE for an empty slot, PSA_ERROR_NOT_PERMITTED for a
 * key of another mode, without the usage, or of another tag length.
 */

/** Parameters of an authenticated encryption with the key of a symmetric key slot. */
struct crypto_module_aead {
	/** Slot number. */
	uint8_t slot;
	/** Mode of the key: CCM or GCM. */
	enum stsafe_a120_symmetric_key_mode mode;
	/** Nonce, at most STSAFE_A120_GCM_NONCE_SIZE_MAX bytes. */
	const uint8_t *nonce;
	/** Length of the nonce. */
	size_t nonce_length;
	/** Additional data, or NULL. */
	const uint8_t *additional_data;
	/** Length of the additional data. */
	size_t additional_data_length;
	/** Length of the tag: that of the key. */
	size_t tag_length;
};

/**
 * @brief Write a key in an empty symmetric key slot.
 *
 * @param key Slot and description of the key.
 * @param value Key, key->key_length bytes.
 *
 * @retval PSA_SUCCESS              Written.
 * @retval PSA_ERROR_ALREADY_EXISTS The slot holds a key.
 * @retval PSA_ERROR_NOT_PERMITTED  The slot forbids the plaintext method: the secure element is
 *                                  not configured.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_import_symmetric_key(const struct stsafe_a120_symmetric_key *key,
						const uint8_t *value);

/**
 * @brief Find the key of a symmetric key slot.
 *
 * @param slot Slot number.
 * @param[out] key Description of the key.
 *
 * @retval PSA_SUCCESS              The slot holds a key.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_get_symmetric_key(uint8_t slot, struct stsafe_a120_symmetric_key *key);

/**
 * @brief Erase the key of a symmetric key slot.
 *
 * @param slot Slot number.
 *
 * @retval PSA_SUCCESS              Erased.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval PSA_ERROR_NOT_PERMITTED  The key is locked.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_destroy_symmetric_key(uint8_t slot);

/**
 * @brief Encrypt or decrypt blocks with the key of a symmetric key slot, in ECB mode.
 *
 * @param slot Slot number.
 * @param encrypt True to encrypt, false to decrypt.
 * @param input Blocks.
 * @param[out] output Encrypted or decrypted blocks.
 * @param length Length: whole blocks, at most STSAFE_A120_ECB_SIZE_MAX bytes.
 *
 * @return PSA_SUCCESS, a status of the key check, or a status common to every function.
 */
psa_status_t crypto_module_cipher(uint8_t slot, bool encrypt, const uint8_t *input, uint8_t *output,
				  size_t length);

/**
 * @brief Encrypt and authenticate with the key of a symmetric key slot.
 *
 * @param aead Slot, mode, nonce, additional data and tag length.
 * @param plaintext Plaintext, or NULL.
 * @param length Length of the plaintext: with the additional data, at most
 *               STSAFE_A120_AEAD_SIZE_MAX bytes.
 * @param[out] ciphertext Ciphertext, length bytes.
 * @param[out] tag Tag.
 *
 * @return PSA_SUCCESS, a status of the key check, or a status common to every function.
 */
psa_status_t crypto_module_encrypt_aead(const struct crypto_module_aead *aead,
					const uint8_t *plaintext, size_t length,
					uint8_t *ciphertext, uint8_t *tag);

/**
 * @brief Check and decrypt with the key of a symmetric key slot.
 *
 * @param aead Slot, mode, nonce, additional data and tag length.
 * @param ciphertext Ciphertext, or NULL.
 * @param length Length of the ciphertext: with the additional data, at most
 *               STSAFE_A120_AEAD_SIZE_MAX bytes.
 * @param tag Tag.
 * @param[out] plaintext Plaintext, length bytes: untouched when the tag is wrong.
 *
 * @retval PSA_SUCCESS                 Decrypted.
 * @retval PSA_ERROR_INVALID_SIGNATURE Wrong tag.
 * @return Otherwise a status of the key check, or a status common to every function.
 */
psa_status_t crypto_module_decrypt_aead(const struct crypto_module_aead *aead,
					const uint8_t *ciphertext, size_t length,
					const uint8_t *tag, uint8_t *plaintext);

/**
 * @brief Compute the MAC of a message with the key of a symmetric key slot.
 *
 * @param slot Slot number.
 * @param mode Mode of the key: CMAC or HMAC.
 * @param message Message.
 * @param message_length Length of the message, 1 to STSAFE_A120_MAC_MESSAGE_SIZE_MAX bytes.
 * @param[out] mac MAC.
 * @param mac_length Length of the MAC: the full MAC of the mode.
 *
 * @return PSA_SUCCESS, a status of the key check, or a status common to every function.
 */
psa_status_t crypto_module_compute_mac(uint8_t slot, enum stsafe_a120_symmetric_key_mode mode,
				       const uint8_t *message, size_t message_length, uint8_t *mac,
				       size_t mac_length);

/**
 * @brief Verify the MAC of a message with the key of a symmetric key slot.
 *
 * @param slot Slot number.
 * @param mode Mode of the key: CMAC or HMAC.
 * @param message Message.
 * @param message_length Length of the message, 1 to STSAFE_A120_MAC_MESSAGE_SIZE_MAX bytes.
 * @param mac MAC.
 * @param mac_length Length of the MAC: the full MAC of the mode.
 *
 * @retval PSA_SUCCESS                 Right MAC.
 * @retval PSA_ERROR_INVALID_SIGNATURE Wrong MAC.
 * @return Otherwise a status of the key check, or a status common to every function.
 */
psa_status_t crypto_module_verify_mac(uint8_t slot, enum stsafe_a120_symmetric_key_mode mode,
				      const uint8_t *message, size_t message_length,
				      const uint8_t *mac, size_t mac_length);

/**
 * @brief Derive with HKDF-SHA-256 from the secret of a symmetric key slot, in the secure element,
 * and return part of the output: the secure element derives offset + length bytes, of which the
 * service returns the last length bytes.
 *
 * @param slot Slot number: a generic secret in HKDF mode, with the derivation usage and the
 *             derived keys returned to the host.
 * @param salt Salt, or NULL.
 * @param salt_length Length of the salt.
 * @param info Information, or NULL.
 * @param info_length Length of the information. Salt and information: at most
 *                    STSAFE_A120_DERIVATION_INPUT_SIZE_MAX bytes together.
 * @param offset Bytes of the output to skip.
 * @param[out] output Output.
 * @param length Number of bytes of the output: offset + length at most
 *               STSAFE_A120_DERIVED_KEY_SIZE_MAX.
 *
 * @retval PSA_SUCCESS             Derived.
 * @retval PSA_ERROR_NOT_PERMITTED The key of the slot is not such a secret.
 * @return Otherwise a status of the key check, or a status common to every function.
 */
psa_status_t crypto_module_derive_key(uint8_t slot, const uint8_t *salt, size_t salt_length,
				      const uint8_t *info, size_t info_length, size_t offset,
				      uint8_t *output, size_t length);

/*
 * Trusted public keys: records in their entries of a zone of the secure element, read and written
 * with the host session.
 */

/**
 * @brief Write a trusted public key in a free entry.
 *
 * @param entry Number of the entry, 0 to TESSERA_CRYPTO_TRUSTED_KEY_LAST.
 * @param bits Size of the NIST key: 256, 384 or 521.
 * @param public_key Uncompressed point.
 * @param length Length of the public key: that of the size.
 *
 * @retval PSA_SUCCESS              Written.
 * @retval PSA_ERROR_ALREADY_EXISTS The entry holds a key, consistent or not.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_import_trusted_key(uint8_t entry, size_t bits, const uint8_t *public_key,
					      size_t length);

/**
 * @brief Read a trusted public key.
 *
 * @param entry Number of the entry.
 * @param[out] bits Size of the key.
 * @param[out] public_key Uncompressed point.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @retval PSA_SUCCESS                Read.
 * @retval PSA_ERROR_INVALID_HANDLE   The entry holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT     The record of the entry is not consistent.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The buffer is too small.
 * @retval other                      Status common to every function.
 */
psa_status_t crypto_module_get_trusted_key(uint8_t entry, size_t *bits, uint8_t *public_key,
					   size_t size, size_t *length);

/**
 * @brief Erase a trusted public key.
 *
 * @param entry Number of the entry.
 *
 * @retval PSA_SUCCESS              Erased.
 * @retval PSA_ERROR_INVALID_HANDLE The entry holds no key.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_destroy_trusted_key(uint8_t entry);

#endif /* TESSERA_CRYPTO_MODULE_H_ */
