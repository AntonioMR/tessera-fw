/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief STSAFE-A120 driver, internal: the driver API functions of the symmetric key slots, defined
 * in stsafe_a120_symmetric.c.
 *
 * The wrappers that applications call are in <tessera/drivers/stsafe_a120.h>.
 */

#ifndef TESSERA_DRIVERS_CRYPTO_STSAFE_A120_SYMMETRIC_H_
#define TESSERA_DRIVERS_CRYPTO_STSAFE_A120_SYMMETRIC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>

#include <tessera/drivers/stsafe_a120.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Driver API: read the provisioning control fields of a symmetric key slot.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param[out] provisioning Control fields.
 *
 * @return See stsafe_a120_read_symmetric_key_provisioning().
 */
int stsafe_a120_api_read_symmetric_key_provisioning(
	const struct device *dev, uint8_t slot,
	struct stsafe_a120_symmetric_key_provisioning *provisioning);

/**
 * @brief Driver API: allow Write symmetric key in plaintext in a symmetric key slot, for good.
 *
 * Reads the control fields, then writes them back with the plaintext method allowed and the change
 * right given up, the other fields unchanged.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 *
 * @return See stsafe_a120_allow_symmetric_key_plaintext().
 */
int stsafe_a120_api_allow_symmetric_key_plaintext(const struct device *dev, uint8_t slot);

/**
 * @brief Driver API: read the symmetric key table, with a Query built here.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] keys Slots.
 * @param size Number of entries of the array.
 * @param[out] count Number of slots of the device.
 *
 * @return See stsafe_a120_read_symmetric_key_table().
 */
int stsafe_a120_api_read_symmetric_key_table(const struct device *dev,
					     struct stsafe_a120_symmetric_key *keys, size_t size,
					     size_t *count);

/**
 * @brief Driver API: write a key in an empty symmetric key slot, with a Write symmetric key
 * plaintext built here.
 *
 * @param dev STSAFE-A120 device.
 * @param key Slot and description of the key.
 * @param value Key.
 *
 * @return See stsafe_a120_write_symmetric_key().
 */
int stsafe_a120_api_write_symmetric_key(const struct device *dev,
					const struct stsafe_a120_symmetric_key *key,
					const uint8_t *value);

/**
 * @brief Driver API: erase the key of a symmetric key slot.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 *
 * @return See stsafe_a120_erase_symmetric_key().
 */
int stsafe_a120_api_erase_symmetric_key(const struct device *dev, uint8_t slot);

/**
 * @brief Driver API: encrypt or decrypt blocks in ECB mode.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param encrypt True to encrypt, false to decrypt.
 * @param input Blocks.
 * @param[out] output Encrypted or decrypted blocks.
 * @param length Length in bytes.
 *
 * @return See stsafe_a120_encrypt_ecb().
 */
int stsafe_a120_api_ecb(const struct device *dev, uint8_t slot, bool encrypt, const uint8_t *input,
			uint8_t *output, size_t length);

/**
 * @brief Driver API: encrypt and authenticate in CCM or GCM mode.
 *
 * STSELib takes a pointer only with a length that is not 0: an empty additional data or data
 * goes as NULL.
 *
 * @param dev STSAFE-A120 device.
 * @param aead Parameters.
 * @param plaintext Data to encrypt.
 * @param length Length of the data.
 * @param[out] ciphertext Encrypted data.
 * @param[out] tag Authentication tag.
 *
 * @return See stsafe_a120_encrypt_aead().
 */
int stsafe_a120_api_encrypt_aead(const struct device *dev, const struct stsafe_a120_aead *aead,
				 const uint8_t *plaintext, size_t length, uint8_t *ciphertext,
				 uint8_t *tag);

/**
 * @brief Driver API: check and decrypt in CCM or GCM mode.
 *
 * @param dev STSAFE-A120 device.
 * @param aead Parameters.
 * @param ciphertext Encrypted data.
 * @param length Length of the data.
 * @param tag Authentication tag.
 * @param[out] plaintext Decrypted data, zeros when the tag is wrong.
 * @param[out] authentic The tag is right.
 *
 * @return See stsafe_a120_decrypt_aead().
 */
int stsafe_a120_api_decrypt_aead(const struct device *dev, const struct stsafe_a120_aead *aead,
				 const uint8_t *ciphertext, size_t length, const uint8_t *tag,
				 uint8_t *plaintext, bool *authentic);

/**
 * @brief Driver API: compute the MAC of a message.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param message Message.
 * @param length Length of the message.
 * @param[out] mac MAC.
 * @param mac_length Length of the MAC.
 *
 * @return See stsafe_a120_compute_mac().
 */
int stsafe_a120_api_compute_mac(const struct device *dev, uint8_t slot, const uint8_t *message,
				size_t length, uint8_t *mac, size_t mac_length);

/**
 * @brief Driver API: verify the MAC of a message.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param message Message.
 * @param length Length of the message.
 * @param mac MAC to verify.
 * @param mac_length Length of the MAC.
 * @param[out] authentic The MAC is right.
 *
 * @return See stsafe_a120_verify_mac().
 */
int stsafe_a120_api_verify_mac(const struct device *dev, uint8_t slot, const uint8_t *message,
			       size_t length, const uint8_t *mac, size_t mac_length,
			       bool *authentic);

/**
 * @brief Driver API: derive a key with HKDF-SHA-256 from the generic secret of a slot.
 *
 * One Derive Keys command: input key from the slot, extraction with the salt of the command,
 * expansion with the information, one output key in the response.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param salt Salt, or NULL.
 * @param salt_length Length of the salt.
 * @param info Information, or NULL.
 * @param info_length Length of the information.
 * @param[out] output Derived key.
 * @param output_length Length of the derived key.
 *
 * @return See stsafe_a120_derive_key().
 */
int stsafe_a120_api_derive_key(const struct device *dev, uint8_t slot, const uint8_t *salt,
			       size_t salt_length, const uint8_t *info, size_t info_length,
			       uint8_t *output, size_t output_length);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_CRYPTO_STSAFE_A120_SYMMETRIC_H_ */
