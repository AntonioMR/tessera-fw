/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 driver, internal: the driver API functions of the symmetric key slots, defined in
 * stsafe_a120_symmetric.c. Each one is documented with its wrapper in
 * <tessera/drivers/stsafe_a120.h>.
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

int stsafe_a120_api_read_symmetric_key_provisioning(
	const struct device *dev, uint8_t slot,
	struct stsafe_a120_symmetric_key_provisioning *provisioning);

int stsafe_a120_api_allow_symmetric_key_plaintext(const struct device *dev, uint8_t slot);

int stsafe_a120_api_read_symmetric_key_table(const struct device *dev,
					     struct stsafe_a120_symmetric_key *keys, size_t size,
					     size_t *count);

int stsafe_a120_api_write_symmetric_key(const struct device *dev,
					const struct stsafe_a120_symmetric_key *key,
					const uint8_t *value);

int stsafe_a120_api_erase_symmetric_key(const struct device *dev, uint8_t slot);

int stsafe_a120_api_ecb(const struct device *dev, uint8_t slot, bool encrypt, const uint8_t *input,
			uint8_t *output, size_t length);

int stsafe_a120_api_encrypt_aead(const struct device *dev, const struct stsafe_a120_aead *aead,
				 const uint8_t *plaintext, size_t length, uint8_t *ciphertext,
				 uint8_t *tag);

int stsafe_a120_api_decrypt_aead(const struct device *dev, const struct stsafe_a120_aead *aead,
				 const uint8_t *ciphertext, size_t length, const uint8_t *tag,
				 uint8_t *plaintext, bool *authentic);

int stsafe_a120_api_compute_mac(const struct device *dev, uint8_t slot, const uint8_t *message,
				size_t length, uint8_t *mac, size_t mac_length);

int stsafe_a120_api_verify_mac(const struct device *dev, uint8_t slot, const uint8_t *message,
			       size_t length, const uint8_t *mac, size_t mac_length,
			       bool *authentic);

int stsafe_a120_api_derive_key(const struct device *dev, uint8_t slot, const uint8_t *salt,
			       size_t salt_length, const uint8_t *info, size_t info_length,
			       uint8_t *output, size_t output_length);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_CRYPTO_STSAFE_A120_SYMMETRIC_H_ */
