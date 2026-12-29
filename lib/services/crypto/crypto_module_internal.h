/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service, internal to the module: the request of the module queue and the steps of
 * an operation, shared by the sources of the module.
 *
 * crypto_module.c defines them; crypto_module_symmetric.c holds the operations of the symmetric key
 * slots, crypto_module_storage.c those of the trusted public keys and of the data zones.
 *
 * An operation of the secure element runs in two halves. In the context of the caller, a function
 * of crypto_module.h takes the request slot (crypto_module_take()), fills the request, runs it
 * (crypto_module_run()) and reads its status and outputs before it releases the slot
 * (crypto_module_finish()). On the module queue, the request runs with the secure element
 * powered: crypto_module.c dispatches it by its operation.
 */

#ifndef TESSERA_CRYPTO_MODULE_INTERNAL_H_
#define TESSERA_CRYPTO_MODULE_INTERNAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>
#include <tessera/module_runtime.h>

/** Largest input of a request: a certificate, a data zone chunk, or the data of an operation. */
#define CRYPTO_MODULE_DATA_SIZE_MAX TESSERA_CRYPTO_DEVICE_CERTIFICATE_SIZE_MAX

/**
 * Largest output of an operation of a symmetric key slot: ECB data of one frame, or the longest
 * derived key.
 */
#define CRYPTO_MODULE_OUTPUT_SIZE_MAX                                                              \
	MAX(STSAFE_A120_ECB_SIZE_MAX, STSAFE_A120_DERIVED_KEY_SIZE_MAX)

/** Zone of the trusted public keys. */
#define CRYPTO_MODULE_TRUSTED_KEY_ZONE 10U

/** Size of the zone of the trusted public keys (SPL05 profile). */
#define CRYPTO_MODULE_TRUSTED_KEY_ZONE_SIZE 3072U

/** Operation of a request. */
enum crypto_module_operation {
	/** Pair the secure element: tessera_crypto_pair_secure_element(). */
	CRYPTO_MODULE_OPERATION_PAIR,
	/** Check the pairing: tessera_crypto_check_secure_element_pairing(). */
	CRYPTO_MODULE_OPERATION_CHECK_PAIRING,
	/** Configure the secure element: tessera_crypto_configure_secure_element(). */
	CRYPTO_MODULE_OPERATION_CONFIGURE,
	/** Generate a key pair in a private key slot: crypto_module_generate_key(). */
	CRYPTO_MODULE_OPERATION_GENERATE_KEY,
	/** Find the key of a private key slot: crypto_module_get_key(). */
	CRYPTO_MODULE_OPERATION_GET_KEY,
	/** Read the public key of a private key slot: crypto_module_export_public_key(). */
	CRYPTO_MODULE_OPERATION_EXPORT_PUBLIC_KEY,
	/** Sign a digest: crypto_module_sign_digest(). */
	CRYPTO_MODULE_OPERATION_SIGN_DIGEST,
	/** Destroy the key of a private key slot: crypto_module_destroy_key(). */
	CRYPTO_MODULE_OPERATION_DESTROY_KEY,
	/** Read the certificate: tessera_crypto_read_certificate(). */
	CRYPTO_MODULE_OPERATION_READ_CERTIFICATE,
	/** Write the certificate: tessera_crypto_import_certificate(). */
	CRYPTO_MODULE_OPERATION_IMPORT_CERTIFICATE,
	/** Write the key of a symmetric key slot: crypto_module_import_symmetric_key(). */
	CRYPTO_MODULE_OPERATION_IMPORT_SYMMETRIC_KEY,
	/** Find the key of a symmetric key slot: crypto_module_get_symmetric_key(). */
	CRYPTO_MODULE_OPERATION_GET_SYMMETRIC_KEY,
	/** Erase the key of a symmetric key slot: crypto_module_destroy_symmetric_key(). */
	CRYPTO_MODULE_OPERATION_DESTROY_SYMMETRIC_KEY,
	/** Encrypt or decrypt blocks in ECB mode: crypto_module_cipher(). */
	CRYPTO_MODULE_OPERATION_CIPHER,
	/** Encrypt and authenticate: crypto_module_encrypt_aead(). */
	CRYPTO_MODULE_OPERATION_ENCRYPT_AEAD,
	/** Check and decrypt: crypto_module_decrypt_aead(). */
	CRYPTO_MODULE_OPERATION_DECRYPT_AEAD,
	/** Compute a MAC: crypto_module_compute_mac(). */
	CRYPTO_MODULE_OPERATION_COMPUTE_MAC,
	/** Verify a MAC: crypto_module_verify_mac(). */
	CRYPTO_MODULE_OPERATION_VERIFY_MAC,
	/** Derive with HKDF-SHA-256: crypto_module_derive_key(). */
	CRYPTO_MODULE_OPERATION_DERIVE_KEY,
	/** Write a trusted public key: crypto_module_import_trusted_key(). */
	CRYPTO_MODULE_OPERATION_IMPORT_TRUSTED_KEY,
	/** Read a trusted public key: crypto_module_get_trusted_key(). */
	CRYPTO_MODULE_OPERATION_GET_TRUSTED_KEY,
	/** Erase a trusted public key: crypto_module_destroy_trusted_key(). */
	CRYPTO_MODULE_OPERATION_DESTROY_TRUSTED_KEY,
	/** Read a data zone: tessera_crypto_read_data_zone(). */
	CRYPTO_MODULE_OPERATION_READ_DATA_ZONE,
	/** Update a data zone: tessera_crypto_update_data_zone(). */
	CRYPTO_MODULE_OPERATION_UPDATE_DATA_ZONE,
	/** Generate random bytes: tessera_crypto_generate_secure_element_random(). */
	CRYPTO_MODULE_OPERATION_GENERATE_RANDOM,
};

/** The request slot and the data of its request. */
struct crypto_module_request {
	/** Request slot of the module runtime: its result is a PSA status. */
	struct module_runtime_request request;
	/** Operation. */
	enum crypto_module_operation operation;
	/** Private or symmetric key slot, trusted key entry, or data zone of the interface. */
	uint8_t slot;
	/** Data zone: offset of the first byte. Derivation: first byte of the output to return. */
	size_t offset;
	/** Size of the key pair in bits: to generate, or found. */
	size_t bits;
	/**
	 * Symmetric key slot: description of the key to import or found, and the mode and tag
	 * length that an operation needs.
	 */
	struct stsafe_a120_symmetric_key key;
	/** Cipher: encryption, else decryption. */
	bool encrypt;
	/** Authenticated encryption: nonce. */
	uint8_t nonce[STSAFE_A120_GCM_NONCE_SIZE_MAX];
	/** Length of the nonce. */
	size_t nonce_length;
	/**
	 * Authenticated encryption: length of the additional data at the start of the data.
	 * Derivation: length of the salt at the start of the data, the information after it.
	 */
	size_t additional_data_length;
	/** Derivation: length of the information after the salt in the data. */
	size_t info_length;
	/** MAC to verify. */
	uint8_t mac[STSAFE_A120_MAC_SIZE_MAX];
	/** Length of the MAC to compute or verify. */
	size_t mac_length;
	/** The tag or the MAC is right. */
	bool authentic;
	/** Input: digest, key, message or data. Output: public key, signature or certificate. */
	uint8_t data[CRYPTO_MODULE_DATA_SIZE_MAX];
	/** Length of the data. */
	size_t length;
	/** Size of the buffer of the caller for the output. */
	size_t size;
	/** Output of an operation of a symmetric key slot. */
	uint8_t output[CRYPTO_MODULE_OUTPUT_SIZE_MAX];
	/** Length of the output. */
	size_t output_length;
};

/** The request of the module queue: one at a time. */
extern struct crypto_module_request crypto_module_request;

/** The secure element. */
extern const struct device *const crypto_module_device;

/**
 * @brief Note the result of a call of the driver for the health of the service, and pass it on.
 *
 * A fault in any call of an operation makes the service unhealthy; otherwise a success makes it
 * healthy again. Module queue only.
 *
 * @param result Result of the call.
 *
 * @return The result.
 */
int crypto_module_device_result(int result);

/**
 * @brief End of the time a caller waits for an operation, from now.
 *
 * @return Time point.
 */
k_timepoint_t crypto_module_deadline(void);

/**
 * @brief Take the request slot, within the time the caller waits.
 *
 * @param end End of the time the caller waits.
 *
 * @retval PSA_SUCCESS                     The caller holds the slot.
 * @retval PSA_ERROR_BAD_STATE             The module is not initialised.
 * @retval PSA_ERROR_COMMUNICATION_FAILURE The slot did not become free in time.
 */
psa_status_t crypto_module_take(k_timepoint_t end);

/**
 * @brief Run the request of the held slot and wait for its end.
 *
 * @param operation Operation, its data filled in.
 * @param end End of the time the caller waits.
 *
 * @retval PSA_SUCCESS                     The request ended: the caller reads its status and
 *                                         outputs, then calls crypto_module_finish().
 * @retval PSA_ERROR_COMMUNICATION_FAILURE The caller gave up: the request runs later and
 *                                         releases the slot.
 */
psa_status_t crypto_module_run(enum crypto_module_operation operation, k_timepoint_t end);

/**
 * @brief Read the status of the ended request, then release the slot.
 *
 * @return Status of the operation.
 */
psa_status_t crypto_module_finish(void);

/**
 * @brief Execute an operation of a symmetric key slot, the secure element powered.
 *
 * Module queue only.
 *
 * @param request Request.
 *
 * @return Status of the operation.
 */
psa_status_t crypto_module_execute_symmetric(struct crypto_module_request *request);

/**
 * @brief Forget what the service knows of the symmetric key slots.
 *
 * The secure element may change while the service is stopped: the next operation reads the
 * symmetric key table again. Module queue only.
 */
void crypto_module_forget_symmetric_keys(void);

/**
 * @brief Execute an operation of the trusted public keys or of the data zones, the secure element
 * powered.
 *
 * Module queue only.
 *
 * @param request Request.
 *
 * @return Status of the operation.
 */
psa_status_t crypto_module_execute_storage(struct crypto_module_request *request);

/**
 * @brief Read whether the marker of an erase in progress is in the secure element, powered.
 *
 * Leaves the health of the service as it is: the start-up goes on without an answer. Module queue
 * only.
 *
 * @param[out] marked The marker is there.
 *
 * @retval 0  Read.
 * @retval <0 Error of the driver: marked is false.
 */
int crypto_module_erase_read_marker(bool *marked);

/**
 * @brief Write the marker of an erase in progress, or zeros in its place, the secure element
 * powered.
 *
 * Module queue only.
 *
 * @param marked True to write the marker, false to remove it.
 *
 * @retval PSA_SUCCESS Written.
 * @return Otherwise the status of the write.
 */
psa_status_t crypto_module_erase_write_marker(bool marked);

/**
 * @brief Write zeros over a whole zone, the secure element powered.
 *
 * Module queue only.
 *
 * @param zone Zone of the secure element.
 * @param size Size of the zone.
 *
 * @retval PSA_SUCCESS Erased.
 * @return Otherwise the status of the write that failed: the rest of the zone stays.
 */
psa_status_t crypto_module_erase_zone(uint8_t zone, size_t size);

#endif /* TESSERA_CRYPTO_MODULE_INTERNAL_H_ */
