/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto_interface
 * @brief Crypto service: key derivation and key agreement of the cryptographic interface.
 *
 * See <tessera/crypto_interface.h>.
 *
 * A key derivation starts in the PSA engine, which checks its steps, in the context of the caller.
 * Until the secret is given, the operation also keeps the salt and the information of HKDF-SHA-256
 * while they fit. A local secret leaves the derivation to the engine. The key of a symmetric key
 * slot, given as the secret, moves it to the secure element: the operation aborts that of the
 * engine and keeps the slot, and each output is a derivation of the module (crypto_module.h) from
 * the start of the output, of which the operation keeps the new bytes.
 *
 * The key agreement is ECDH on the PSA engine, with a local private key only.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/toolchain.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>

#include "crypto_interface_internal.h"
#include "crypto_module.h"

/** Derivation algorithm of the secure element. */
#define CRYPTO_INTERFACE_SECURE_ELEMENT_DERIVATION PSA_ALG_HKDF(PSA_ALG_SHA_256)

/** Longest key output from a derivation of the secure element, in bytes. */
#define CRYPTO_INTERFACE_DERIVED_KEY_SIZE_MAX 64U

BUILD_ASSERT((TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX <= STSAFE_A120_DERIVATION_INPUT_SIZE_MAX) &&
		     (TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX ==
		      STSAFE_A120_DERIVED_KEY_SIZE_MAX),
	     "the derivation sizes of the interface fit those of the driver");

/**
 * @brief Erase a buffer of key material, with a barrier so that the compiler keeps the erasure.
 *
 * @param buffer Buffer.
 * @param size Size of the buffer.
 */
static void crypto_interface_erase(void *buffer, size_t size)
{
	memset(buffer, 0, size);
	compiler_barrier();
}

/**
 * @brief Clear what the interface keeps in a key derivation operation: the operation is inactive.
 *
 * @param operation Operation.
 */
static void crypto_interface_clear_derivation(tessera_crypto_key_derivation_operation_t *operation)
{
	crypto_interface_erase(operation->input, sizeof(operation->input));
	operation->alg = PSA_ALG_NONE;
	operation->local_secret = false;
	operation->secure_element = false;
	operation->slot = 0U;
	operation->input_too_long = false;
	operation->salt_length = 0U;
	operation->info_length = 0U;
	operation->info_given = false;
	operation->position = 0U;
	operation->capacity = 0U;
}

/**
 * @brief Keep the salt or the information of HKDF-SHA-256 given before the secret: the salt at the
 * start of the input, the information after it.
 *
 * @param operation Operation, without a secret yet.
 * @param step Input step: the salt or the information.
 * @param data Input, as the PSA engine took it.
 * @param data_length Length of the input.
 */
static void crypto_interface_keep_input(tessera_crypto_key_derivation_operation_t *operation,
					psa_key_derivation_step_t step, const uint8_t *data,
					size_t data_length)
{
	const size_t kept_length = operation->salt_length + operation->info_length;

	if (data_length > (sizeof(operation->input) - kept_length)) {
		/* The secure element cannot take this derivation any more. */
		operation->input_too_long = true;
		return;
	}

	if (step == PSA_KEY_DERIVATION_INPUT_SALT) {
		/* The information may come first: it moves after the salt. */
		memmove(&operation->input[data_length], operation->input, operation->info_length);
		if (data_length != 0U) {
			memcpy(operation->input, data, data_length);
		}
		operation->salt_length = data_length;
	} else {
		if (data_length != 0U) {
			memcpy(&operation->input[operation->salt_length], data, data_length);
		}
		operation->info_length = data_length;
		operation->info_given = true;
	}
}

/**
 * @brief Note an input step that the PSA engine took: the secret, or the salt or the information
 * of HKDF-SHA-256 to keep while the secret is not known.
 *
 * @param operation Operation.
 * @param step Input step.
 * @param readable True for an input as bytes, false for an input as a key.
 * @param data Input as bytes.
 * @param data_length Length of the input.
 */
static void crypto_interface_note_step(tessera_crypto_key_derivation_operation_t *operation,
				       psa_key_derivation_step_t step, bool readable,
				       const uint8_t *data, size_t data_length)
{
	if (step == PSA_KEY_DERIVATION_INPUT_SECRET) {
		operation->local_secret = true;
		return;
	}
	if (operation->local_secret ||
	    (operation->alg != CRYPTO_INTERFACE_SECURE_ELEMENT_DERIVATION) ||
	    ((step != PSA_KEY_DERIVATION_INPUT_SALT) && (step != PSA_KEY_DERIVATION_INPUT_INFO))) {
		return;
	}

	if (!readable) {
		/* An input as a key: the secure element cannot have its bytes. */
		operation->input_too_long = true;
	} else {
		crypto_interface_keep_input(operation, step, data, data_length);
	}
}

/**
 * @brief Check that the key of a symmetric key slot is a secret whose derived keys leave the
 * secure element.
 *
 * @param slot Slot number.
 *
 * @retval PSA_SUCCESS             A generic secret in HKDF mode, with the derivation usage and the
 *                                 derived keys returned to the host.
 * @retval PSA_ERROR_NOT_PERMITTED Another key.
 * @return Otherwise the status of crypto_module_get_symmetric_key().
 */
static psa_status_t crypto_interface_check_derivation_secret(uint8_t slot)
{
	struct stsafe_a120_symmetric_key description;
	psa_status_t status;

	status = crypto_module_get_symmetric_key(slot, &description);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if ((description.mode != STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF) ||
	    ((description.usage & STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION) == 0U) ||
	    !description.derived_key_to_host) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	return PSA_SUCCESS;
}

/**
 * @brief Move a derivation to the secure element: the key of a symmetric key slot is its secret.
 *
 * @param operation Active operation, without a secret.
 * @param step Input step.
 * @param key Identifier of a key of the secure element.
 *
 * @retval PSA_SUCCESS             The secure element derives from now on.
 * @retval PSA_ERROR_BAD_STATE     An inactive operation, or a secret given already.
 * @retval PSA_ERROR_NOT_SUPPORTED Another step or key, or a salt or information not kept.
 * @retval PSA_ERROR_NOT_PERMITTED Another algorithm than HKDF-SHA-256, or another key.
 * @return Otherwise the status of crypto_interface_check_derivation_secret() or of
 *         psa_key_derivation_get_capacity().
 */
static psa_status_t
crypto_interface_input_secure_element_secret(tessera_crypto_key_derivation_operation_t *operation,
					     psa_key_derivation_step_t step, psa_key_id_t key)
{
	size_t capacity = 0U;
	uint8_t slot = 0U;
	psa_status_t status;

	if ((operation->alg == PSA_ALG_NONE) || operation->local_secret ||
	    operation->secure_element) {
		return PSA_ERROR_BAD_STATE;
	}
	if ((step != PSA_KEY_DERIVATION_INPUT_SECRET) ||
	    !crypto_interface_find_symmetric_slot(key, &slot)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (operation->alg != CRYPTO_INTERFACE_SECURE_ELEMENT_DERIVATION) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	if (operation->input_too_long) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	status = crypto_interface_check_derivation_secret(slot);
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_get_capacity(&operation->psa, &capacity);
	}
	if (status != PSA_SUCCESS) {
		return status;
	}

	(void)psa_key_derivation_abort(&operation->psa);
	operation->secure_element = true;
	operation->slot = slot;
	operation->position = 0U;
	operation->capacity = MIN(capacity, (size_t)TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX);

	return PSA_SUCCESS;
}

/**
 * @brief Take the information of a derivation of the secure element.
 *
 * @param operation Operation whose secret is a key of the secure element.
 * @param step Input step.
 * @param data Information.
 * @param data_length Length of the information.
 *
 * @retval PSA_SUCCESS                Kept.
 * @retval PSA_ERROR_BAD_STATE        The salt, the secret, or the information twice.
 * @retval PSA_ERROR_INVALID_ARGUMENT A step that HKDF does not have, or no information buffer.
 * @retval PSA_ERROR_NOT_SUPPORTED    Information that does not fit with the salt.
 */
static psa_status_t
crypto_interface_input_secure_element_info(tessera_crypto_key_derivation_operation_t *operation,
					   psa_key_derivation_step_t step, const uint8_t *data,
					   size_t data_length)
{
	if ((step == PSA_KEY_DERIVATION_INPUT_SALT) || (step == PSA_KEY_DERIVATION_INPUT_SECRET) ||
	    ((step == PSA_KEY_DERIVATION_INPUT_INFO) && operation->info_given)) {
		return PSA_ERROR_BAD_STATE;
	}
	if ((step != PSA_KEY_DERIVATION_INPUT_INFO) || ((data == NULL) && (data_length != 0U))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (data_length > (sizeof(operation->input) - operation->salt_length)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	crypto_interface_keep_input(operation, step, data, data_length);

	return PSA_SUCCESS;
}

/**
 * @brief Output the next bytes of a derivation of the secure element.
 *
 * @param operation Operation whose secret is a key of the secure element.
 * @param[out] output Derived bytes.
 * @param output_length Number of bytes.
 *
 * @retval PSA_SUCCESS                 Output.
 * @retval PSA_ERROR_BAD_STATE         No information yet.
 * @retval PSA_ERROR_INSUFFICIENT_DATA More than the capacity: the capacity drops to 0.
 * @retval PSA_ERROR_INVALID_ARGUMENT  No output buffer.
 * @return Otherwise the status of crypto_module_derive_key(): the capacity drops to 0.
 */
static psa_status_t
crypto_interface_output_secure_element(tessera_crypto_key_derivation_operation_t *operation,
				       uint8_t *output, size_t output_length)
{
	psa_status_t status;

	if (!operation->info_given) {
		return PSA_ERROR_BAD_STATE;
	}
	if ((output_length > operation->capacity) ||
	    ((output_length == 0U) && (operation->capacity == 0U))) {
		operation->capacity = 0U;
		return PSA_ERROR_INSUFFICIENT_DATA;
	}
	if (output_length == 0U) {
		return PSA_SUCCESS;
	}
	if (output == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_derive_key(operation->slot, operation->input, operation->salt_length,
					  &operation->input[operation->salt_length],
					  operation->info_length, operation->position, output,
					  output_length);
	if (status != PSA_SUCCESS) {
		operation->capacity = 0U;
		return status;
	}

	operation->position += output_length;
	operation->capacity -= output_length;

	return PSA_SUCCESS;
}

/**
 * @brief Output a volatile local key made of the next bytes of a derivation of the secure element.
 *
 * @param attributes Attributes of the new key: a volatile local key.
 * @param operation Operation whose secret is a key of the secure element.
 * @param[out] key Identifier of the new key.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED    A key type with structure, or of more than 512 bits.
 * @retval PSA_ERROR_INVALID_ARGUMENT No size, or a size that is not whole bytes.
 * @return Otherwise the status of crypto_interface_output_secure_element() or of
 *         psa_import_key().
 */
static psa_status_t
crypto_interface_output_secure_element_key(const psa_key_attributes_t *attributes,
					   tessera_crypto_key_derivation_operation_t *operation,
					   psa_key_id_t *key)
{
	const psa_key_type_t type = psa_get_key_type(attributes);
	const size_t bits = psa_get_key_bits(attributes);
	uint8_t material[CRYPTO_INTERFACE_DERIVED_KEY_SIZE_MAX];
	psa_status_t status;

	/* DES would need its parity bits set. */
	if (!PSA_KEY_TYPE_IS_UNSTRUCTURED(type) || (type == PSA_KEY_TYPE_DES)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if ((bits == 0U) || ((bits % 8U) != 0U)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (bits > PSA_BYTES_TO_BITS(sizeof(material))) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	status = crypto_interface_output_secure_element(operation, material,
							PSA_BITS_TO_BYTES(bits));
	if (status == PSA_SUCCESS) {
		status = psa_import_key(attributes, material, PSA_BITS_TO_BYTES(bits), key);
	}
	crypto_interface_erase(material, sizeof(material));

	return status;
}

/**
 * @brief Start a key derivation. As psa_key_derivation_setup().
 *
 * @param operation Inactive operation.
 * @param alg Key derivation algorithm: PSA_ALG_HKDF(PSA_ALG_SHA_256) for a secret of the secure
 *            element.
 *
 * @return As psa_key_derivation_setup().
 */
psa_status_t
tessera_crypto_key_derivation_setup(tessera_crypto_key_derivation_operation_t *operation,
				    psa_algorithm_t alg)
{
	psa_status_t status;

	if (operation->alg != PSA_ALG_NONE) {
		return PSA_ERROR_BAD_STATE;
	}

	status = psa_key_derivation_setup(&operation->psa, alg);
	if (status == PSA_SUCCESS) {
		operation->alg = alg;
	}

	return status;
}

/**
 * @brief Read the capacity: the bytes that may still be output. As
 * psa_key_derivation_get_capacity().
 *
 * @param operation Active operation.
 * @param[out] capacity Capacity.
 *
 * @return As psa_key_derivation_get_capacity().
 */
psa_status_t tessera_crypto_key_derivation_get_capacity(
	const tessera_crypto_key_derivation_operation_t *operation, size_t *capacity)
{
	if (operation->secure_element) {
		*capacity = operation->capacity;
		return PSA_SUCCESS;
	}

	return psa_key_derivation_get_capacity(&operation->psa, capacity);
}

/**
 * @brief Lower the capacity. As psa_key_derivation_set_capacity().
 *
 * @param operation Active operation.
 * @param capacity New capacity, at most the current one.
 *
 * @return As psa_key_derivation_set_capacity().
 */
psa_status_t
tessera_crypto_key_derivation_set_capacity(tessera_crypto_key_derivation_operation_t *operation,
					   size_t capacity)
{
	if (operation->secure_element) {
		if (capacity > operation->capacity) {
			return PSA_ERROR_INVALID_ARGUMENT;
		}
		operation->capacity = capacity;
		return PSA_SUCCESS;
	}

	return psa_key_derivation_set_capacity(&operation->psa, capacity);
}

/**
 * @brief Give an input step as bytes. As psa_key_derivation_input_bytes().
 *
 * With a secret of the secure element, the salt and the information are kept by the operation:
 * at most TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX bytes together.
 *
 * @param operation Active operation.
 * @param step Input step.
 * @param data Input.
 * @param data_length Length of the input.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED    A secret of the secure element, and information that does
 *                                    not fit with the salt.
 * @retval PSA_ERROR_BAD_STATE        A secret of the secure element, and the salt, the secret, the
 *                                    information twice or after an output.
 * @retval PSA_ERROR_INVALID_ARGUMENT A secret of the secure element, and a step that HKDF does not
 *                                    have.
 * @return Otherwise as psa_key_derivation_input_bytes().
 */
psa_status_t
tessera_crypto_key_derivation_input_bytes(tessera_crypto_key_derivation_operation_t *operation,
					  psa_key_derivation_step_t step, const uint8_t *data,
					  size_t data_length)
{
	psa_status_t status;

	if (operation->secure_element) {
		return crypto_interface_input_secure_element_info(operation, step, data,
								  data_length);
	}

	status = psa_key_derivation_input_bytes(&operation->psa, step, data, data_length);
	if (status == PSA_SUCCESS) {
		crypto_interface_note_step(operation, step, true, data, data_length);
	}

	return status;
}

/**
 * @brief Give an input step as a key. As psa_key_derivation_input_key().
 *
 * A key of a symmetric key slot is taken as the secret step of HKDF-SHA-256: a generic secret in
 * HKDF mode (PSA_KEY_TYPE_DERIVE), whose derived keys may leave the secure element.
 *
 * @param operation Active operation.
 * @param step Input step.
 * @param key Identifier of the key.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED  A key of the secure element other than the secret step of a
 *                                  symmetric key slot, or a salt that did not fit.
 * @retval PSA_ERROR_NOT_PERMITTED  A key of a symmetric key slot and another algorithm than
 *                                  HKDF-SHA-256, or a key that is not such a secret.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval PSA_ERROR_BAD_STATE      The secret is given already.
 * @return Otherwise as psa_key_derivation_input_key(), or common to the operations of the secure
 *         element (see @ref crypto_interface).
 */
psa_status_t
tessera_crypto_key_derivation_input_key(tessera_crypto_key_derivation_operation_t *operation,
					psa_key_derivation_step_t step, psa_key_id_t key)
{
	psa_status_t status;

	if (crypto_interface_is_secure_element_key(key)) {
		return crypto_interface_input_secure_element_secret(operation, step, key);
	}
	if (operation->secure_element) {
		return PSA_ERROR_BAD_STATE;
	}

	status = psa_key_derivation_input_key(&operation->psa, step, key);
	if (status == PSA_SUCCESS) {
		crypto_interface_note_step(operation, step, false, NULL, 0U);
	}

	return status;
}

/**
 * @brief Give the shared secret of an ECDH with a local private key as an input step. As
 * psa_key_derivation_key_agreement().
 *
 * @param operation Active operation.
 * @param step Input step.
 * @param private_key Identifier of a local private key.
 * @param peer_key Public key of the peer, in the format of psa_export_public_key().
 * @param peer_key_length Length of the public key of the peer.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @retval PSA_ERROR_BAD_STATE     The secret comes from the secure element.
 * @return Otherwise as psa_key_derivation_key_agreement().
 */
psa_status_t tessera_crypto_key_derivation_key_agreement(
	tessera_crypto_key_derivation_operation_t *operation, psa_key_derivation_step_t step,
	psa_key_id_t private_key, const uint8_t *peer_key, size_t peer_key_length)
{
	psa_status_t status;

	if (crypto_interface_is_secure_element_key(private_key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (operation->secure_element) {
		return PSA_ERROR_BAD_STATE;
	}

	status = psa_key_derivation_key_agreement(&operation->psa, step, private_key, peer_key,
						  peer_key_length);
	if (status == PSA_SUCCESS) {
		crypto_interface_note_step(operation, step, false, NULL, 0U);
	}

	return status;
}

/**
 * @brief Output derived bytes. As psa_key_derivation_output_bytes().
 *
 * @param operation Active operation.
 * @param[out] output Derived bytes.
 * @param output_length Number of bytes.
 *
 * @retval PSA_ERROR_INSUFFICIENT_DATA More than the capacity: the capacity drops to 0.
 * @retval PSA_ERROR_BAD_STATE         A secret of the secure element and no information yet.
 * @return Otherwise as psa_key_derivation_output_bytes(), or common to the operations of the
 *         secure element (see @ref crypto_interface).
 */
psa_status_t
tessera_crypto_key_derivation_output_bytes(tessera_crypto_key_derivation_operation_t *operation,
					   uint8_t *output, size_t output_length)
{
	if (operation->secure_element) {
		return crypto_interface_output_secure_element(operation, output, output_length);
	}

	return psa_key_derivation_output_bytes(&operation->psa, output, output_length);
}

/**
 * @brief Output a derived key, a volatile local key. As psa_key_derivation_output_key().
 *
 * From a secret of the secure element, the key is made of the next derived bytes: a key type
 * without structure (AES, HMAC, DERIVE, raw data…) of 8 to 512 bits.
 *
 * @param attributes Attributes of the new key: a volatile local key.
 * @param operation Active operation.
 * @param[out] key Identifier of the new key.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key that is not a volatile local key, or from a secret of the
 *                                 secure element, a key type with structure (an ECC key) or of
 *                                 more than 512 bits.
 * @return Otherwise as psa_key_derivation_output_key() and
 *         tessera_crypto_key_derivation_output_bytes().
 */
psa_status_t
tessera_crypto_key_derivation_output_key(const psa_key_attributes_t *attributes,
					 tessera_crypto_key_derivation_operation_t *operation,
					 psa_key_id_t *key)
{
	if ((attributes == NULL) || (key == NULL)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (!crypto_interface_is_volatile_local_key(attributes)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	if (operation->secure_element) {
		return crypto_interface_output_secure_element_key(attributes, operation, key);
	}

	return psa_key_derivation_output_key(attributes, &operation->psa, key);
}

/**
 * @brief Abort a key derivation, and erase what the operation keeps. As
 * psa_key_derivation_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_key_derivation_abort().
 */
psa_status_t
tessera_crypto_key_derivation_abort(tessera_crypto_key_derivation_operation_t *operation)
{
	const psa_status_t status = psa_key_derivation_abort(&operation->psa);

	crypto_interface_clear_derivation(operation);

	return status;
}

/**
 * @brief ECDH with a local private key: the shared secret. As psa_raw_key_agreement().
 *
 * Feed the shared secret to a key derivation rather than use it as a key:
 * tessera_crypto_key_derivation_key_agreement() does both without returning it.
 *
 * @param alg Key agreement algorithm: PSA_ALG_ECDH.
 * @param private_key Identifier of a local private key.
 * @param peer_key Public key of the peer, in the format of psa_export_public_key().
 * @param peer_key_length Length of the public key of the peer.
 * @param[out] output Shared secret.
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the shared secret.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise as psa_raw_key_agreement().
 */
psa_status_t tessera_crypto_raw_key_agreement(psa_algorithm_t alg, psa_key_id_t private_key,
					      const uint8_t *peer_key, size_t peer_key_length,
					      uint8_t *output, size_t output_size,
					      size_t *output_length)
{
	if (crypto_interface_is_secure_element_key(private_key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_raw_key_agreement(alg, private_key, peer_key, peer_key_length, output,
				     output_size, output_length);
}
