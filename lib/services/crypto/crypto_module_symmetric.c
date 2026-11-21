/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: operations of the symmetric key slots of the secure element.
 *
 * See crypto_module.h and crypto_module_internal.h.
 *
 * The service keeps the symmetric key table of the device, read at the first operation, updated by
 * each import and destruction, and forgotten when the service stops. Each operation checks the key
 * of its slot against this table before it sends its command: a key of another mode, without the
 * usage, or of another tag length is refused without a command. A key that the device no longer
 * holds makes the service read the table again at the next operation.
 *
 * The commands of the symmetric key slots are not protected by the host session: the keys, the
 * data and the results cross the I2C bus in plaintext.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/drivers/stsafe_a120.h>

#include "crypto_module.h"
#include "crypto_module_internal.h"
#include "crypto_status.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(crypto, CONFIG_TESSERA_CRYPTO_LOG_LEVEL);

/** The symmetric key table, as the service knows it. Module queue only. */
static struct stsafe_a120_symmetric_key
	crypto_module_symmetric_keys[STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT];

/** The table above is read from the device. Module queue only. */
static bool crypto_module_symmetric_keys_known;

/**
 * @brief Forget what the service knows of the symmetric key slots.
 *
 * The secure element may change while the service is stopped: the next operation reads the
 * symmetric key table again. Module queue only.
 */
void crypto_module_forget_symmetric_keys(void)
{
	crypto_module_symmetric_keys_known = false;
	memset(crypto_module_symmetric_keys, 0, sizeof(crypto_module_symmetric_keys));
}

/**
 * @brief Find the key of a symmetric key slot: from the table the service knows, read from the
 * device if needed.
 *
 * @param slot Slot number.
 * @param[out] status PSA_SUCCESS if the slot holds a key, PSA_ERROR_INVALID_HANDLE if it holds
 *                    none, otherwise the status of the read of the table.
 *
 * @return Description of the key, NULL if the slot holds no key or the table cannot be read.
 */
static const struct stsafe_a120_symmetric_key *
crypto_module_find_symmetric_key(uint8_t slot, psa_status_t *status)
{
	size_t count = 0;
	int result;

	if (!crypto_module_symmetric_keys_known) {
		memset(crypto_module_symmetric_keys, 0, sizeof(crypto_module_symmetric_keys));
		result = crypto_module_device_result(stsafe_a120_read_symmetric_key_table(
			crypto_module_device, crypto_module_symmetric_keys,
			ARRAY_SIZE(crypto_module_symmetric_keys), &count));
		if (result < 0) {
			*status = crypto_status_from_error(result);
			return NULL;
		}
		crypto_module_symmetric_keys_known = true;
	}

	if ((slot >= ARRAY_SIZE(crypto_module_symmetric_keys)) ||
	    !crypto_module_symmetric_keys[slot].present) {
		*status = PSA_ERROR_INVALID_HANDLE;
		return NULL;
	}

	*status = PSA_SUCCESS;
	return &crypto_module_symmetric_keys[slot];
}

/**
 * @brief Check that the key of the slot of a request serves its operation.
 *
 * @param request Request: slot, and in its key description the mode and the tag length that the
 *                operation needs (tag length 0: any).
 * @param usage Usage of the operation: STSAFE_A120_SYMMETRIC_KEY_USAGE_* bit.
 *
 * @retval PSA_SUCCESS              The key serves the operation.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval PSA_ERROR_NOT_PERMITTED  A key of another mode, without the usage, or of another tag
 *                                  length.
 * @return Otherwise the status of the read of the table.
 */
static psa_status_t crypto_module_check_symmetric_key(const struct crypto_module_request *request,
						      uint8_t usage)
{
	const struct stsafe_a120_symmetric_key *key;
	psa_status_t status;

	key = crypto_module_find_symmetric_key(request->slot, &status);
	if (key == NULL) {
		return status;
	}

	if ((key->mode != request->key.mode) || ((key->usage & usage) == 0U) ||
	    ((request->key.tag_length != 0U) && (key->tag_length != request->key.tag_length))) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	return PSA_SUCCESS;
}

/**
 * @brief Convert the result of a command on a symmetric key slot: a slot that the device finds
 * empty makes the service read the table again.
 *
 * @param result Result of the call of the driver.
 *
 * @retval PSA_ERROR_INVALID_HANDLE The device holds no key in the slot.
 * @return Otherwise the status of the result.
 */
static psa_status_t crypto_module_symmetric_status(int result)
{
	if (result == -ENOENT) {
		LOG_WRN("Symmetric key gone from its slot");
		crypto_module_forget_symmetric_keys();
		return PSA_ERROR_INVALID_HANDLE;
	}

	return crypto_status_from_error(result);
}

/**
 * @brief Write the key of the request in its slot, if the slot is empty, then erase the key from
 * the request.
 *
 * @param request Request: key description, and the key in the data.
 *
 * @return Status, see crypto_module_import_symmetric_key().
 */
static psa_status_t crypto_module_run_import_symmetric_key(struct crypto_module_request *request)
{
	psa_status_t status;
	int result;

	if (crypto_module_find_symmetric_key(request->slot, &status) != NULL) {
		status = PSA_ERROR_ALREADY_EXISTS;
	} else if (status == PSA_ERROR_INVALID_HANDLE) {
		result = crypto_module_device_result(stsafe_a120_write_symmetric_key(
			crypto_module_device, &request->key, request->data));
		if (result == 0) {
			crypto_module_symmetric_keys[request->slot] = request->key;
			crypto_module_symmetric_keys[request->slot].present = true;
			LOG_INF("Key of mode %d imported in symmetric key slot %u",
				(int)request->key.mode, request->slot);
			status = PSA_SUCCESS;
		} else {
			/* The response may be lost after the write: read the table again. */
			crypto_module_forget_symmetric_keys();
			status = crypto_status_from_error(result);
		}
	} else {
		/* The table could not be read. */
	}

	memset(request->data, 0, sizeof(request->data));

	return status;
}

/**
 * @brief Erase the key of the slot of the request.
 *
 * @param request Request: slot.
 *
 * @return Status, see crypto_module_destroy_symmetric_key().
 */
static psa_status_t crypto_module_run_destroy_symmetric_key(struct crypto_module_request *request)
{
	psa_status_t status;
	int result;

	if (crypto_module_find_symmetric_key(request->slot, &status) == NULL) {
		return status;
	}

	result = crypto_module_device_result(
		stsafe_a120_erase_symmetric_key(crypto_module_device, request->slot));
	if (result == 0) {
		crypto_module_symmetric_keys[request->slot].present = false;
		LOG_INF("Key of symmetric key slot %u destroyed", request->slot);
	} else if (result != -EACCES) {
		/* Not a locked key: the device may have erased it before the error. */
		crypto_module_forget_symmetric_keys();
	} else {
		/* A locked key stays. */
	}

	return crypto_status_from_error(result);
}

/**
 * @brief Encrypt or decrypt the data of the request in ECB mode, into its output.
 *
 * @param request Request: slot, direction, data.
 *
 * @return Status, see crypto_module_cipher().
 */
static psa_status_t crypto_module_run_cipher(struct crypto_module_request *request)
{
	psa_status_t status;

	status = crypto_module_check_symmetric_key(
		request, request->encrypt ? STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION
					  : STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION);
	if (status != PSA_SUCCESS) {
		return status;
	}

	request->output_length = request->length;

	return crypto_module_symmetric_status(crypto_module_device_result(
		request->encrypt
			? stsafe_a120_encrypt_ecb(crypto_module_device, request->slot,
						  request->data, request->output, request->length)
			: stsafe_a120_decrypt_ecb(crypto_module_device, request->slot,
						  request->data, request->output,
						  request->length)));
}

/**
 * @brief Encrypt and authenticate, or check and decrypt, the data of the request.
 *
 * Data of the request: the additional data, then the plaintext, or the ciphertext and its tag.
 * Output: the ciphertext and its tag, or the plaintext.
 *
 * @param request Request: slot, mode and tag length, nonce, data.
 * @param encrypt True to encrypt, false to decrypt.
 *
 * @return Status, see crypto_module_encrypt_aead() and crypto_module_decrypt_aead().
 */
static psa_status_t crypto_module_run_aead(struct crypto_module_request *request, bool encrypt)
{
	const struct stsafe_a120_aead aead = {
		.slot = request->slot,
		.mode = request->key.mode,
		.nonce = request->nonce,
		.nonce_length = request->nonce_length,
		.additional_data = (request->additional_data_length != 0U) ? request->data : NULL,
		.additional_data_length = request->additional_data_length,
		.tag_length = request->key.tag_length,
	};
	const uint8_t *input = &request->data[request->additional_data_length];
	bool authentic = false;
	psa_status_t status;
	int result;

	status = crypto_module_check_symmetric_key(
		request, encrypt ? STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION
				 : STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if (encrypt) {
		result = stsafe_a120_encrypt_aead(crypto_module_device, &aead, input,
						  request->length, request->output,
						  &request->output[request->length]);
		request->output_length = request->length + aead.tag_length;
	} else {
		result = stsafe_a120_decrypt_aead(crypto_module_device, &aead, input,
						  request->length, &input[request->length],
						  request->output, &authentic);
		request->output_length = request->length;
	}
	status = crypto_module_symmetric_status(crypto_module_device_result(result));
	if ((status == PSA_SUCCESS) && !encrypt && !authentic) {
		status = PSA_ERROR_INVALID_SIGNATURE;
	}

	return status;
}

/**
 * @brief Compute or verify the MAC of the message of the request.
 *
 * @param request Request: slot, mode, message in the data, MAC to verify and its length.
 * @param compute True to compute the MAC into the output, false to verify it.
 *
 * @return Status, see crypto_module_compute_mac() and crypto_module_verify_mac().
 */
static psa_status_t crypto_module_run_mac(struct crypto_module_request *request, bool compute)
{
	bool authentic = false;
	psa_status_t status;
	int result;

	status = crypto_module_check_symmetric_key(
		request, compute ? STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION
				 : STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if (compute) {
		result = stsafe_a120_compute_mac(crypto_module_device, request->slot, request->data,
						 request->length, request->output,
						 request->mac_length);
		request->output_length = request->mac_length;
	} else {
		result = stsafe_a120_verify_mac(crypto_module_device, request->slot, request->data,
						request->length, request->mac, request->mac_length,
						&authentic);
	}
	status = crypto_module_symmetric_status(crypto_module_device_result(result));
	if ((status == PSA_SUCCESS) && !compute && !authentic) {
		status = PSA_ERROR_INVALID_SIGNATURE;
	}

	return status;
}

/**
 * @brief Derive from the secret of the slot of the request, and keep the requested part of the
 * output at the start of the output of the request.
 *
 * @param request Request: slot, salt and information in the data, offset and length of the part.
 *
 * @return Status, see crypto_module_derive_key().
 */
static psa_status_t crypto_module_run_derive_key(struct crypto_module_request *request)
{
	const size_t salt_length = request->additional_data_length;
	const struct stsafe_a120_symmetric_key *key;
	psa_status_t status;

	status = crypto_module_check_symmetric_key(request,
						   STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION);
	if (status != PSA_SUCCESS) {
		return status;
	}
	key = crypto_module_find_symmetric_key(request->slot, &status);
	if (key == NULL) {
		return status;
	}
	if (!key->derived_key_to_host) {
		/* Its derived keys stay in the secure element. */
		return PSA_ERROR_NOT_PERMITTED;
	}

	status = crypto_module_symmetric_status(crypto_module_device_result(stsafe_a120_derive_key(
		crypto_module_device, request->slot, (salt_length != 0U) ? request->data : NULL,
		salt_length, (request->info_length != 0U) ? &request->data[salt_length] : NULL,
		request->info_length, request->output, request->offset + request->length)));
	if (status == PSA_SUCCESS) {
		memmove(request->output, &request->output[request->offset], request->length);
		request->output_length = request->length;
	}

	return status;
}

/**
 * @brief Execute an operation of a symmetric key slot, the secure element powered.
 *
 * Module queue only.
 *
 * @param request Request.
 *
 * @return Status of the operation.
 */
psa_status_t crypto_module_execute_symmetric(struct crypto_module_request *request)
{
	const struct stsafe_a120_symmetric_key *key;
	psa_status_t status;

	switch (request->operation) {
	case CRYPTO_MODULE_OPERATION_IMPORT_SYMMETRIC_KEY:
		return crypto_module_run_import_symmetric_key(request);
	case CRYPTO_MODULE_OPERATION_GET_SYMMETRIC_KEY:
		key = crypto_module_find_symmetric_key(request->slot, &status);
		if (key != NULL) {
			request->key = *key;
		}
		return status;
	case CRYPTO_MODULE_OPERATION_DESTROY_SYMMETRIC_KEY:
		return crypto_module_run_destroy_symmetric_key(request);
	case CRYPTO_MODULE_OPERATION_CIPHER:
		return crypto_module_run_cipher(request);
	case CRYPTO_MODULE_OPERATION_ENCRYPT_AEAD:
		return crypto_module_run_aead(request, true);
	case CRYPTO_MODULE_OPERATION_DECRYPT_AEAD:
		return crypto_module_run_aead(request, false);
	case CRYPTO_MODULE_OPERATION_COMPUTE_MAC:
		return crypto_module_run_mac(request, true);
	case CRYPTO_MODULE_OPERATION_VERIFY_MAC:
		return crypto_module_run_mac(request, false);
	case CRYPTO_MODULE_OPERATION_DERIVE_KEY:
		return crypto_module_run_derive_key(request);
	default:
		return PSA_ERROR_INVALID_ARGUMENT;
	}
}

/**
 * @brief Take the request slot for an operation of a symmetric key slot, and set the slot and the
 * mode and tag length that the operation needs.
 *
 * @param end End of the time the caller waits.
 * @param slot Slot number.
 * @param mode Mode of the key.
 * @param tag_length Tag length of the key, 0 for any.
 *
 * @return Status of crypto_module_take().
 */
static psa_status_t crypto_module_take_symmetric(k_timepoint_t end, uint8_t slot,
						 enum stsafe_a120_symmetric_key_mode mode,
						 size_t tag_length)
{
	psa_status_t status;

	status = crypto_module_take(end);
	if (status == PSA_SUCCESS) {
		crypto_module_request.slot = slot;
		memset(&crypto_module_request.key, 0, sizeof(crypto_module_request.key));
		crypto_module_request.key.mode = mode;
		crypto_module_request.key.tag_length = (uint8_t)tag_length;
	}

	return status;
}

/**
 * @brief Run the held request, then copy its output to the caller if it succeeded and release the
 * slot.
 *
 * @param operation Operation, its data filled in.
 * @param end End of the time the caller waits.
 * @param[out] output Buffer of the caller, or NULL for no output.
 *
 * @return Status of the operation, or of the request.
 */
static psa_status_t crypto_module_run_symmetric(enum crypto_module_operation operation,
						k_timepoint_t end, uint8_t *output)
{
	psa_status_t status;

	status = crypto_module_run(operation, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if ((output != NULL) &&
	    ((psa_status_t)crypto_module_request.request.result == PSA_SUCCESS)) {
		memcpy(output, crypto_module_request.output, crypto_module_request.output_length);
	}

	return crypto_module_finish();
}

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
						const uint8_t *value)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((key->slot >= STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT) ||
	    (key->key_length > STSAFE_A120_SYMMETRIC_KEY_SIZE_MAX)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = key->slot;
	crypto_module_request.key = *key;
	memcpy(crypto_module_request.data, value, key->key_length);
	crypto_module_request.length = key->key_length;

	return crypto_module_run_symmetric(CRYPTO_MODULE_OPERATION_IMPORT_SYMMETRIC_KEY, end, NULL);
}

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
psa_status_t crypto_module_get_symmetric_key(uint8_t slot, struct stsafe_a120_symmetric_key *key)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if (slot >= STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_GET_SYMMETRIC_KEY, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if ((psa_status_t)crypto_module_request.request.result == PSA_SUCCESS) {
		*key = crypto_module_request.key;
	}

	return crypto_module_finish();
}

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
psa_status_t crypto_module_destroy_symmetric_key(uint8_t slot)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if (slot >= STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;

	return crypto_module_run_symmetric(CRYPTO_MODULE_OPERATION_DESTROY_SYMMETRIC_KEY, end,
					   NULL);
}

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
				  size_t length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((length == 0U) || (length > CRYPTO_MODULE_OUTPUT_SIZE_MAX)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take_symmetric(end, slot, STSAFE_A120_SYMMETRIC_KEY_MODE_ECB, 0U);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.encrypt = encrypt;
	memcpy(crypto_module_request.data, input, length);
	crypto_module_request.length = length;

	return crypto_module_run_symmetric(CRYPTO_MODULE_OPERATION_CIPHER, end, output);
}

/**
 * @brief Fill the request of an authenticated encryption or decryption: nonce, additional data,
 * then the input.
 *
 * @param aead Parameters.
 * @param input Plaintext, or ciphertext.
 * @param length Length of the plaintext or of the ciphertext.
 */
static void crypto_module_fill_aead(const struct crypto_module_aead *aead, const uint8_t *input,
				    size_t length)
{
	memcpy(crypto_module_request.nonce, aead->nonce, aead->nonce_length);
	crypto_module_request.nonce_length = aead->nonce_length;
	if (aead->additional_data_length != 0U) {
		memcpy(crypto_module_request.data, aead->additional_data,
		       aead->additional_data_length);
	}
	crypto_module_request.additional_data_length = aead->additional_data_length;
	if (length != 0U) {
		memcpy(&crypto_module_request.data[aead->additional_data_length], input, length);
	}
	crypto_module_request.length = length;
}

/**
 * @brief Check the sizes of an authenticated encryption or decryption against the request.
 *
 * @param aead Parameters.
 * @param length Length of the plaintext or of the ciphertext.
 *
 * @retval true  Nonce, data and tag fit.
 * @retval false Otherwise.
 */
static bool crypto_module_aead_fits(const struct crypto_module_aead *aead, size_t length)
{
	return (aead->nonce_length <= STSAFE_A120_GCM_NONCE_SIZE_MAX) &&
	       (aead->tag_length <= STSAFE_A120_TAG_SIZE_MAX) &&
	       (aead->additional_data_length <= STSAFE_A120_AEAD_SIZE_MAX) &&
	       (length <= (STSAFE_A120_AEAD_SIZE_MAX - aead->additional_data_length));
}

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
					uint8_t *ciphertext, uint8_t *tag)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if (!crypto_module_aead_fits(aead, length)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take_symmetric(end, aead->slot, aead->mode, aead->tag_length);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_fill_aead(aead, plaintext, length);
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_ENCRYPT_AEAD, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if ((psa_status_t)crypto_module_request.request.result == PSA_SUCCESS) {
		if (length != 0U) {
			memcpy(ciphertext, crypto_module_request.output, length);
		}
		memcpy(tag, &crypto_module_request.output[length], aead->tag_length);
	}

	return crypto_module_finish();
}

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
					const uint8_t *tag, uint8_t *plaintext)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if (!crypto_module_aead_fits(aead, length)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take_symmetric(end, aead->slot, aead->mode, aead->tag_length);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_fill_aead(aead, ciphertext, length);
	memcpy(&crypto_module_request.data[aead->additional_data_length + length], tag,
	       aead->tag_length);

	return crypto_module_run_symmetric(CRYPTO_MODULE_OPERATION_DECRYPT_AEAD, end,
					   (length != 0U) ? plaintext : NULL);
}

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
				       size_t mac_length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((message_length > STSAFE_A120_MAC_MESSAGE_SIZE_MAX) ||
	    (mac_length > STSAFE_A120_MAC_SIZE_MAX)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take_symmetric(end, slot, mode, 0U);
	if (status != PSA_SUCCESS) {
		return status;
	}

	memcpy(crypto_module_request.data, message, message_length);
	crypto_module_request.length = message_length;
	crypto_module_request.mac_length = mac_length;

	return crypto_module_run_symmetric(CRYPTO_MODULE_OPERATION_COMPUTE_MAC, end, mac);
}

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
				      const uint8_t *mac, size_t mac_length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((message_length > STSAFE_A120_MAC_MESSAGE_SIZE_MAX) ||
	    (mac_length > STSAFE_A120_MAC_SIZE_MAX)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take_symmetric(end, slot, mode, 0U);
	if (status != PSA_SUCCESS) {
		return status;
	}

	memcpy(crypto_module_request.data, message, message_length);
	crypto_module_request.length = message_length;
	memcpy(crypto_module_request.mac, mac, mac_length);
	crypto_module_request.mac_length = mac_length;

	return crypto_module_run_symmetric(CRYPTO_MODULE_OPERATION_VERIFY_MAC, end, NULL);
}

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
 *
 * @internal
 * The output of the request is erased once copied.
 * @endinternal
 */
psa_status_t crypto_module_derive_key(uint8_t slot, const uint8_t *salt, size_t salt_length,
				      const uint8_t *info, size_t info_length, size_t offset,
				      uint8_t *output, size_t length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((salt_length > STSAFE_A120_DERIVATION_INPUT_SIZE_MAX) ||
	    (info_length > (STSAFE_A120_DERIVATION_INPUT_SIZE_MAX - salt_length)) ||
	    (length == 0U) || (offset > STSAFE_A120_DERIVED_KEY_SIZE_MAX) ||
	    (length > (STSAFE_A120_DERIVED_KEY_SIZE_MAX - offset))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take_symmetric(end, slot, STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF, 0U);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if (salt_length != 0U) {
		memcpy(crypto_module_request.data, salt, salt_length);
	}
	if (info_length != 0U) {
		memcpy(&crypto_module_request.data[salt_length], info, info_length);
	}
	crypto_module_request.additional_data_length = salt_length;
	crypto_module_request.info_length = info_length;
	crypto_module_request.offset = offset;
	crypto_module_request.length = length;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_DERIVE_KEY, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if ((psa_status_t)crypto_module_request.request.result == PSA_SUCCESS) {
		memcpy(output, crypto_module_request.output, length);
	}
	/* No derived key stays in the request. */
	memset(crypto_module_request.output, 0, sizeof(crypto_module_request.output));

	return crypto_module_finish();
}
