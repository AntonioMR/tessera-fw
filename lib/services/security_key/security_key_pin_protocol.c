/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the PIN/UV auth protocols one and two.
 *
 * See security_key_pin_protocol.h.
 *
 * Reference: CTAP 2.1, sections 6.5.6 (PIN/UV auth protocol one) and 6.5.7 (PIN/UV auth protocol
 * two).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

#include "security_key_ctap_response.h"
#include "security_key_pin_protocol.h"

/** Information of the HMAC key of protocol two. */
static const uint8_t security_key_pin_protocol_hmac_information[] = "CTAP2 HMAC key";

/** Information of the AES key of protocol two. */
static const uint8_t security_key_pin_protocol_aes_information[] = "CTAP2 AES key";

/** Size of a text above without its terminating NUL. */
#define SECURITY_KEY_PIN_PROTOCOL_TEXT_SIZE(text) (sizeof(text) - 1U)

/** Size of the zero salt of protocol two. */
#define SECURITY_KEY_PIN_PROTOCOL_SALT_SIZE 32U

/** Size of an HMAC-SHA-256 and of a SHA-256 digest. */
#define SECURITY_KEY_PIN_PROTOCOL_DIGEST_SIZE 32U

/**
 * @brief Erase a buffer that held a secret, so that no copy stays in memory.
 *
 * @param buffer Buffer to erase.
 * @param size Size of the buffer in bytes.
 *
 * @internal
 * Volatile accesses: the compiler cannot drop the stores to a buffer that is not used again.
 * @endinternal
 */
static void security_key_pin_protocol_wipe(void *buffer, size_t size)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0U; index < size; index++) {
		byte[index] = 0U;
	}
}

/**
 * @brief Convert a status of the crypto interface to an error number.
 *
 * @param status Status.
 *
 * @retval 0       PSA_SUCCESS.
 * @retval -EINVAL PSA_ERROR_INVALID_ARGUMENT: a public key not on the curve, for example.
 * @retval -ENOMEM PSA_ERROR_BUFFER_TOO_SMALL.
 * @retval -EIO    Any other status.
 */
static int security_key_pin_protocol_error(psa_status_t status)
{
	switch (status) {
	case PSA_SUCCESS:
		return 0;
	case PSA_ERROR_INVALID_ARGUMENT:
		return -EINVAL;
	case PSA_ERROR_BUFFER_TOO_SMALL:
		return -ENOMEM;
	default:
		return -EIO;
	}
}

/**
 * @brief Tell whether a protocol is supported.
 *
 * @param protocol Protocol number.
 *
 * @retval true  SECURITY_KEY_PIN_PROTOCOL_ONE or SECURITY_KEY_PIN_PROTOCOL_TWO.
 * @retval false Another one.
 */
bool security_key_pin_protocol_is_supported(uint32_t protocol)
{
	return (protocol == SECURITY_KEY_PIN_PROTOCOL_ONE) ||
	       (protocol == SECURITY_KEY_PIN_PROTOCOL_TWO);
}

/**
 * @brief Make a new key agreement key, after destroying the previous one.
 *
 * @param key_agreement Key agreement key.
 *
 * @retval 0    Made.
 * @retval -EIO The engine fails.
 */
int security_key_pin_protocol_regenerate(
	struct security_key_pin_protocol_key_agreement *key_agreement)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	security_key_pin_protocol_destroy(key_agreement);

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);

	return (tessera_crypto_generate_key(&attributes, &key_agreement->key) == PSA_SUCCESS)
		       ? 0
		       : -EIO;
}

/**
 * @brief Destroy the key agreement key.
 *
 * @param key_agreement Key agreement key, made or not.
 */
void security_key_pin_protocol_destroy(
	struct security_key_pin_protocol_key_agreement *key_agreement)
{
	if (key_agreement->key != PSA_KEY_ID_NULL) {
		(void)tessera_crypto_destroy_key(key_agreement->key);
		key_agreement->key = PSA_KEY_ID_NULL;
	}
}

/**
 * @brief Read the public key of the key agreement key, made at the first call.
 *
 * @param key_agreement Key agreement key.
 * @param[out] public_key Public key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE bytes: 0x04, X, Y.
 *
 * @retval 0    Read.
 * @retval -EIO The engine fails.
 */
int security_key_pin_protocol_public_key(
	struct security_key_pin_protocol_key_agreement *key_agreement, uint8_t *public_key)
{
	size_t length = 0U;

	if ((key_agreement->key == PSA_KEY_ID_NULL) &&
	    (security_key_pin_protocol_regenerate(key_agreement) != 0)) {
		return -EIO;
	}

	return (tessera_crypto_export_public_key(key_agreement->key, public_key,
						 SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE,
						 &length) == PSA_SUCCESS)
		       ? 0
		       : -EIO;
}

/**
 * @brief Derive one key of protocol two: HKDF-SHA-256 of Z with the zero salt.
 *
 * @param shared_point Z.
 * @param information Information of the key.
 * @param information_size Size of the information.
 * @param[out] key Key, SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE bytes.
 *
 * @return 0, or an error of security_key_pin_protocol_error().
 */
static int security_key_pin_protocol_derive_key(const uint8_t *shared_point,
						const uint8_t *information, size_t information_size,
						uint8_t *key)
{
	static const uint8_t salt[SECURITY_KEY_PIN_PROTOCOL_SALT_SIZE] = {0};
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	psa_status_t status;

	status = tessera_crypto_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256));
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_SALT, salt, sizeof(salt));
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_SECRET, shared_point,
			SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_INFO, information, information_size);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_output_bytes(
			&operation, key, SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE);
	}
	(void)tessera_crypto_key_derivation_abort(&operation);

	return security_key_pin_protocol_error(status);
}

/**
 * @brief Derive the secret of a protocol from Z.
 *
 * @param protocol Protocol: SECURITY_KEY_PIN_PROTOCOL_ONE or SECURITY_KEY_PIN_PROTOCOL_TWO.
 * @param shared_point Z, SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE bytes.
 * @param[out] secret Shared secret.
 *
 * @retval 0       Derived.
 * @retval -EINVAL No such protocol.
 * @retval -EIO    The engine fails.
 */
int security_key_pin_protocol_derive(uint32_t protocol, const uint8_t *shared_point,
				     struct security_key_pin_protocol_secret *secret)
{
	size_t length = 0U;
	int result;

	security_key_pin_protocol_erase(secret);
	if (!security_key_pin_protocol_is_supported(protocol)) {
		return -EINVAL;
	}
	secret->protocol = protocol;

	if (protocol == SECURITY_KEY_PIN_PROTOCOL_ONE) {
		result = security_key_pin_protocol_error(tessera_crypto_hash_compute(
			PSA_ALG_SHA_256, shared_point, SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE,
			secret->hmac_key, sizeof(secret->hmac_key), &length));
		if (result == 0) {
			(void)memcpy(secret->aes_key, secret->hmac_key, sizeof(secret->aes_key));
		}
	} else {
		result = security_key_pin_protocol_derive_key(
			shared_point, security_key_pin_protocol_hmac_information,
			SECURITY_KEY_PIN_PROTOCOL_TEXT_SIZE(
				security_key_pin_protocol_hmac_information),
			secret->hmac_key);
		if (result == 0) {
			result = security_key_pin_protocol_derive_key(
				shared_point, security_key_pin_protocol_aes_information,
				SECURITY_KEY_PIN_PROTOCOL_TEXT_SIZE(
					security_key_pin_protocol_aes_information),
				secret->aes_key);
		}
	}

	if (result != 0) {
		security_key_pin_protocol_erase(secret);
	}

	return result;
}

/**
 * @brief Agree on a secret with the public key of the platform: ECDH, then the derivation of the
 * protocol.
 *
 * @param key_agreement Key agreement key, made beforehand.
 * @param protocol Protocol: SECURITY_KEY_PIN_PROTOCOL_ONE or SECURITY_KEY_PIN_PROTOCOL_TWO.
 * @param platform_key Public key of the platform: 0x04, X, Y.
 * @param[out] secret Shared secret, erased on an error.
 *
 * @retval 0       Agreed.
 * @retval -EINVAL No such protocol, no key agreement key, or a public key not on the curve.
 * @retval -EIO    The engine fails.
 */
int security_key_pin_protocol_agree(
	const struct security_key_pin_protocol_key_agreement *key_agreement, uint32_t protocol,
	const uint8_t *platform_key, struct security_key_pin_protocol_secret *secret)
{
	uint8_t shared_point[SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE];
	size_t length = 0U;
	int result;

	security_key_pin_protocol_erase(secret);
	if (!security_key_pin_protocol_is_supported(protocol) ||
	    (key_agreement->key == PSA_KEY_ID_NULL)) {
		return -EINVAL;
	}

	result = security_key_pin_protocol_error(tessera_crypto_raw_key_agreement(
		PSA_ALG_ECDH, key_agreement->key, platform_key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE,
		shared_point, sizeof(shared_point), &length));
	if (result == 0) {
		result = security_key_pin_protocol_derive(protocol, shared_point, secret);
	}
	security_key_pin_protocol_wipe(shared_point, sizeof(shared_point));

	return result;
}

/**
 * @brief Erase a shared secret.
 *
 * @param secret Shared secret.
 */
void security_key_pin_protocol_erase(struct security_key_pin_protocol_secret *secret)
{
	security_key_pin_protocol_wipe(secret, sizeof(*secret));
}

/**
 * @brief Run AES-256-CBC without padding over whole blocks, with an IV.
 *
 * @param aes_key AES key.
 * @param encrypt Encrypt, else decrypt.
 * @param iv IV, SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE bytes.
 * @param input Input, whole blocks.
 * @param size Size of the input.
 * @param[out] output Output, the size of the input.
 *
 * @return 0, or an error of security_key_pin_protocol_error().
 */
static int security_key_pin_protocol_cipher(const uint8_t *aes_key, bool encrypt, const uint8_t *iv,
					    const uint8_t *input, size_t size, uint8_t *output)
{
	tessera_crypto_cipher_operation_t operation = TESSERA_CRYPTO_CIPHER_OPERATION_INIT;
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t length = 0U;
	size_t final_length = 0U;
	psa_status_t status;

	psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attributes, 8U * SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE);
	psa_set_key_usage_flags(&attributes,
				encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
	psa_set_key_algorithm(&attributes, PSA_ALG_CBC_NO_PADDING);

	status = tessera_crypto_import_key(&attributes, aes_key, SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE,
					   &key);
	if (status == PSA_SUCCESS) {
		status = encrypt ? tessera_crypto_cipher_encrypt_setup(&operation, key,
								       PSA_ALG_CBC_NO_PADDING)
				 : tessera_crypto_cipher_decrypt_setup(&operation, key,
								       PSA_ALG_CBC_NO_PADDING);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_cipher_set_iv(&operation, iv,
						      SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_cipher_update(&operation, input, size, output, size,
						      &length);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_cipher_finish(&operation, &output[length], size - length,
						      &final_length);
	}
	(void)tessera_crypto_cipher_abort(&operation);
	if (key != PSA_KEY_ID_NULL) {
		(void)tessera_crypto_destroy_key(key);
	}

	return security_key_pin_protocol_error(status);
}

/**
 * @brief Size of the IV that a protocol writes before its ciphertext.
 *
 * @param protocol Protocol: SECURITY_KEY_PIN_PROTOCOL_ONE or SECURITY_KEY_PIN_PROTOCOL_TWO.
 *
 * @return SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE for protocol two, 0 for protocol one.
 */
static size_t security_key_pin_protocol_iv_size(uint32_t protocol)
{
	return (protocol == SECURITY_KEY_PIN_PROTOCOL_TWO) ? SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE
							   : 0U;
}

/**
 * @brief Encrypt whole blocks with the AES key of a shared secret.
 *
 * Protocol two writes its random IV before the ciphertext.
 *
 * @param secret Shared secret.
 * @param plaintext Plaintext, whole blocks.
 * @param size Size of the plaintext.
 * @param[out] ciphertext Ciphertext.
 * @param ciphertext_size Size of the ciphertext buffer.
 * @param[out] ciphertext_length Length of the ciphertext.
 *
 * @retval 0       Encrypted.
 * @retval -EINVAL Not whole blocks.
 * @retval -ENOMEM The ciphertext does not fit.
 * @retval -EIO    The engine fails.
 */
int security_key_pin_protocol_encrypt(const struct security_key_pin_protocol_secret *secret,
				      const uint8_t *plaintext, size_t size, uint8_t *ciphertext,
				      size_t ciphertext_size, size_t *ciphertext_length)
{
	static const uint8_t zero_iv[SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE] = {0};
	const size_t iv_size = security_key_pin_protocol_iv_size(secret->protocol);
	int result;

	if (!security_key_pin_protocol_is_supported(secret->protocol) || (size == 0U) ||
	    ((size % SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE) != 0U)) {
		return -EINVAL;
	}
	if (ciphertext_size < (iv_size + size)) {
		return -ENOMEM;
	}

	if (iv_size == 0U) {
		result = security_key_pin_protocol_cipher(secret->aes_key, true, zero_iv, plaintext,
							  size, ciphertext);
	} else {
		result = security_key_pin_protocol_error(
			tessera_crypto_generate_random(ciphertext, iv_size));
		if (result == 0) {
			result = security_key_pin_protocol_cipher(secret->aes_key, true, ciphertext,
								  plaintext, size,
								  &ciphertext[iv_size]);
		}
	}
	if (result == 0) {
		*ciphertext_length = iv_size + size;
	}

	return result;
}

/**
 * @brief Decrypt with the AES key of a shared secret.
 *
 * Protocol two reads its IV before the ciphertext.
 *
 * @param secret Shared secret.
 * @param ciphertext Ciphertext.
 * @param size Size of the ciphertext.
 * @param[out] plaintext Plaintext.
 * @param plaintext_size Size of the plaintext buffer.
 * @param[out] plaintext_length Length of the plaintext.
 *
 * @retval 0       Decrypted.
 * @retval -EINVAL Not whole blocks, or no block after the IV.
 * @retval -ENOMEM The plaintext does not fit.
 * @retval -EIO    The engine fails.
 */
int security_key_pin_protocol_decrypt(const struct security_key_pin_protocol_secret *secret,
				      const uint8_t *ciphertext, size_t size, uint8_t *plaintext,
				      size_t plaintext_size, size_t *plaintext_length)
{
	static const uint8_t zero_iv[SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE] = {0};
	const size_t iv_size = security_key_pin_protocol_iv_size(secret->protocol);
	const uint8_t *const iv = (iv_size == 0U) ? zero_iv : ciphertext;
	int result;

	if (!security_key_pin_protocol_is_supported(secret->protocol) || (size <= iv_size) ||
	    (((size - iv_size) % SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE) != 0U)) {
		return -EINVAL;
	}
	if (plaintext_size < (size - iv_size)) {
		return -ENOMEM;
	}

	result = security_key_pin_protocol_cipher(secret->aes_key, false, iv, &ciphertext[iv_size],
						  size - iv_size, plaintext);
	if (result == 0) {
		*plaintext_length = size - iv_size;
	}

	return result;
}

/**
 * @brief Compute the tag of a message: HMAC-SHA-256, truncated to 16 bytes with protocol one.
 *
 * @param protocol Protocol: SECURITY_KEY_PIN_PROTOCOL_ONE or SECURITY_KEY_PIN_PROTOCOL_TWO.
 * @param key HMAC key, SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE bytes: of a shared secret, or a
 *            pinUvAuthToken.
 * @param message Message.
 * @param size Size of the message.
 * @param[out] tag Tag, SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE bytes of room.
 * @param[out] tag_length Length of the tag.
 *
 * @retval 0       Computed.
 * @retval -EINVAL No such protocol.
 * @retval -EIO    The engine fails.
 */
int security_key_pin_protocol_authenticate(uint32_t protocol, const uint8_t *key,
					   const uint8_t *message, size_t size, uint8_t *tag,
					   size_t *tag_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id = PSA_KEY_ID_NULL;
	size_t length = 0U;
	psa_status_t status;

	if (!security_key_pin_protocol_is_supported(protocol)) {
		return -EINVAL;
	}

	psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
	psa_set_key_bits(&attributes, 8U * SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));

	status = tessera_crypto_import_key(&attributes, key, SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE,
					   &key_id);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_mac_compute(key_id, PSA_ALG_HMAC(PSA_ALG_SHA_256), message,
						    size, tag,
						    SECURITY_KEY_PIN_PROTOCOL_DIGEST_SIZE, &length);
		(void)tessera_crypto_destroy_key(key_id);
	}
	if (status != PSA_SUCCESS) {
		return security_key_pin_protocol_error(status);
	}

	*tag_length = (protocol == SECURITY_KEY_PIN_PROTOCOL_ONE)
			      ? SECURITY_KEY_PIN_PROTOCOL_ONE_TAG_SIZE
			      : SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE;

	return 0;
}

/**
 * @brief Verify the tag of a message, in constant time.
 *
 * @param protocol Protocol: SECURITY_KEY_PIN_PROTOCOL_ONE or SECURITY_KEY_PIN_PROTOCOL_TWO.
 * @param key HMAC key, SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE bytes.
 * @param message Message.
 * @param size Size of the message.
 * @param tag Tag to verify.
 * @param tag_size Size of the tag: that of the protocol.
 *
 * @retval true  The tag is right.
 * @retval false It is not, it has the wrong size, or the engine fails.
 */
bool security_key_pin_protocol_verify(uint32_t protocol, const uint8_t *key, const uint8_t *message,
				      size_t size, const uint8_t *tag, size_t tag_size)
{
	uint8_t expected[SECURITY_KEY_PIN_PROTOCOL_DIGEST_SIZE];
	size_t length = 0U;
	uint8_t difference = 0U;

	if (security_key_pin_protocol_authenticate(protocol, key, message, size, expected,
						   &length) != 0) {
		return false;
	}
	if (tag_size != length) {
		return false;
	}

	for (size_t index = 0U; index < length; index++) {
		difference |= (uint8_t)(expected[index] ^ tag[index]);
	}

	return difference == 0U;
}
