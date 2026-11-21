/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto_interface
 * @brief Crypto service: multi-part operations of the cryptographic interface.
 *
 * See <tessera/crypto_interface.h>.
 *
 * Each function passes its operation to the matching psa_ function, in the context of the caller.
 * A setup with a key of the secure element is refused: the secure element takes each operation in
 * one command. Such a refused setup leaves the operation inactive.
 */

#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

#include "crypto_interface_internal.h"

/**
 * @brief Start a multi-part hash. As psa_hash_setup().
 *
 * @param operation Inactive operation.
 * @param alg Hash algorithm.
 *
 * @return As psa_hash_setup().
 */
psa_status_t tessera_crypto_hash_setup(tessera_crypto_hash_operation_t *operation,
				       psa_algorithm_t alg)
{
	return psa_hash_setup(&operation->psa, alg);
}

/**
 * @brief Add a piece of the message. As psa_hash_update().
 *
 * @param operation Active operation.
 * @param input Piece of the message.
 * @param input_length Length of the piece.
 *
 * @return As psa_hash_update().
 */
psa_status_t tessera_crypto_hash_update(tessera_crypto_hash_operation_t *operation,
					const uint8_t *input, size_t input_length)
{
	return psa_hash_update(&operation->psa, input, input_length);
}

/**
 * @brief Finish the hash and return it. As psa_hash_finish().
 *
 * @param operation Active operation.
 * @param[out] hash Hash.
 * @param hash_size Size of the buffer.
 * @param[out] hash_length Length of the hash.
 *
 * @return As psa_hash_finish().
 */
psa_status_t tessera_crypto_hash_finish(tessera_crypto_hash_operation_t *operation, uint8_t *hash,
					size_t hash_size, size_t *hash_length)
{
	return psa_hash_finish(&operation->psa, hash, hash_size, hash_length);
}

/**
 * @brief Finish the hash and compare it with an expected one. As psa_hash_verify().
 *
 * @param operation Active operation.
 * @param hash Expected hash.
 * @param hash_length Length of the expected hash.
 *
 * @return As psa_hash_verify(): PSA_ERROR_INVALID_SIGNATURE for another hash.
 */
psa_status_t tessera_crypto_hash_verify(tessera_crypto_hash_operation_t *operation,
					const uint8_t *hash, size_t hash_length)
{
	return psa_hash_verify(&operation->psa, hash, hash_length);
}

/**
 * @brief Abort a hash. As psa_hash_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_hash_abort().
 */
psa_status_t tessera_crypto_hash_abort(tessera_crypto_hash_operation_t *operation)
{
	return psa_hash_abort(&operation->psa);
}

/**
 * @brief Copy a hash in progress. As psa_hash_clone().
 *
 * @param source_operation Active operation.
 * @param target_operation Inactive operation, the copy.
 *
 * @return As psa_hash_clone().
 */
psa_status_t tessera_crypto_hash_clone(const tessera_crypto_hash_operation_t *source_operation,
				       tessera_crypto_hash_operation_t *target_operation)
{
	return psa_hash_clone(&source_operation->psa, &target_operation->psa);
}

/**
 * @brief Start a multi-part encryption with a local key. As psa_cipher_encrypt_setup().
 *
 * @param operation Inactive operation.
 * @param key Identifier of the key.
 * @param alg Cipher algorithm.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise as psa_cipher_encrypt_setup().
 */
psa_status_t tessera_crypto_cipher_encrypt_setup(tessera_crypto_cipher_operation_t *operation,
						 psa_key_id_t key, psa_algorithm_t alg)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_cipher_encrypt_setup(&operation->psa, key, alg);
}

/**
 * @brief Start a multi-part decryption with a local key. As psa_cipher_decrypt_setup().
 *
 * @param operation Inactive operation.
 * @param key Identifier of the key.
 * @param alg Cipher algorithm.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise as psa_cipher_decrypt_setup().
 */
psa_status_t tessera_crypto_cipher_decrypt_setup(tessera_crypto_cipher_operation_t *operation,
						 psa_key_id_t key, psa_algorithm_t alg)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_cipher_decrypt_setup(&operation->psa, key, alg);
}

/**
 * @brief Generate a random initial value. As psa_cipher_generate_iv().
 *
 * @param operation Active encryption.
 * @param[out] iv Initial value.
 * @param iv_size Size of the buffer.
 * @param[out] iv_length Length of the initial value.
 *
 * @return As psa_cipher_generate_iv().
 */
psa_status_t tessera_crypto_cipher_generate_iv(tessera_crypto_cipher_operation_t *operation,
					       uint8_t *iv, size_t iv_size, size_t *iv_length)
{
	return psa_cipher_generate_iv(&operation->psa, iv, iv_size, iv_length);
}

/**
 * @brief Set the initial value. As psa_cipher_set_iv().
 *
 * @param operation Active operation.
 * @param iv Initial value.
 * @param iv_length Length of the initial value.
 *
 * @return As psa_cipher_set_iv().
 */
psa_status_t tessera_crypto_cipher_set_iv(tessera_crypto_cipher_operation_t *operation,
					  const uint8_t *iv, size_t iv_length)
{
	return psa_cipher_set_iv(&operation->psa, iv, iv_length);
}

/**
 * @brief Encrypt or decrypt a piece of the message. As psa_cipher_update().
 *
 * @param operation Active operation.
 * @param input Piece of the message.
 * @param input_length Length of the piece.
 * @param[out] output Output.
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the output.
 *
 * @return As psa_cipher_update().
 */
psa_status_t tessera_crypto_cipher_update(tessera_crypto_cipher_operation_t *operation,
					  const uint8_t *input, size_t input_length,
					  uint8_t *output, size_t output_size,
					  size_t *output_length)
{
	return psa_cipher_update(&operation->psa, input, input_length, output, output_size,
				 output_length);
}

/**
 * @brief Finish the encryption or decryption. As psa_cipher_finish().
 *
 * @param operation Active operation.
 * @param[out] output Last output.
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the output.
 *
 * @return As psa_cipher_finish().
 */
psa_status_t tessera_crypto_cipher_finish(tessera_crypto_cipher_operation_t *operation,
					  uint8_t *output, size_t output_size,
					  size_t *output_length)
{
	return psa_cipher_finish(&operation->psa, output, output_size, output_length);
}

/**
 * @brief Abort a cipher operation. As psa_cipher_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_cipher_abort().
 */
psa_status_t tessera_crypto_cipher_abort(tessera_crypto_cipher_operation_t *operation)
{
	return psa_cipher_abort(&operation->psa);
}

/**
 * @brief Start a multi-part authenticated encryption with a local key. As
 * psa_aead_encrypt_setup().
 *
 * @param operation Inactive operation.
 * @param key Identifier of the key.
 * @param alg AEAD algorithm.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise as psa_aead_encrypt_setup().
 */
psa_status_t tessera_crypto_aead_encrypt_setup(tessera_crypto_aead_operation_t *operation,
					       psa_key_id_t key, psa_algorithm_t alg)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_aead_encrypt_setup(&operation->psa, key, alg);
}

/**
 * @brief Start a multi-part authenticated decryption with a local key. As
 * psa_aead_decrypt_setup().
 *
 * @param operation Inactive operation.
 * @param key Identifier of the key.
 * @param alg AEAD algorithm.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise as psa_aead_decrypt_setup().
 */
psa_status_t tessera_crypto_aead_decrypt_setup(tessera_crypto_aead_operation_t *operation,
					       psa_key_id_t key, psa_algorithm_t alg)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_aead_decrypt_setup(&operation->psa, key, alg);
}

/**
 * @brief Declare the lengths of the additional data and of the message, which CCM needs before
 * any data. As psa_aead_set_lengths().
 *
 * @param operation Active operation.
 * @param additional_data_length Length of the additional data.
 * @param plaintext_length Length of the plaintext.
 *
 * @return As psa_aead_set_lengths().
 */
psa_status_t tessera_crypto_aead_set_lengths(tessera_crypto_aead_operation_t *operation,
					     size_t additional_data_length, size_t plaintext_length)
{
	return psa_aead_set_lengths(&operation->psa, additional_data_length, plaintext_length);
}

/**
 * @brief Generate a random nonce. As psa_aead_generate_nonce().
 *
 * @param operation Active encryption.
 * @param[out] nonce Nonce.
 * @param nonce_size Size of the buffer.
 * @param[out] nonce_length Length of the nonce.
 *
 * @return As psa_aead_generate_nonce().
 */
psa_status_t tessera_crypto_aead_generate_nonce(tessera_crypto_aead_operation_t *operation,
						uint8_t *nonce, size_t nonce_size,
						size_t *nonce_length)
{
	return psa_aead_generate_nonce(&operation->psa, nonce, nonce_size, nonce_length);
}

/**
 * @brief Set the nonce. As psa_aead_set_nonce().
 *
 * @param operation Active operation.
 * @param nonce Nonce.
 * @param nonce_length Length of the nonce.
 *
 * @return As psa_aead_set_nonce().
 */
psa_status_t tessera_crypto_aead_set_nonce(tessera_crypto_aead_operation_t *operation,
					   const uint8_t *nonce, size_t nonce_length)
{
	return psa_aead_set_nonce(&operation->psa, nonce, nonce_length);
}

/**
 * @brief Add a piece of the additional data. As psa_aead_update_ad().
 *
 * @param operation Active operation.
 * @param input Piece of the additional data.
 * @param input_length Length of the piece.
 *
 * @return As psa_aead_update_ad().
 */
psa_status_t tessera_crypto_aead_update_ad(tessera_crypto_aead_operation_t *operation,
					   const uint8_t *input, size_t input_length)
{
	return psa_aead_update_ad(&operation->psa, input, input_length);
}

/**
 * @brief Encrypt or decrypt a piece of the message. As psa_aead_update().
 *
 * @param operation Active operation.
 * @param input Piece of the message.
 * @param input_length Length of the piece.
 * @param[out] output Output. In a decryption, unverified until tessera_crypto_aead_verify().
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the output.
 *
 * @return As psa_aead_update().
 */
psa_status_t tessera_crypto_aead_update(tessera_crypto_aead_operation_t *operation,
					const uint8_t *input, size_t input_length, uint8_t *output,
					size_t output_size, size_t *output_length)
{
	return psa_aead_update(&operation->psa, input, input_length, output, output_size,
			       output_length);
}

/**
 * @brief Finish an authenticated encryption: last ciphertext and the tag. As psa_aead_finish().
 *
 * @param operation Active encryption.
 * @param[out] ciphertext Last ciphertext.
 * @param ciphertext_size Size of the buffer.
 * @param[out] ciphertext_length Length of the last ciphertext.
 * @param[out] tag Tag.
 * @param tag_size Size of the buffer.
 * @param[out] tag_length Length of the tag.
 *
 * @return As psa_aead_finish().
 */
psa_status_t tessera_crypto_aead_finish(tessera_crypto_aead_operation_t *operation,
					uint8_t *ciphertext, size_t ciphertext_size,
					size_t *ciphertext_length, uint8_t *tag, size_t tag_size,
					size_t *tag_length)
{
	return psa_aead_finish(&operation->psa, ciphertext, ciphertext_size, ciphertext_length, tag,
			       tag_size, tag_length);
}

/**
 * @brief Finish an authenticated decryption: last plaintext and the check of the tag. As
 * psa_aead_verify().
 *
 * @param operation Active decryption.
 * @param[out] plaintext Last plaintext.
 * @param plaintext_size Size of the buffer.
 * @param[out] plaintext_length Length of the last plaintext.
 * @param tag Tag.
 * @param tag_length Length of the tag.
 *
 * @return As psa_aead_verify(): PSA_ERROR_INVALID_SIGNATURE for a wrong tag, and then none of the
 *         plaintext of the operation is authentic.
 */
psa_status_t tessera_crypto_aead_verify(tessera_crypto_aead_operation_t *operation,
					uint8_t *plaintext, size_t plaintext_size,
					size_t *plaintext_length, const uint8_t *tag,
					size_t tag_length)
{
	return psa_aead_verify(&operation->psa, plaintext, plaintext_size, plaintext_length, tag,
			       tag_length);
}

/**
 * @brief Abort an AEAD operation. As psa_aead_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_aead_abort().
 */
psa_status_t tessera_crypto_aead_abort(tessera_crypto_aead_operation_t *operation)
{
	return psa_aead_abort(&operation->psa);
}

/**
 * @brief Start a multi-part MAC computation with a local key. As psa_mac_sign_setup().
 *
 * @param operation Inactive operation.
 * @param key Identifier of the key.
 * @param alg MAC algorithm.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise as psa_mac_sign_setup().
 */
psa_status_t tessera_crypto_mac_sign_setup(tessera_crypto_mac_operation_t *operation,
					   psa_key_id_t key, psa_algorithm_t alg)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_mac_sign_setup(&operation->psa, key, alg);
}

/**
 * @brief Start a multi-part MAC verification with a local key. As psa_mac_verify_setup().
 *
 * @param operation Inactive operation.
 * @param key Identifier of the key.
 * @param alg MAC algorithm.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED A key of the secure element.
 * @return Otherwise as psa_mac_verify_setup().
 */
psa_status_t tessera_crypto_mac_verify_setup(tessera_crypto_mac_operation_t *operation,
					     psa_key_id_t key, psa_algorithm_t alg)
{
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_mac_verify_setup(&operation->psa, key, alg);
}

/**
 * @brief Add a piece of the message. As psa_mac_update().
 *
 * @param operation Active operation.
 * @param input Piece of the message.
 * @param input_length Length of the piece.
 *
 * @return As psa_mac_update().
 */
psa_status_t tessera_crypto_mac_update(tessera_crypto_mac_operation_t *operation,
				       const uint8_t *input, size_t input_length)
{
	return psa_mac_update(&operation->psa, input, input_length);
}

/**
 * @brief Finish the MAC computation and return the MAC. As psa_mac_sign_finish().
 *
 * @param operation Active computation.
 * @param[out] mac MAC.
 * @param mac_size Size of the buffer.
 * @param[out] mac_length Length of the MAC.
 *
 * @return As psa_mac_sign_finish().
 */
psa_status_t tessera_crypto_mac_sign_finish(tessera_crypto_mac_operation_t *operation, uint8_t *mac,
					    size_t mac_size, size_t *mac_length)
{
	return psa_mac_sign_finish(&operation->psa, mac, mac_size, mac_length);
}

/**
 * @brief Finish the MAC verification. As psa_mac_verify_finish().
 *
 * @param operation Active verification.
 * @param mac Expected MAC.
 * @param mac_length Length of the MAC.
 *
 * @return As psa_mac_verify_finish(): PSA_ERROR_INVALID_SIGNATURE for a wrong MAC.
 */
psa_status_t tessera_crypto_mac_verify_finish(tessera_crypto_mac_operation_t *operation,
					      const uint8_t *mac, size_t mac_length)
{
	return psa_mac_verify_finish(&operation->psa, mac, mac_length);
}

/**
 * @brief Abort a MAC operation. As psa_mac_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_mac_abort().
 */
psa_status_t tessera_crypto_mac_abort(tessera_crypto_mac_operation_t *operation)
{
	return psa_mac_abort(&operation->psa);
}
