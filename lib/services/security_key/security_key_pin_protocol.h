/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the PIN/UV auth protocols one and two.
 *
 * The platform and the authenticator share a secret through ECDH on P-256: the authenticator keeps
 * a key agreement key, whose public key the platform reads, and the platform sends its own public
 * key with each request (CTAP 2.1, section 6.5).
 *
 * | Protocol | Keys from Z, the x coordinate of the ECDH result      | Encryption       | Tag  |
 * |----------|-------------------------------------------------------|------------------|------|
 * | One      | SHA-256(Z), for both the AES and the HMAC key         | AES-256-CBC, IV  | 16 B |
 * |          |                                                       | of zeros         |      |
 * | Two      | HKDF-SHA-256 of Z with a salt of 32 zero bytes: the   | AES-256-CBC, a   | 32 B |
 * |          | HMAC key ("CTAP2 HMAC key"), the AES key ("CTAP2 AES  | random IV before |      |
 * |          | key")                                                 | the ciphertext   |      |
 *
 * The tag is HMAC-SHA-256 of a message, truncated to the first 16 bytes with protocol one. The same
 * function authenticates with the shared secret and with a pinUvAuthToken.
 *
 * The cryptography goes through the crypto service, on the PSA engine. Errors: -EINVAL for a wrong
 * argument (no such protocol, a length that is not whole blocks, a public key that is not on the
 * curve), -ENOMEM for an output that does not fit, -EIO for a failure of the engine.
 */

#ifndef TESSERA_SECURITY_KEY_PIN_PROTOCOL_H_
#define TESSERA_SECURITY_KEY_PIN_PROTOCOL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#include "security_key_ctap_codes.h"
#include "security_key_ctap_response.h"

/** PIN/UV auth protocol one: pinUvAuthProtocol 1 of CTAP 2.1. */
#define SECURITY_KEY_PIN_PROTOCOL_ONE SECURITY_KEY_CTAP_PIN_PROTOCOL_ONE

/** PIN/UV auth protocol two: pinUvAuthProtocol 2 of CTAP 2.1. */
#define SECURITY_KEY_PIN_PROTOCOL_TWO SECURITY_KEY_CTAP_PIN_PROTOCOL_TWO

/** Size of an AES and of an HMAC key of a shared secret. */
#define SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE 32U

/** Size of an AES block and of the IV of protocol two. */
#define SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE 16U

/** Size of the tag of protocol one. */
#define SECURITY_KEY_PIN_PROTOCOL_ONE_TAG_SIZE 16U

/** Size of the tag of protocol two. */
#define SECURITY_KEY_PIN_PROTOCOL_TWO_TAG_SIZE 32U

/** Size of Z, the x coordinate of the ECDH result on P-256. */
#define SECURITY_KEY_PIN_PROTOCOL_SHARED_POINT_SIZE 32U

/** The key agreement key of the authenticator. */
struct security_key_pin_protocol_key_agreement {
	/** P-256 key pair for ECDH, a volatile local key; PSA_KEY_ID_NULL before the first. */
	psa_key_id_t key;
};

/** A secret shared with the platform. */
struct security_key_pin_protocol_secret {
	/** Protocol: SECURITY_KEY_PIN_PROTOCOL_ONE or SECURITY_KEY_PIN_PROTOCOL_TWO. */
	uint32_t protocol;
	/** HMAC key. */
	uint8_t hmac_key[SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE];
	/** AES-256 key. */
	uint8_t aes_key[SECURITY_KEY_PIN_PROTOCOL_KEY_SIZE];
};

/**
 * @brief Tell whether a protocol is supported.
 *
 * @param protocol Protocol number.
 *
 * @retval true  SECURITY_KEY_PIN_PROTOCOL_ONE or SECURITY_KEY_PIN_PROTOCOL_TWO.
 * @retval false Another one.
 */
bool security_key_pin_protocol_is_supported(uint32_t protocol);

/**
 * @brief Make a new key agreement key, after destroying the previous one.
 *
 * @param key_agreement Key agreement key.
 *
 * @retval 0    Made.
 * @retval -EIO The engine fails.
 */
int security_key_pin_protocol_regenerate(
	struct security_key_pin_protocol_key_agreement *key_agreement);

/**
 * @brief Destroy the key agreement key.
 *
 * @param key_agreement Key agreement key, made or not.
 */
void security_key_pin_protocol_destroy(
	struct security_key_pin_protocol_key_agreement *key_agreement);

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
	struct security_key_pin_protocol_key_agreement *key_agreement, uint8_t *public_key);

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
				     struct security_key_pin_protocol_secret *secret);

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
	const uint8_t *platform_key, struct security_key_pin_protocol_secret *secret);

/**
 * @brief Erase a shared secret.
 *
 * @param secret Shared secret.
 */
void security_key_pin_protocol_erase(struct security_key_pin_protocol_secret *secret);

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
				      size_t ciphertext_size, size_t *ciphertext_length);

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
				      size_t plaintext_size, size_t *plaintext_length);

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
					   size_t *tag_length);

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
				      size_t size, const uint8_t *tag, size_t tag_size);

#endif /* TESSERA_SECURITY_KEY_PIN_PROTOCOL_H_ */
