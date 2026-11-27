/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the results of authenticatorMakeCredential,
 * authenticatorGetAssertion and authenticatorClientPIN.
 *
 * Pure code: it writes the authenticator data, the public key of a credential as a COSE key, an
 * ECDSA signature in the DER form of WebAuthn, and the CBOR results of the commands, from values
 * computed elsewhere. The results are canonical CBOR (security_key_cbor.h).
 *
 * Authenticator data (WebAuthn level 2, section 6.1):
 *
 * | Bytes    | Content                                                                    |
 * |----------|----------------------------------------------------------------------------|
 * | 32       | rpIdHash: SHA-256 of the relying party identifier                          |
 * | 1        | Flags: UP (bit 0), UV (bit 2), AT (bit 6), ED (bit 7)                       |
 * | 4        | Signature counter, big endian                                              |
 * | variable | With AT: AAGUID (16), credential ID length (2, big endian), credential ID, |
 * |          | credential public key (COSE key)                                           |
 * | variable | With ED: the extension outputs, a CBOR map                                 |
 */

#ifndef TESSERA_SECURITY_KEY_CTAP_RESPONSE_H_
#define TESSERA_SECURITY_KEY_CTAP_RESPONSE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_ctap_codes.h"

/** Size of rpIdHash. */
#define SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE 32U

/** Size of the authenticator data without attested credential data nor extensions. */
#define SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN 37U

/** Flag of the authenticator data: the user was present. */
#define SECURITY_KEY_CTAP_FLAG_USER_PRESENT 0x01U

/** Flag of the authenticator data: the user was verified. */
#define SECURITY_KEY_CTAP_FLAG_USER_VERIFIED 0x04U

/** Flag of the authenticator data: attested credential data follows. */
#define SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL 0x40U

/** Flag of the authenticator data: extension outputs follow. */
#define SECURITY_KEY_CTAP_FLAG_EXTENSIONS 0x80U

/** Size of a raw P-256 ECDSA signature: r then s (the PSA format). */
#define SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE (2U * SECURITY_KEY_CTAP_COORDINATE_SIZE)

/** Longest DER signature of P-256: a sequence of two integers of up to 33 bytes. */
#define SECURITY_KEY_CTAP_SIGNATURE_DER_SIZE_MAX 72U

/** The attested credential data of a new credential. */
struct security_key_ctap_attested_credential {
	/** Credential ID. */
	const uint8_t *id;
	/** Size of the credential ID. */
	size_t id_size;
	/** Public key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE bytes: 0x04, X, Y. */
	const uint8_t *public_key;
};

/**
 * @brief Write the authenticator data.
 *
 * The flags AT and ED are set by this function from the credential and the extension outputs.
 *
 * @param relying_party_id_hash rpIdHash, SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE bytes.
 * @param flags SECURITY_KEY_CTAP_FLAG_USER_PRESENT and SECURITY_KEY_CTAP_FLAG_USER_VERIFIED.
 * @param counter Signature counter.
 * @param credential Attested credential data, or NULL.
 * @param extensions Extension outputs, an encoded CBOR map, or NULL.
 * @param extensions_size Size of the extension outputs.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the authenticator data.
 *
 * @retval 0       Success.
 * @retval -EINVAL A public key that is not uncompressed.
 * @retval -ENOMEM The authenticator data does not fit.
 */
int security_key_ctap_write_authenticator_data(
	const uint8_t *relying_party_id_hash, uint8_t flags, uint32_t counter,
	const struct security_key_ctap_attested_credential *credential, const uint8_t *extensions,
	size_t extensions_size, uint8_t *buffer, size_t size, size_t *length);

/**
 * @brief Convert a raw ECDSA signature to the DER form of WebAuthn.
 *
 * ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (RFC 3279, section 2.2.3): each integer
 * without its leading zero bytes, with one zero byte before a first byte of 0x80 or more.
 *
 * @param raw Raw signature, SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE bytes: r then s.
 * @param[out] der DER signature, at most SECURITY_KEY_CTAP_SIGNATURE_DER_SIZE_MAX bytes.
 * @param size Size of the DER buffer.
 * @param[out] length Length of the DER signature.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The DER signature does not fit.
 */
int security_key_ctap_signature_to_der(const uint8_t *raw, uint8_t *der, size_t size,
				       size_t *length);

/**
 * @brief Write the result of authenticatorMakeCredential, without the status byte: the
 * attestation object with the packed self attestation.
 *
 * {1: "packed", 2: authenticator data, 3: {"alg": ES256, "sig": signature}}.
 *
 * @param authenticator_data Authenticator data.
 * @param authenticator_data_size Size of the authenticator data.
 * @param signature DER signature of the authenticator data and the client data hash.
 * @param signature_size Size of the signature.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_make_credential_result(const uint8_t *authenticator_data,
						   size_t authenticator_data_size,
						   const uint8_t *signature, size_t signature_size,
						   uint8_t *buffer, size_t size, size_t *length);

/**
 * @brief Write the result of authenticatorGetAssertion, without the status byte.
 *
 * {1: {"id": credential ID, "type": "public-key"}, 2: authenticator data, 3: signature}.
 *
 * @param credential_id Credential ID.
 * @param credential_id_size Size of the credential ID.
 * @param authenticator_data Authenticator data.
 * @param authenticator_data_size Size of the authenticator data.
 * @param signature DER signature of the authenticator data and the client data hash.
 * @param signature_size Size of the signature.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_get_assertion_result(const uint8_t *credential_id,
						 size_t credential_id_size,
						 const uint8_t *authenticator_data,
						 size_t authenticator_data_size,
						 const uint8_t *signature, size_t signature_size,
						 uint8_t *buffer, size_t size, size_t *length);

/**
 * @brief Write the result of the ClientPIN subcommand getKeyAgreement, without the status byte.
 *
 * {1: the COSE key of the authenticator, of algorithm ECDH-ES+HKDF-256}.
 *
 * @param public_key Public key of the key agreement, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE bytes:
 *        0x04, X, Y.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_key_agreement_result(const uint8_t *public_key, uint8_t *buffer,
						 size_t size, size_t *length);

/**
 * @brief Write the result of the ClientPIN subcommand getPINRetries, without the status byte.
 *
 * {3: retries, 4: powerCycleState}.
 *
 * @param retries PIN retries left.
 * @param power_cycle_needed No PIN is checked before the authenticator is power-cycled.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_pin_retries_result(uint8_t retries, bool power_cycle_needed,
					       uint8_t *buffer, size_t size, size_t *length);

/**
 * @brief Write the result of the ClientPIN subcommands that give a pinUvAuthToken, without the
 * status byte.
 *
 * {2: the token, encrypted with the shared secret}.
 *
 * @param encrypted_token Encrypted token.
 * @param encrypted_token_size Size of the encrypted token.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_pin_token_result(const uint8_t *encrypted_token,
					     size_t encrypted_token_size, uint8_t *buffer,
					     size_t size, size_t *length);

#endif /* TESSERA_SECURITY_KEY_CTAP_RESPONSE_H_ */
