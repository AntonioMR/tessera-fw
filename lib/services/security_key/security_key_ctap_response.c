/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the results of authenticatorMakeCredential,
 * authenticatorGetAssertion, authenticatorClientPIN and authenticatorCredentialManagement.
 *
 * See security_key_ctap_response.h.
 *
 * Reference: WebAuthn level 2, sections 6.1 (authenticator data), 6.5.1 (attested credential
 * data), 8.2 (packed attestation, self attestation); CTAP 2.1, sections 6.1.2, 6.2.2, 6.5.5 and 6.8
 * (responses); RFC 9053, section 7.1.1 (COSE key of type EC2); RFC 3279, section 2.2.3 (the DER
 * form of an ECDSA signature).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include "security_key_cbor.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_response.h"

/** DER tag of a sequence. */
#define SECURITY_KEY_CTAP_DER_SEQUENCE 0x30U

/** DER tag of an integer. */
#define SECURITY_KEY_CTAP_DER_INTEGER 0x02U

/** Key of the attestation statement format in the attestation object. */
#define SECURITY_KEY_CTAP_RESULT_FORMAT 1U

/** Key of the authenticator data in both results. */
#define SECURITY_KEY_CTAP_RESULT_AUTHENTICATOR_DATA 2U

/** Key of the attestation statement, or of the signature of an assertion. */
#define SECURITY_KEY_CTAP_RESULT_STATEMENT 3U

/** Key of the credential descriptor of an assertion. */
#define SECURITY_KEY_CTAP_RESULT_CREDENTIAL 1U

/** Key of the user of a discoverable credential in the result of an assertion. */
#define SECURITY_KEY_CTAP_RESULT_USER 4U

/** Key of numberOfCredentials in the result of an assertion. */
#define SECURITY_KEY_CTAP_RESULT_NUMBER_OF_CREDENTIALS 5U

/** Keys of the results of authenticatorCredentialManagement (CTAP 2.1, section 6.8). */
enum security_key_ctap_management_result_key {
	/** existingResidentCredentialsCount. */
	SECURITY_KEY_CTAP_MANAGEMENT_EXISTING = 0x01,
	/** maxPossibleRemainingResidentCredentialsCount. */
	SECURITY_KEY_CTAP_MANAGEMENT_REMAINING = 0x02,
	/** rp. */
	SECURITY_KEY_CTAP_MANAGEMENT_RELYING_PARTY = 0x03,
	/** rpIDHash. */
	SECURITY_KEY_CTAP_MANAGEMENT_RELYING_PARTY_ID_HASH = 0x04,
	/** totalRPs. */
	SECURITY_KEY_CTAP_MANAGEMENT_TOTAL_RELYING_PARTIES = 0x05,
	/** user. */
	SECURITY_KEY_CTAP_MANAGEMENT_USER = 0x06,
	/** credentialID. */
	SECURITY_KEY_CTAP_MANAGEMENT_CREDENTIAL_ID = 0x07,
	/** publicKey. */
	SECURITY_KEY_CTAP_MANAGEMENT_PUBLIC_KEY = 0x08,
	/** totalCredentials. */
	SECURITY_KEY_CTAP_MANAGEMENT_TOTAL_CREDENTIALS = 0x09,
	/** credProtect. */
	SECURITY_KEY_CTAP_MANAGEMENT_CRED_PROTECT = 0x0A,
};

/** Key of the COSE key of the authenticator in a ClientPIN result. */
#define SECURITY_KEY_CTAP_RESULT_KEY_AGREEMENT 1U

/** Key of the encrypted pinUvAuthToken in a ClientPIN result. */
#define SECURITY_KEY_CTAP_RESULT_PIN_TOKEN 2U

/** Key of the PIN retries left in a ClientPIN result. */
#define SECURITY_KEY_CTAP_RESULT_PIN_RETRIES 3U

/** Key of powerCycleState in a ClientPIN result. */
#define SECURITY_KEY_CTAP_RESULT_POWER_CYCLE_STATE 4U

/**
 * @brief Write a P-256 public key as a COSE key.
 *
 * {1: 2 (EC2), 3: algorithm, -1: 1 (P-256), -2: x, -3: y}, in canonical order.
 *
 * @param writer Writer.
 * @param public_key Public key: 0x04, X, Y.
 * @param algorithm COSE algorithm of the key.
 */
static void security_key_ctap_put_cose_key(struct security_key_cbor_writer *writer,
					   const uint8_t *public_key, int64_t algorithm)
{
	security_key_cbor_start_map(writer, 5U);
	security_key_cbor_put_integer(writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE);
	security_key_cbor_put_integer(writer, SECURITY_KEY_CTAP_COSE_KEY_TYPE_EC2);
	security_key_cbor_put_integer(writer, SECURITY_KEY_CTAP_COSE_ALGORITHM);
	security_key_cbor_put_integer(writer, algorithm);
	security_key_cbor_put_integer(writer, SECURITY_KEY_CTAP_COSE_CURVE);
	security_key_cbor_put_integer(writer, SECURITY_KEY_CTAP_COSE_CURVE_P256);
	security_key_cbor_put_integer(writer, SECURITY_KEY_CTAP_COSE_X);
	security_key_cbor_put_bytes(writer, &public_key[1], SECURITY_KEY_CTAP_COORDINATE_SIZE);
	security_key_cbor_put_integer(writer, SECURITY_KEY_CTAP_COSE_Y);
	security_key_cbor_put_bytes(writer, &public_key[1U + SECURITY_KEY_CTAP_COORDINATE_SIZE],
				    SECURITY_KEY_CTAP_COORDINATE_SIZE);
}

/**
 * @brief Write the public key of a credential as a COSE key of ES256.
 *
 * @param public_key Public key: 0x04, X, Y.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the COSE key.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The COSE key does not fit.
 */
static int security_key_ctap_write_cose_key(const uint8_t *public_key, uint8_t *buffer, size_t size,
					    size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_ctap_put_cose_key(&writer, public_key, SECURITY_KEY_CTAP_ALGORITHM_ES256);

	return security_key_cbor_finish(&writer, length);
}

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
	size_t extensions_size, uint8_t *buffer, size_t size, size_t *length)
{
	size_t offset = SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN;
	uint8_t all_flags = flags;

	if (credential != NULL) {
		all_flags |= SECURITY_KEY_CTAP_FLAG_ATTESTED_CREDENTIAL;
		if (credential->public_key[0] != SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED) {
			return -EINVAL;
		}
	}
	if (extensions != NULL) {
		all_flags |= SECURITY_KEY_CTAP_FLAG_EXTENSIONS;
	}
	if (size < SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN) {
		return -ENOMEM;
	}

	(void)memcpy(buffer, relying_party_id_hash, SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE);
	buffer[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE] = all_flags;
	sys_put_be32(counter, &buffer[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE + 1U]);

	if (credential != NULL) {
		size_t key_length = 0U;

		if ((size - offset) < (SECURITY_KEY_CTAP_AAGUID_SIZE + 2U + credential->id_size)) {
			return -ENOMEM;
		}
		(void)memcpy(&buffer[offset], security_key_ctap_aaguid(),
			     SECURITY_KEY_CTAP_AAGUID_SIZE);
		offset += SECURITY_KEY_CTAP_AAGUID_SIZE;
		sys_put_be16((uint16_t)credential->id_size, &buffer[offset]);
		offset += 2U;
		(void)memcpy(&buffer[offset], credential->id, credential->id_size);
		offset += credential->id_size;
		if (security_key_ctap_write_cose_key(credential->public_key, &buffer[offset],
						     size - offset, &key_length) != 0) {
			return -ENOMEM;
		}
		offset += key_length;
	}

	if (extensions != NULL) {
		if ((size - offset) < extensions_size) {
			return -ENOMEM;
		}
		(void)memcpy(&buffer[offset], extensions, extensions_size);
		offset += extensions_size;
	}

	*length = offset;

	return 0;
}

/**
 * @brief Write one integer of a DER signature: without its leading zero bytes, with one zero byte
 * before a first byte of 0x80 or more.
 *
 * @param value Integer, SECURITY_KEY_CTAP_COORDINATE_SIZE bytes, big endian.
 * @param[out] der Where the DER integer goes: at most 35 bytes.
 *
 * @return Length of the DER integer.
 */
static size_t security_key_ctap_der_integer(const uint8_t *value, uint8_t *der)
{
	size_t first = 0U;
	size_t size;
	size_t offset = 2U;

	while ((first < (SECURITY_KEY_CTAP_COORDINATE_SIZE - 1U)) && (value[first] == 0U)) {
		first++;
	}
	size = SECURITY_KEY_CTAP_COORDINATE_SIZE - first;

	der[0] = SECURITY_KEY_CTAP_DER_INTEGER;
	if ((value[first] & 0x80U) != 0U) {
		der[offset] = 0U;
		offset++;
	}
	(void)memcpy(&der[offset], &value[first], size);
	der[1] = (uint8_t)((offset - 2U) + size);

	return offset + size;
}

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
				       size_t *length)
{
	uint8_t encoded[SECURITY_KEY_CTAP_SIGNATURE_DER_SIZE_MAX];
	size_t offset = 2U;

	offset += security_key_ctap_der_integer(raw, &encoded[offset]);
	offset += security_key_ctap_der_integer(&raw[SECURITY_KEY_CTAP_COORDINATE_SIZE],
						&encoded[offset]);
	encoded[0] = SECURITY_KEY_CTAP_DER_SEQUENCE;
	encoded[1] = (uint8_t)(offset - 2U);

	if (offset > size) {
		return -ENOMEM;
	}
	(void)memcpy(der, encoded, offset);
	*length = offset;

	return 0;
}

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
						   uint8_t *buffer, size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, 3U);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_FORMAT);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "packed");
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_AUTHENTICATOR_DATA);
	security_key_cbor_put_bytes(&writer, authenticator_data, authenticator_data_size);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_STATEMENT);
	security_key_cbor_start_map(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "alg");
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_ALGORITHM_ES256);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "sig");
	security_key_cbor_put_bytes(&writer, signature, signature_size);

	return security_key_cbor_finish(&writer, length);
}

/**
 * @brief Write a credential descriptor: {"id": credential ID, "type": "public-key"}.
 *
 * @param writer Writer.
 * @param credential_id Credential ID.
 * @param credential_id_size Size of the credential ID.
 */
static void security_key_ctap_put_descriptor(struct security_key_cbor_writer *writer,
					     const uint8_t *credential_id,
					     size_t credential_id_size)
{
	security_key_cbor_start_map(writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "id");
	security_key_cbor_put_bytes(writer, credential_id, credential_id_size);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "type");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "public-key");
}

/**
 * @brief Write a user: {"id": ..., "name": ..., "displayName": ...}, the names when given.
 *
 * @param writer Writer.
 * @param user The user.
 */
static void security_key_ctap_put_user(struct security_key_cbor_writer *writer,
				       const struct security_key_ctap_user_entity *user)
{
	security_key_cbor_start_map(writer, 1U + ((user->name != NULL) ? 1U : 0U) +
						    ((user->display_name != NULL) ? 1U : 0U));
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "id");
	security_key_cbor_put_bytes(writer, user->id, user->id_size);
	if (user->name != NULL) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "name");
		security_key_cbor_put_text(writer, (const char *)user->name, user->name_size);
	}
	if (user->display_name != NULL) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(writer, "displayName");
		security_key_cbor_put_text(writer, (const char *)user->display_name,
					   user->display_name_size);
	}
}

/**
 * @brief Write the result of authenticatorGetAssertion or authenticatorGetNextAssertion, without
 * the status byte.
 *
 * {1: {"id": credential ID, "type": "public-key"}, 2: authenticator data, 3: signature, 4: user,
 * 5: numberOfCredentials}, the last two when given.
 *
 * @param assertion The assertion.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_get_assertion_result(
	const struct security_key_ctap_assertion *assertion, uint8_t *buffer, size_t size,
	size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer,
				    3U + ((assertion->user != NULL) ? 1U : 0U) +
					    ((assertion->number_of_credentials != 0U) ? 1U : 0U));
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_CREDENTIAL);
	security_key_ctap_put_descriptor(&writer, assertion->credential_id,
					 assertion->credential_id_size);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_AUTHENTICATOR_DATA);
	security_key_cbor_put_bytes(&writer, assertion->authenticator_data,
				    assertion->authenticator_data_size);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_STATEMENT);
	security_key_cbor_put_bytes(&writer, assertion->signature, assertion->signature_size);
	if (assertion->user != NULL) {
		security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_USER);
		security_key_ctap_put_user(&writer, assertion->user);
	}
	if (assertion->number_of_credentials != 0U) {
		security_key_cbor_put_unsigned(&writer,
					       SECURITY_KEY_CTAP_RESULT_NUMBER_OF_CREDENTIALS);
		security_key_cbor_put_unsigned(&writer, assertion->number_of_credentials);
	}

	return security_key_cbor_finish(&writer, length);
}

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
						 size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, 1U);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_KEY_AGREEMENT);
	security_key_ctap_put_cose_key(&writer, public_key,
				       SECURITY_KEY_CTAP_ALGORITHM_ECDH_ES_HKDF_256);

	return security_key_cbor_finish(&writer, length);
}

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
					       uint8_t *buffer, size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, 2U);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_PIN_RETRIES);
	security_key_cbor_put_unsigned(&writer, retries);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_POWER_CYCLE_STATE);
	security_key_cbor_put_bool(&writer, power_cycle_needed);

	return security_key_cbor_finish(&writer, length);
}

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
					     size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, 1U);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_RESULT_PIN_TOKEN);
	security_key_cbor_put_bytes(&writer, encrypted_token, encrypted_token_size);

	return security_key_cbor_finish(&writer, length);
}

/**
 * @brief Write the result of getCredsMetadata, without the status byte.
 *
 * {1: existingResidentCredentialsCount, 2: maxPossibleRemainingResidentCredentialsCount}.
 *
 * @param existing Discoverable credentials on the authenticator.
 * @param remaining Free records.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_credentials_metadata(size_t existing, size_t remaining, uint8_t *buffer,
						 size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, 2U);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_MANAGEMENT_EXISTING);
	security_key_cbor_put_unsigned(&writer, existing);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_MANAGEMENT_REMAINING);
	security_key_cbor_put_unsigned(&writer, remaining);

	return security_key_cbor_finish(&writer, length);
}

/**
 * @brief Write the result of enumerateRPsBegin or enumerateRPsGetNextRP, without the status byte.
 *
 * {3: {"id": rp.id}, 4: rpIDHash, 5: totalRPs}, totalRPs when given.
 *
 * @param relying_party_id rp.id as kept, truncated.
 * @param relying_party_id_size Size of rp.id.
 * @param relying_party_id_hash rpIDHash.
 * @param total totalRPs, 0 to leave it out.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_managed_relying_party(const uint8_t *relying_party_id,
						  size_t relying_party_id_size,
						  const uint8_t *relying_party_id_hash,
						  size_t total, uint8_t *buffer, size_t size,
						  size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, (total != 0U) ? 3U : 2U);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_MANAGEMENT_RELYING_PARTY);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "id");
	security_key_cbor_put_text(&writer, (const char *)relying_party_id, relying_party_id_size);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_MANAGEMENT_RELYING_PARTY_ID_HASH);
	security_key_cbor_put_bytes(&writer, relying_party_id_hash,
				    SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE);
	if (total != 0U) {
		security_key_cbor_put_unsigned(&writer,
					       SECURITY_KEY_CTAP_MANAGEMENT_TOTAL_RELYING_PARTIES);
		security_key_cbor_put_unsigned(&writer, total);
	}

	return security_key_cbor_finish(&writer, length);
}

/**
 * @brief Write the result of enumerateCredentialsBegin or enumerateCredentialsGetNextCredential,
 * without the status byte.
 *
 * {6: user, 7: {"id": credential ID, "type": "public-key"}, 8: COSE key, 9: totalCredentials,
 * 10: credProtect}, totalCredentials when given.
 *
 * @param user User of the credential.
 * @param credential_id Credential ID.
 * @param credential_id_size Size of the credential ID.
 * @param public_key Public key: 0x04, X, Y.
 * @param total totalCredentials, 0 to leave it out.
 * @param cred_protect credProtect level of the credential.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_managed_credential(const struct security_key_ctap_user_entity *user,
					       const uint8_t *credential_id,
					       size_t credential_id_size, const uint8_t *public_key,
					       size_t total, uint32_t cred_protect, uint8_t *buffer,
					       size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, (total != 0U) ? 5U : 4U);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_MANAGEMENT_USER);
	security_key_ctap_put_user(&writer, user);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_MANAGEMENT_CREDENTIAL_ID);
	security_key_ctap_put_descriptor(&writer, credential_id, credential_id_size);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_MANAGEMENT_PUBLIC_KEY);
	security_key_ctap_put_cose_key(&writer, public_key, SECURITY_KEY_CTAP_ALGORITHM_ES256);
	if (total != 0U) {
		security_key_cbor_put_unsigned(&writer,
					       SECURITY_KEY_CTAP_MANAGEMENT_TOTAL_CREDENTIALS);
		security_key_cbor_put_unsigned(&writer, total);
	}
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_MANAGEMENT_CRED_PROTECT);
	security_key_cbor_put_unsigned(&writer, cred_protect);

	return security_key_cbor_finish(&writer, length);
}

/**
 * @brief Write the extension outputs of authenticatorMakeCredential, the extensions of the
 * authenticator data.
 *
 * {"credProtect": level, "hmac-secret": true}, each when asked for.
 *
 * @param cred_protect credProtect level asked for, 0 to leave it out.
 * @param hmac_secret hmac-secret was asked for.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the map: 0 when no output is asked for.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The map does not fit.
 */
int security_key_ctap_write_make_credential_extensions(uint32_t cred_protect, bool hmac_secret,
						       uint8_t *buffer, size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	if ((cred_protect == 0U) && !hmac_secret) {
		*length = 0U;
		return 0;
	}

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer,
				    ((cred_protect != 0U) ? 1U : 0U) + (hmac_secret ? 1U : 0U));
	if (cred_protect != 0U) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "credProtect");
		security_key_cbor_put_unsigned(&writer, cred_protect);
	}
	if (hmac_secret) {
		SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "hmac-secret");
		security_key_cbor_put_bool(&writer, true);
	}

	return security_key_cbor_finish(&writer, length);
}

/**
 * @brief Write the extension outputs of an assertion: {"hmac-secret": encrypted outputs}.
 *
 * @param hmac_secret Encrypted outputs of hmac-secret.
 * @param hmac_secret_size Size of the encrypted outputs.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the map.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The map does not fit.
 */
int security_key_ctap_write_get_assertion_extensions(const uint8_t *hmac_secret,
						     size_t hmac_secret_size, uint8_t *buffer,
						     size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "hmac-secret");
	security_key_cbor_put_bytes(&writer, hmac_secret, hmac_secret_size);

	return security_key_cbor_finish(&writer, length);
}
