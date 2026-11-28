/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the credentials, their keys and their IDs.
 *
 * See security_key_credential.h. Every cryptographic operation goes through the interface of the
 * crypto service (rule P10): the derivation of the seed runs in the secure element, the others on
 * the PSA engine of the build, in the context of the caller (the module queue).
 *
 * Reference: RFC 5869 (HKDF), RFC 2104 (HMAC), FIPS 186-5 (ECDSA).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>

#include "security_key_credential.h"
#include "security_key_crypto_error.h"
#include "security_key_ctap_response.h"

/** Information of the mixing of the two random sources into the master secret. */
static const uint8_t security_key_credential_secret_information[] = "Tessera FIDO2 master secret";

/** Information of the seed of a relying party, followed by rpIdHash. */
static const uint8_t security_key_credential_seed_information[] = "Tessera FIDO2 relying party";

/** Information of the key of a credential. */
static const uint8_t security_key_credential_key_information[] = "Tessera FIDO2 credential key";

/** Information of CredRandomWithUV of hmac-secret. */
static const uint8_t security_key_credential_hmac_secret_uv_information[] =
	"Tessera FIDO2 hmac-secret with UV";

/** Information of CredRandomWithoutUV of hmac-secret. */
static const uint8_t security_key_credential_hmac_secret_information[] =
	"Tessera FIDO2 hmac-secret without UV";

/** Information of the MAC key of the credential IDs. */
static const uint8_t security_key_credential_mac_information[] = "Tessera FIDO2 credential id";

/** Size of a text above without its terminating NUL. */
#define SECURITY_KEY_CREDENTIAL_TEXT_SIZE(text) (sizeof(text) - 1U)

/** Size of a SHA-256 digest. */
#define SECURITY_KEY_CREDENTIAL_DIGEST_SIZE 32U

BUILD_ASSERT(SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE == SECURITY_KEY_CREDENTIAL_DIGEST_SIZE,
	     "rpIdHash is a SHA-256 digest");
BUILD_ASSERT(SECURITY_KEY_CREDENTIAL_TEXT_SIZE(security_key_credential_seed_information) +
			     SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE <=
		     TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX,
	     "The information of the seed fits in a derivation of the secure element");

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
static void security_key_credential_erase(void *buffer, size_t size)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0U; index < size; index++) {
		byte[index] = 0U;
	}
}

/**
 * @brief Derive bytes with HKDF-SHA-256 on the PSA engine, from key material given as bytes.
 *
 * @param key_material Input key material: the secret of HKDF.
 * @param key_material_size Size of the input key material.
 * @param salt Salt. May be NULL if salt_size is 0.
 * @param salt_size Size of the salt.
 * @param information Information.
 * @param information_size Size of the information.
 * @param[out] output Derived bytes.
 * @param output_size Number of bytes.
 *
 * @return 0, or an error of security_key_crypto_error().
 */
static int security_key_credential_derive_bytes(const uint8_t *key_material,
						size_t key_material_size, const uint8_t *salt,
						size_t salt_size, const uint8_t *information,
						size_t information_size, uint8_t *output,
						size_t output_size)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	psa_status_t status;

	status = tessera_crypto_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256));
	if ((status == PSA_SUCCESS) && (salt_size != 0U)) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_size);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(&operation,
								   PSA_KEY_DERIVATION_INPUT_SECRET,
								   key_material, key_material_size);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_INFO, information, information_size);
	}
	if (status == PSA_SUCCESS) {
		status =
			tessera_crypto_key_derivation_output_bytes(&operation, output, output_size);
	}
	(void)tessera_crypto_key_derivation_abort(&operation);

	return security_key_crypto_error(status);
}

/**
 * @brief Make the master secret if the secure element has none.
 *
 * The secret mixes 32 bytes of the generator of the secure element and 32 bytes of the generator
 * of the PSA engine with HKDF-SHA-256: it does not depend on either generator alone.
 *
 * @retval 0        The slot holds the master secret.
 * @retval -EPERM   The unit cannot hold credentials.
 * @retval -EBADMSG The slot holds another key.
 * @retval -EIO     The secure element or the PSA engine fails.
 */
static int security_key_credential_ensure_secret(void)
{
	const psa_key_id_t slot =
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(SECURITY_KEY_CREDENTIAL_SECRET_SLOT);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t random_bytes[2U * SECURITY_KEY_CREDENTIAL_SECRET_SIZE];
	uint8_t master_secret[SECURITY_KEY_CREDENTIAL_SECRET_SIZE];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	psa_status_t status;
	int result;

	status = tessera_crypto_get_key_attributes(slot, &attributes);
	if (status == PSA_SUCCESS) {
		return ((psa_get_key_type(&attributes) == PSA_KEY_TYPE_DERIVE) &&
			(psa_get_key_algorithm(&attributes) == PSA_ALG_HKDF(PSA_ALG_SHA_256)))
			       ? 0
			       : -EBADMSG;
	}
	if (status != PSA_ERROR_INVALID_HANDLE) {
		return security_key_crypto_error(status);
	}

	status = tessera_crypto_generate_secure_element_random(random_bytes,
							       SECURITY_KEY_CREDENTIAL_SECRET_SIZE);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_generate_random(
			&random_bytes[SECURITY_KEY_CREDENTIAL_SECRET_SIZE],
			SECURITY_KEY_CREDENTIAL_SECRET_SIZE);
	}
	result = security_key_crypto_error(status);
	if (result == 0) {
		result = security_key_credential_derive_bytes(
			random_bytes, sizeof(random_bytes), NULL, 0U,
			security_key_credential_secret_information,
			SECURITY_KEY_CREDENTIAL_TEXT_SIZE(
				security_key_credential_secret_information),
			master_secret, sizeof(master_secret));
	}
	security_key_credential_erase(random_bytes, sizeof(random_bytes));

	if (result == 0) {
		attributes = psa_key_attributes_init();
		psa_set_key_id(&attributes, slot);
		psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
		psa_set_key_type(&attributes, PSA_KEY_TYPE_DERIVE);
		psa_set_key_bits(&attributes, 8U * SECURITY_KEY_CREDENTIAL_SECRET_SIZE);
		psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
		psa_set_key_algorithm(&attributes, PSA_ALG_HKDF(PSA_ALG_SHA_256));
		result = security_key_crypto_error(tessera_crypto_import_key(
			&attributes, master_secret, sizeof(master_secret), &key));
	}
	security_key_credential_erase(master_secret, sizeof(master_secret));

	return result;
}

/**
 * @brief Derive the seed of a relying party in the secure element.
 *
 * @param relying_party Relying party, its rpIdHash set.
 *
 * @return 0, or an error of security_key_crypto_error().
 */
static int
security_key_credential_derive_seed(struct security_key_credential_relying_party *relying_party)
{
	uint8_t information[SECURITY_KEY_CREDENTIAL_TEXT_SIZE(
				    security_key_credential_seed_information) +
			    SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	psa_status_t status;

	(void)memcpy(information, security_key_credential_seed_information,
		     SECURITY_KEY_CREDENTIAL_TEXT_SIZE(security_key_credential_seed_information));
	(void)memcpy(&information[SECURITY_KEY_CREDENTIAL_TEXT_SIZE(
			     security_key_credential_seed_information)],
		     relying_party->id_hash, sizeof(relying_party->id_hash));

	status = tessera_crypto_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256));
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_key(
			&operation, PSA_KEY_DERIVATION_INPUT_SECRET,
			TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(SECURITY_KEY_CREDENTIAL_SECRET_SLOT));
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_INFO, information,
			sizeof(information));
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_output_bytes(&operation, relying_party->seed,
								    sizeof(relying_party->seed));
	}
	(void)tessera_crypto_key_derivation_abort(&operation);

	return security_key_crypto_error(status);
}

/**
 * @brief Open a relying party: hash its identifier, make the master secret if the secure element
 * has none, derive the seed and the MAC key.
 *
 * @param identifier Relying party identifier, a text.
 * @param size Size of the identifier.
 * @param[out] relying_party The relying party, closed on an error.
 *
 * @retval 0       Opened.
 * @retval -EPERM  The unit cannot hold credentials.
 * @retval -EBADMSG The slot of the master secret holds another key.
 * @retval -EIO    The secure element fails.
 */
int security_key_credential_open(const uint8_t *identifier, size_t size,
				 struct security_key_credential_relying_party *relying_party)
{
	uint8_t id_hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	size_t length = 0U;
	int result;

	security_key_credential_close(relying_party);

	result = security_key_crypto_error(tessera_crypto_hash_compute(
		PSA_ALG_SHA_256, identifier, size, id_hash, sizeof(id_hash), &length));

	return (result == 0) ? security_key_credential_open_hash(id_hash, relying_party) : result;
}

/**
 * @brief Open a relying party from its rpIdHash: make the master secret if the secure element has
 * none, derive the seed and the MAC key.
 *
 * @param id_hash rpIdHash, SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE bytes.
 * @param[out] relying_party The relying party, closed on an error.
 *
 * @return As security_key_credential_open().
 */
int security_key_credential_open_hash(const uint8_t *id_hash,
				      struct security_key_credential_relying_party *relying_party)
{
	int result;

	security_key_credential_close(relying_party);
	(void)memcpy(relying_party->id_hash, id_hash, sizeof(relying_party->id_hash));

	result = security_key_credential_ensure_secret();
	if (result == 0) {
		result = security_key_credential_derive_seed(relying_party);
	}
	if (result == 0) {
		result = security_key_credential_derive_bytes(
			relying_party->seed, sizeof(relying_party->seed), NULL, 0U,
			security_key_credential_mac_information,
			SECURITY_KEY_CREDENTIAL_TEXT_SIZE(security_key_credential_mac_information),
			relying_party->mac_key, sizeof(relying_party->mac_key));
	}

	if (result != 0) {
		security_key_credential_close(relying_party);
		return result;
	}

	relying_party->open = true;

	return 0;
}

/**
 * @brief Erase the secrets of a relying party.
 *
 * @param relying_party The relying party, opened or not.
 */
void security_key_credential_close(struct security_key_credential_relying_party *relying_party)
{
	security_key_credential_erase(relying_party, sizeof(*relying_party));
}

/**
 * @brief Compute HMAC-SHA-256 with a key of SECURITY_KEY_CREDENTIAL_SECRET_SIZE bytes.
 *
 * @param key Key.
 * @param message Message.
 * @param size Size of the message.
 * @param[out] mac MAC, SECURITY_KEY_CREDENTIAL_DIGEST_SIZE bytes.
 *
 * @return 0, or an error of security_key_crypto_error().
 */
static int security_key_credential_hmac(const uint8_t *key, const uint8_t *message, size_t size,
					uint8_t *mac)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id = PSA_KEY_ID_NULL;
	size_t length = 0U;
	psa_status_t status;

	psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
	psa_set_key_bits(&attributes, 8U * SECURITY_KEY_CREDENTIAL_SECRET_SIZE);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));

	status = tessera_crypto_import_key(&attributes, key, SECURITY_KEY_CREDENTIAL_SECRET_SIZE,
					   &key_id);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_mac_compute(key_id, PSA_ALG_HMAC(PSA_ALG_SHA_256), message,
						    size, mac, SECURITY_KEY_CREDENTIAL_DIGEST_SIZE,
						    &length);
		(void)tessera_crypto_destroy_key(key_id);
	}

	return security_key_crypto_error(status);
}

/**
 * @brief Compute the tag of a credential ID.
 *
 * @param relying_party Opened relying party.
 * @param id Credential ID: its version, flags and nonce.
 * @param[out] tag Tag, SECURITY_KEY_CREDENTIAL_TAG_SIZE bytes.
 *
 * @return 0, or an error of security_key_crypto_error().
 */
static int
security_key_credential_tag(const struct security_key_credential_relying_party *relying_party,
			    const uint8_t *id, uint8_t *tag)
{
	uint8_t mac[SECURITY_KEY_CREDENTIAL_DIGEST_SIZE];
	const int result = security_key_credential_hmac(relying_party->mac_key, id,
							SECURITY_KEY_CREDENTIAL_ID_TAG, mac);

	if (result == 0) {
		(void)memcpy(tag, mac, SECURITY_KEY_CREDENTIAL_TAG_SIZE);
	}
	security_key_credential_erase(mac, sizeof(mac));

	return result;
}

/**
 * @brief Tell whether a credential ID was made by this badge for the relying party.
 *
 * The tag is compared in constant time.
 *
 * @param relying_party Opened relying party.
 * @param id Credential ID.
 * @param size Size of the credential ID.
 *
 * @retval true  A credential of this badge and of this relying party.
 * @retval false Another one, of another relying party or another authenticator.
 */
bool security_key_credential_is_known(
	const struct security_key_credential_relying_party *relying_party, const uint8_t *id,
	size_t size)
{
	uint8_t tag[SECURITY_KEY_CREDENTIAL_TAG_SIZE];
	uint8_t difference = 0U;

	if (!relying_party->open || (size != SECURITY_KEY_CREDENTIAL_ID_SIZE) ||
	    (id[0] != SECURITY_KEY_CREDENTIAL_ID_VERSION)) {
		return false;
	}
	if (security_key_credential_tag(relying_party, id, tag) != 0) {
		return false;
	}

	for (size_t index = 0U; index < SECURITY_KEY_CREDENTIAL_TAG_SIZE; index++) {
		difference |= (uint8_t)(tag[index] ^ id[SECURITY_KEY_CREDENTIAL_ID_TAG + index]);
	}

	return difference == 0U;
}

/**
 * @brief Derive the key pair of a credential, a volatile local key.
 *
 * @param relying_party Opened relying party.
 * @param nonce Nonce of the credential.
 * @param[out] key Key pair: ECDSA with SHA-256 on P-256.
 *
 * @return 0, or an error of security_key_crypto_error().
 */
static int
security_key_credential_key(const struct security_key_credential_relying_party *relying_party,
			    const uint8_t *nonce, psa_key_id_t *key)
{
	tessera_crypto_key_derivation_operation_t operation =
		TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT;
	psa_key_attributes_t seed_attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t seed = PSA_KEY_ID_NULL;
	psa_status_t status;

	/* A derived key needs its secret given as a key, not as bytes (PSA). */
	psa_set_key_type(&seed_attributes, PSA_KEY_TYPE_DERIVE);
	psa_set_key_bits(&seed_attributes, 8U * SECURITY_KEY_CREDENTIAL_SECRET_SIZE);
	psa_set_key_usage_flags(&seed_attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&seed_attributes, PSA_ALG_HKDF(PSA_ALG_SHA_256));

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256U);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

	status = tessera_crypto_import_key(&seed_attributes, relying_party->seed,
					   sizeof(relying_party->seed), &seed);
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_setup(&operation,
							     PSA_ALG_HKDF(PSA_ALG_SHA_256));
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_SALT, nonce,
			SECURITY_KEY_CREDENTIAL_NONCE_SIZE);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_key(
			&operation, PSA_KEY_DERIVATION_INPUT_SECRET, seed);
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_input_bytes(
			&operation, PSA_KEY_DERIVATION_INPUT_INFO,
			security_key_credential_key_information,
			SECURITY_KEY_CREDENTIAL_TEXT_SIZE(security_key_credential_key_information));
	}
	if (status == PSA_SUCCESS) {
		status = tessera_crypto_key_derivation_output_key(&attributes, &operation, key);
	}
	(void)tessera_crypto_key_derivation_abort(&operation);
	if (seed != PSA_KEY_ID_NULL) {
		(void)tessera_crypto_destroy_key(seed);
	}

	return security_key_crypto_error(status);
}

/**
 * @brief Make a new credential: its ID and its public key.
 *
 * @param relying_party Opened relying party.
 * @param flags Flags of the credential, kept in its ID.
 * @param[out] id Credential ID, SECURITY_KEY_CREDENTIAL_ID_SIZE bytes.
 * @param[out] public_key Public key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE bytes: 0x04, X, Y.
 *
 * @retval 0     Made.
 * @retval -EIO  The generator or the key derivation fails.
 */
int security_key_credential_create(
	const struct security_key_credential_relying_party *relying_party, uint8_t flags,
	uint8_t *id, uint8_t *public_key)
{
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t length = 0U;
	int result;

	id[0] = SECURITY_KEY_CREDENTIAL_ID_VERSION;
	id[SECURITY_KEY_CREDENTIAL_ID_FLAGS] = flags;
	result = security_key_crypto_error(tessera_crypto_generate_random(
		&id[SECURITY_KEY_CREDENTIAL_ID_NONCE], SECURITY_KEY_CREDENTIAL_NONCE_SIZE));
	if (result == 0) {
		result = security_key_credential_tag(relying_party, id,
						     &id[SECURITY_KEY_CREDENTIAL_ID_TAG]);
	}
	if (result == 0) {
		result = security_key_credential_key(relying_party,
						     &id[SECURITY_KEY_CREDENTIAL_ID_NONCE], &key);
	}
	if (result == 0) {
		result = security_key_crypto_error(tessera_crypto_export_public_key(
			key, public_key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE, &length));
		(void)tessera_crypto_destroy_key(key);
	}

	return result;
}

/**
 * @brief Sign a message with the key of a credential: ECDSA with SHA-256, in the DER form.
 *
 * @param relying_party Opened relying party.
 * @param id Credential ID, known to the relying party (security_key_credential_is_known()).
 * @param message Message: the authenticator data, then the client data hash.
 * @param message_size Size of the message.
 * @param[out] signature DER signature.
 * @param signature_size Size of the signature buffer, SECURITY_KEY_CTAP_SIGNATURE_DER_SIZE_MAX.
 * @param[out] signature_length Length of the signature.
 *
 * @retval 0       Signed.
 * @retval -EINVAL An unknown credential ID.
 * @retval -ENOMEM The signature does not fit.
 * @retval -EIO    The key derivation or the signature fails.
 */
int security_key_credential_sign(const struct security_key_credential_relying_party *relying_party,
				 const uint8_t *id, const uint8_t *message, size_t message_size,
				 uint8_t *signature, size_t signature_size,
				 size_t *signature_length)
{
	uint8_t digest[SECURITY_KEY_CREDENTIAL_DIGEST_SIZE];
	uint8_t raw[SECURITY_KEY_CTAP_SIGNATURE_RAW_SIZE];
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t length = 0U;
	int result;

	if (!security_key_credential_is_known(relying_party, id, SECURITY_KEY_CREDENTIAL_ID_SIZE)) {
		return -EINVAL;
	}

	result = security_key_crypto_error(tessera_crypto_hash_compute(
		PSA_ALG_SHA_256, message, message_size, digest, sizeof(digest), &length));
	if (result == 0) {
		result = security_key_credential_key(relying_party,
						     &id[SECURITY_KEY_CREDENTIAL_ID_NONCE], &key);
	}
	if (result == 0) {
		result = security_key_crypto_error(
			tessera_crypto_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest,
						 sizeof(digest), raw, sizeof(raw), &length));
		(void)tessera_crypto_destroy_key(key);
	}
	if (result == 0) {
		result = security_key_ctap_signature_to_der(raw, signature, signature_size,
							    signature_length);
	}

	return result;
}

/**
 * @brief Read the public key of a credential.
 *
 * @param relying_party Opened relying party.
 * @param id Credential ID, known to the relying party (security_key_credential_is_known()).
 * @param[out] public_key Public key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE bytes: 0x04, X, Y.
 *
 * @retval 0       Read.
 * @retval -EINVAL An unknown credential ID.
 * @retval -EIO    The key derivation fails.
 */
int security_key_credential_public_key(
	const struct security_key_credential_relying_party *relying_party, const uint8_t *id,
	uint8_t *public_key)
{
	psa_key_id_t key = PSA_KEY_ID_NULL;
	size_t length = 0U;
	int result;

	if (!security_key_credential_is_known(relying_party, id, SECURITY_KEY_CREDENTIAL_ID_SIZE)) {
		return -EINVAL;
	}

	result = security_key_credential_key(relying_party, &id[SECURITY_KEY_CREDENTIAL_ID_NONCE],
					     &key);
	if (result == 0) {
		result = security_key_crypto_error(tessera_crypto_export_public_key(
			key, public_key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE, &length));
		(void)tessera_crypto_destroy_key(key);
	}

	return result;
}

/**
 * @brief Destroy the master secret: every credential made so far stops being known. The next
 * relying party opened makes a new one.
 *
 * @retval 0       Destroyed, or none.
 * @retval -EPERM  The unit cannot hold credentials.
 * @retval -EIO    The secure element fails.
 */
int security_key_credential_destroy_master_secret(void)
{
	const psa_status_t status = tessera_crypto_destroy_key(
		TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(SECURITY_KEY_CREDENTIAL_SECRET_SLOT));

	return (status == PSA_ERROR_INVALID_HANDLE) ? 0 : security_key_crypto_error(status);
}

/**
 * @brief Compute the outputs of hmac-secret: HMAC-SHA-256 of each salt with CredRandomWithUV or
 * CredRandomWithoutUV of a credential.
 *
 * @param relying_party Opened relying party.
 * @param id Credential ID, known to the relying party (security_key_credential_is_known()).
 * @param user_verified The user is verified: CredRandomWithUV, else CredRandomWithoutUV.
 * @param salts One or two salts of SECURITY_KEY_CREDENTIAL_HMAC_SECRET_SALT_SIZE bytes.
 * @param size Size of the salts.
 * @param[out] outputs One output per salt, in the same order, size bytes.
 *
 * @retval 0       Computed.
 * @retval -EINVAL An unknown credential ID, or salts of another size.
 * @retval -EIO    The key derivation or the HMAC fails.
 */
int security_key_credential_hmac_secret(
	const struct security_key_credential_relying_party *relying_party, const uint8_t *id,
	bool user_verified, const uint8_t *salts, size_t size, uint8_t *outputs)
{
	uint8_t credential_random[SECURITY_KEY_CREDENTIAL_SECRET_SIZE];
	const uint8_t *const information =
		user_verified ? security_key_credential_hmac_secret_uv_information
			      : security_key_credential_hmac_secret_information;
	const size_t information_size =
		user_verified ? SECURITY_KEY_CREDENTIAL_TEXT_SIZE(
					security_key_credential_hmac_secret_uv_information)
			      : SECURITY_KEY_CREDENTIAL_TEXT_SIZE(
					security_key_credential_hmac_secret_information);
	int result;

	if (((size != SECURITY_KEY_CREDENTIAL_HMAC_SECRET_SALT_SIZE) &&
	     (size != (2U * SECURITY_KEY_CREDENTIAL_HMAC_SECRET_SALT_SIZE))) ||
	    !security_key_credential_is_known(relying_party, id, SECURITY_KEY_CREDENTIAL_ID_SIZE)) {
		return -EINVAL;
	}

	/* CredRandom: derived from the seed and the nonce, as the key of the credential. */
	result = security_key_credential_derive_bytes(
		relying_party->seed, sizeof(relying_party->seed),
		&id[SECURITY_KEY_CREDENTIAL_ID_NONCE], SECURITY_KEY_CREDENTIAL_NONCE_SIZE,
		information, information_size, credential_random, sizeof(credential_random));
	for (size_t offset = 0U; (result == 0) && (offset < size);
	     offset += SECURITY_KEY_CREDENTIAL_HMAC_SECRET_SALT_SIZE) {
		result = security_key_credential_hmac(credential_random, &salts[offset],
						      SECURITY_KEY_CREDENTIAL_HMAC_SECRET_SALT_SIZE,
						      &outputs[offset]);
	}
	security_key_credential_erase(credential_random, sizeof(credential_random));
	if (result != 0) {
		security_key_credential_erase(outputs, size);
	}

	return result;
}
