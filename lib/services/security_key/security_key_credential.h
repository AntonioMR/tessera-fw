/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the credentials, their keys and their IDs.
 *
 * The badge keeps no credential: each one is rebuilt from its credential ID, which the relying
 * party keeps.
 *
 * - **Master secret.** 32 bytes in symmetric key slot SECURITY_KEY_CREDENTIAL_SECRET_SLOT of the
 *   secure element, an HKDF-SHA-256 secret. Made at the first need from two random sources, the
 *   generator of the secure element and the one of the PSA engine, mixed with HKDF, then
 *   imported: the only time it crosses the I2C bus.
 * - **Seed of a relying party.** HKDF-SHA-256 in the secure element, from the master secret, with
 *   the information "Tessera FIDO2 relying party" followed by rpIdHash: 32 bytes for the
 *   nRF52840, one command per request.
 * - **Credential key.** HKDF-SHA-256 on the nRF52840, from the seed, with the nonce of the
 *   credential as the salt and the information "Tessera FIDO2 credential key": a P-256 key pair,
 *   whose private key never leaves the RAM of the request.
 * - **CredRandom of hmac-secret.** HKDF-SHA-256 of the seed, with the nonce as the salt and the
 *   information "Tessera FIDO2 hmac-secret with UV" or "... without UV": 32 bytes per credential,
 *   derived again for each assertion, never kept.
 * - **Credential ID**, SECURITY_KEY_CREDENTIAL_ID_SIZE bytes: version, flags (discoverable, and
 *   the credProtect level), nonce (16 random bytes) and a tag, the first 16 bytes of HMAC-SHA-256
 * of the version, the flags and the nonce with the MAC key of the relying party, HKDF-SHA-256 of
 * the seed with the information "Tessera FIDO2 credential id". The tag recognises the credentials
 * of this badge for this relying party: the ID of another relying party, or a forged one, does not
 * check.
 *
 * Errors: -EPERM when the unit cannot hold credentials (not paired with its secure element, or
 * not configured for the symmetric key slots), -EIO when the secure element fails, -EBADMSG when
 * the slot of the master secret holds another key, -ENOMEM when an output does not fit, and
 * -EINVAL for a wrong argument.
 */

#ifndef TESSERA_SECURITY_KEY_CREDENTIAL_H_
#define TESSERA_SECURITY_KEY_CREDENTIAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_ctap_codes.h"
#include "security_key_ctap_response.h"

/** Symmetric key slot of the secure element that holds the master secret. */
#define SECURITY_KEY_CREDENTIAL_SECRET_SLOT 0U

/** Size of the master secret, of a seed and of a MAC key. */
#define SECURITY_KEY_CREDENTIAL_SECRET_SIZE 32U

/** Size of the nonce of a credential. */
#define SECURITY_KEY_CREDENTIAL_NONCE_SIZE 16U

/** Size of the tag of a credential ID. */
#define SECURITY_KEY_CREDENTIAL_TAG_SIZE 16U

/** Version of the format of the credential IDs. */
#define SECURITY_KEY_CREDENTIAL_ID_VERSION 1U

/** Offset of the flags in a credential ID. */
#define SECURITY_KEY_CREDENTIAL_ID_FLAGS 1U

/** Offset of the nonce in a credential ID. */
#define SECURITY_KEY_CREDENTIAL_ID_NONCE 2U

/** Offset of the tag in a credential ID. */
#define SECURITY_KEY_CREDENTIAL_ID_TAG                                                             \
	(SECURITY_KEY_CREDENTIAL_ID_NONCE + SECURITY_KEY_CREDENTIAL_NONCE_SIZE)

/**
 * Flag of a credential ID: a discoverable credential, known only while its record is in the FIDO
 * area (security_key_resident.h). The tag covers the flag.
 */
#define SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE 0x01U

/** First bit of the credProtect level in the flags of a credential ID. */
#define SECURITY_KEY_CREDENTIAL_FLAG_PROTECTION_SHIFT 1U

/** Bits of the credProtect level in the flags: 0 for the default, else 1 to 3. */
#define SECURITY_KEY_CREDENTIAL_FLAG_PROTECTION_MASK 0x06U

/** Size of a salt of hmac-secret, and of an output. */
#define SECURITY_KEY_CREDENTIAL_HMAC_SECRET_SALT_SIZE 32U

/** Size of a credential ID: version, flags, nonce and tag. */
#define SECURITY_KEY_CREDENTIAL_ID_SIZE                                                            \
	(2U + SECURITY_KEY_CREDENTIAL_NONCE_SIZE + SECURITY_KEY_CREDENTIAL_TAG_SIZE)

/** The relying party of a request, opened for its credentials. */
struct security_key_credential_relying_party {
	/** rpIdHash: SHA-256 of the relying party identifier. */
	uint8_t id_hash[SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	/** Seed of the relying party. Erased by security_key_credential_close(). */
	uint8_t seed[SECURITY_KEY_CREDENTIAL_SECRET_SIZE];
	/** MAC key of the credential IDs. Erased by security_key_credential_close(). */
	uint8_t mac_key[SECURITY_KEY_CREDENTIAL_SECRET_SIZE];
	/** Opened: the seed and the MAC key are valid. */
	bool open;
};

/**
 * @brief Flags of a credential ID for its credProtect level.
 *
 * @param level SECURITY_KEY_CTAP_CRED_PROTECT_* level, or 0 for the default.
 *
 * @return Flags.
 */
static inline uint8_t security_key_credential_protection_flags(uint32_t level)
{
	return (uint8_t)((level << SECURITY_KEY_CREDENTIAL_FLAG_PROTECTION_SHIFT) &
			 SECURITY_KEY_CREDENTIAL_FLAG_PROTECTION_MASK);
}

/**
 * @brief credProtect level of a credential: from the flags of its ID.
 *
 * @param id Credential ID, SECURITY_KEY_CREDENTIAL_ID_SIZE bytes.
 *
 * @return SECURITY_KEY_CTAP_CRED_PROTECT_* level: userVerificationOptional for the default.
 */
static inline uint32_t security_key_credential_protection(const uint8_t *id)
{
	const uint32_t level = ((uint32_t)id[SECURITY_KEY_CREDENTIAL_ID_FLAGS] &
				SECURITY_KEY_CREDENTIAL_FLAG_PROTECTION_MASK) >>
			       SECURITY_KEY_CREDENTIAL_FLAG_PROTECTION_SHIFT;

	return (level == 0U) ? SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL : level;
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
				 struct security_key_credential_relying_party *relying_party);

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
				      struct security_key_credential_relying_party *relying_party);

/**
 * @brief Erase the secrets of a relying party.
 *
 * @param relying_party The relying party, opened or not.
 */
void security_key_credential_close(struct security_key_credential_relying_party *relying_party);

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
	size_t size);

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
	uint8_t *id, uint8_t *public_key);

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
	uint8_t *public_key);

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
	bool user_verified, const uint8_t *salts, size_t size, uint8_t *outputs);

/**
 * @brief Destroy the master secret: every credential made so far stops being known. The next
 * relying party opened makes a new one.
 *
 * @retval 0       Destroyed, or none.
 * @retval -EPERM  The unit cannot hold credentials.
 * @retval -EIO    The secure element fails.
 */
int security_key_credential_destroy_master_secret(void);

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
				 size_t *signature_length);

#endif /* TESSERA_SECURITY_KEY_CREDENTIAL_H_ */
