/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto_interface
 * @brief Crypto service: routing of the cryptographic interface.
 *
 * See <tessera/crypto_interface.h>.
 *
 * Each call goes by its key: a key of the secure element, recognised by the location in its
 * attributes or by its identifier, to the secure element; a volatile local key to the matching
 * psa_ function, in the context of the caller. Persistent local keys and other locations are
 * refused, and no private or secret key is exported.
 *
 * The keys of the private and symmetric key slots, and the trusted public keys, go to the module of
 * the service (crypto_module.h), which runs their operations on its queue; the interface checks
 * their attributes and algorithms against what the secure element does, and the module checks the
 * key of the slot against the operation. A trusted public key verifies on the local PSA engine: the
 * interface reads it from the module, imports it as a volatile local key for the verification, and
 * destroys it.
 *
 * Keys of the symmetric key slots, in PSA terms (attributes and algorithm of an operation):
 *
 * | PSA key type and algorithm                  | Mode of the slot | Usages                  |
 * |---------------------------------------------|------------------|-------------------------|
 * | AES-128 or AES-256, PSA_ALG_ECB_NO_PADDING  | ECB              | ENCRYPT, DECRYPT        |
 * | AES-128 or AES-256, PSA_ALG_CCM             | CCM, tag 16      | ENCRYPT, DECRYPT        |
 * | AES-128 or AES-256, PSA_ALG_GCM             | GCM, tag 16      | ENCRYPT, DECRYPT        |
 * | AES-128 or AES-256, PSA_ALG_CMAC            | CMAC, MAC 16     | SIGN_, VERIFY_MESSAGE   |
 * | HMAC of 16 to 32 bytes, HMAC(SHA-256)       | HMAC, MAC 32     | SIGN_, VERIFY_MESSAGE   |
 * | DERIVE of 16 to 32 bytes, HKDF(SHA-256)     | HKDF, to host    | DERIVE                  |
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/toolchain.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>

#include "crypto_interface_internal.h"
#include "crypto_key_record.h"
#include "crypto_module.h"

/**
 * Usages accepted for a key of a private key slot: signature, and verification in its attributes.
 * PSA extends the usage of a hash to the matching usage of a message.
 */
#define CRYPTO_INTERFACE_PRIVATE_KEY_USAGE                                                         \
	(PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH | PSA_KEY_USAGE_SIGN_MESSAGE |        \
	 PSA_KEY_USAGE_VERIFY_MESSAGE)

/** Largest hash that the secure element signs: SHA-512. */
#define CRYPTO_INTERFACE_HASH_SIZE_MAX 64U

/** Tag of CCM and GCM, and MAC of CMAC, with a key of a symmetric key slot. */
#define CRYPTO_INTERFACE_TAG_SIZE 16U

/** MAC of HMAC-SHA-256 with a key of a symmetric key slot. */
#define CRYPTO_INTERFACE_HMAC_SIZE 32U

/** Nonce of GCM with a key of a symmetric key slot. */
#define CRYPTO_INTERFACE_GCM_NONCE_SIZE 12U

/** Shortest HMAC and HKDF key of a symmetric key slot, in bits. */
#define CRYPTO_INTERFACE_GENERIC_SECRET_BITS_MIN 128U
/** Longest HMAC and HKDF key of a symmetric key slot, in bits. */
#define CRYPTO_INTERFACE_GENERIC_SECRET_BITS_MAX 256U

/** Usages of the keys of the cipher modes (ECB, CCM, GCM). */
#define CRYPTO_INTERFACE_CIPHER_USAGE (PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT)

/** Usages of the keys of the MAC modes (CMAC, HMAC). */
#define CRYPTO_INTERFACE_MAC_USAGE (PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE)

/** Usages of a trusted public key: verification; a public key is always exported. */
#define CRYPTO_INTERFACE_TRUSTED_KEY_USAGE                                                         \
	(PSA_KEY_USAGE_VERIFY_HASH | PSA_KEY_USAGE_VERIFY_MESSAGE | PSA_KEY_USAGE_EXPORT)

/** Key type of the trusted public keys. */
#define CRYPTO_INTERFACE_TRUSTED_KEY_TYPE PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)

BUILD_ASSERT((TESSERA_CRYPTO_CIPHER_SIZE_MAX == STSAFE_A120_ECB_SIZE_MAX) &&
		     (TESSERA_CRYPTO_AEAD_SIZE_MAX == STSAFE_A120_AEAD_SIZE_MAX) &&
		     (TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX == STSAFE_A120_MAC_MESSAGE_SIZE_MAX),
	     "the sizes of the interface are those of the driver");

/** Kind of the slot of the secure element that a key identifier names. */
enum crypto_interface_slot {
	/** Not a slot of the secure element: a local key, or no key. */
	CRYPTO_INTERFACE_SLOT_NONE,
	/** Private key slot. */
	CRYPTO_INTERFACE_SLOT_PRIVATE,
	/** Symmetric key slot. */
	CRYPTO_INTERFACE_SLOT_SYMMETRIC,
	/** Trusted public key. */
	CRYPTO_INTERFACE_SLOT_TRUSTED,
};

/** Where a new key goes, by its attributes. */
enum crypto_interface_destination {
	/** A volatile local key, in the PSA engine. */
	CRYPTO_INTERFACE_DESTINATION_LOCAL,
	/** A key of the secure element. */
	CRYPTO_INTERFACE_DESTINATION_SECURE_ELEMENT,
	/** A persistent local key, or a key of another location: refused. */
	CRYPTO_INTERFACE_DESTINATION_REFUSED,
};

/**
 * @brief Find the slot of the secure element that a key identifier names.
 *
 * @param key Identifier of the key.
 *
 * @return Kind of the slot, CRYPTO_INTERFACE_SLOT_NONE for a local key.
 */
static enum crypto_interface_slot crypto_interface_slot_of(psa_key_id_t key)
{
	if ((key >= TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U)) &&
	    (key <= TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TESSERA_CRYPTO_PRIVATE_SLOT_LAST))) {
		return CRYPTO_INTERFACE_SLOT_PRIVATE;
	}

	if ((key >= TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U)) &&
	    (key <= TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(TESSERA_CRYPTO_SYMMETRIC_SLOT_LAST))) {
		return CRYPTO_INTERFACE_SLOT_SYMMETRIC;
	}

	if ((key >= TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0U)) &&
	    (key <= TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(TESSERA_CRYPTO_TRUSTED_KEY_LAST))) {
		return CRYPTO_INTERFACE_SLOT_TRUSTED;
	}

	return CRYPTO_INTERFACE_SLOT_NONE;
}

/**
 * @brief Tell whether a key identifier names a slot or a trusted public key of the secure
 * element.
 *
 * @param key Identifier of the key.
 *
 * @retval true  A key of the secure element.
 * @retval false A local key, or no key.
 */
bool crypto_interface_is_secure_element_key(psa_key_id_t key)
{
	return crypto_interface_slot_of(key) != CRYPTO_INTERFACE_SLOT_NONE;
}

/**
 * @brief Slot number of a key of a private key slot.
 *
 * @param key Identifier of a key of a private key slot.
 *
 * @return Slot number.
 */
static uint8_t crypto_interface_private_slot(psa_key_id_t key)
{
	return (uint8_t)(key - TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U));
}

/**
 * @brief Slot number of a key of a symmetric key slot.
 *
 * @param key Identifier of a key of a symmetric key slot.
 *
 * @return Slot number.
 */
static uint8_t crypto_interface_symmetric_slot(psa_key_id_t key)
{
	return (uint8_t)(key - TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0U));
}

/**
 * @brief Find the symmetric key slot that a key identifier names.
 *
 * @param key Identifier of the key.
 * @param[out] slot Slot number.
 *
 * @retval true  A key of a symmetric key slot.
 * @retval false Another key.
 */
bool crypto_interface_find_symmetric_slot(psa_key_id_t key, uint8_t *slot)
{
	if (crypto_interface_slot_of(key) != CRYPTO_INTERFACE_SLOT_SYMMETRIC) {
		return false;
	}
	*slot = crypto_interface_symmetric_slot(key);

	return true;
}

/**
 * @brief Find where a new key goes, by the lifetime of its attributes.
 *
 * @param attributes Attributes of the new key.
 *
 * @return Destination of the key.
 */
static enum crypto_interface_destination
crypto_interface_destination_of(const psa_key_attributes_t *attributes)
{
	const psa_key_lifetime_t lifetime = psa_get_key_lifetime(attributes);
	const psa_key_location_t location = PSA_KEY_LIFETIME_GET_LOCATION(lifetime);

	if (location == TESSERA_CRYPTO_KEY_LOCATION_STSAFE_A120) {
		return CRYPTO_INTERFACE_DESTINATION_SECURE_ELEMENT;
	}

	/* No PSA internal trusted storage: local keys are volatile only. */
	if ((location == PSA_KEY_LOCATION_LOCAL_STORAGE) &&
	    PSA_KEY_LIFETIME_IS_VOLATILE(lifetime)) {
		return CRYPTO_INTERFACE_DESTINATION_LOCAL;
	}

	return CRYPTO_INTERFACE_DESTINATION_REFUSED;
}

/**
 * @brief Tell whether the attributes of a new key are those of a volatile local key.
 *
 * @param attributes Attributes of the new key.
 *
 * @retval true  A volatile local key, in the PSA engine.
 * @retval false A persistent local key, or a key of another location.
 */
bool crypto_interface_is_volatile_local_key(const psa_key_attributes_t *attributes)
{
	return crypto_interface_destination_of(attributes) == CRYPTO_INTERFACE_DESTINATION_LOCAL;
}

/**
 * @brief Generate a key pair in a private key slot of the secure element.
 *
 * @param attributes Attributes of the key, of the location of the secure element.
 * @param[out] key Identifier of the key.
 *
 * @retval PSA_ERROR_INVALID_ARGUMENT A volatile key, or an identifier of no slot.
 * @retval PSA_ERROR_NOT_PERMITTED    The device key.
 * @retval PSA_ERROR_NOT_SUPPORTED    Another slot of the secure element, or attributes that the
 *                                    secure element does not support.
 * @return Otherwise the status of crypto_module_generate_key().
 */
static psa_status_t crypto_interface_generate_private_key(const psa_key_attributes_t *attributes,
							  psa_key_id_t *key)
{
	const psa_key_id_t identifier = psa_get_key_id(attributes);
	const size_t bits = psa_get_key_bits(attributes);
	const psa_algorithm_t alg = psa_get_key_algorithm(attributes);
	psa_status_t status;

	switch (crypto_interface_slot_of(identifier)) {
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		break;
	case CRYPTO_INTERFACE_SLOT_SYMMETRIC:
	case CRYPTO_INTERFACE_SLOT_TRUSTED:
		return PSA_ERROR_NOT_SUPPORTED;
	case CRYPTO_INTERFACE_SLOT_NONE:
	default:
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	if (PSA_KEY_LIFETIME_IS_VOLATILE(psa_get_key_lifetime(attributes))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (identifier == TESSERA_CRYPTO_KEY_ID_DEVICE) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	if ((psa_get_key_type(attributes) != PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)) ||
	    (crypto_key_record_public_key_length(bits) == 0U) ||
	    ((psa_get_key_usage_flags(attributes) & ~CRYPTO_INTERFACE_PRIVATE_KEY_USAGE) != 0U) ||
	    ((alg != PSA_ALG_NONE) && !PSA_ALG_IS_RANDOMIZED_ECDSA(alg))) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	status = crypto_module_generate_key(crypto_interface_private_slot(identifier), bits);
	if (status == PSA_SUCCESS) {
		*key = identifier;
	}

	return status;
}

/**
 * @brief Convert the PSA usages of a key of a symmetric key slot into those of the slot.
 *
 * @param usage PSA usages.
 * @param mode Mode of the key.
 * @param[out] device_usage Usages of the slot: STSAFE_A120_SYMMETRIC_KEY_USAGE_* bits.
 *
 * @retval true  Usages of the mode, at least one.
 * @retval false No usage, or a usage that the mode does not have.
 */
static bool crypto_interface_symmetric_usage(psa_key_usage_t usage,
					     enum stsafe_a120_symmetric_key_mode mode,
					     uint8_t *device_usage)
{
	psa_key_usage_t allowed;

	switch (mode) {
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC:
		allowed = CRYPTO_INTERFACE_MAC_USAGE;
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF:
		allowed = PSA_KEY_USAGE_DERIVE;
		break;
	default:
		allowed = CRYPTO_INTERFACE_CIPHER_USAGE;
		break;
	}
	if ((usage == 0U) || ((usage & ~allowed) != 0U)) {
		return false;
	}

	*device_usage =
		(((usage & PSA_KEY_USAGE_ENCRYPT) != 0U)
			 ? STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION
			 : 0U) |
		(((usage & PSA_KEY_USAGE_DECRYPT) != 0U)
			 ? STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION
			 : 0U) |
		(((usage & PSA_KEY_USAGE_SIGN_MESSAGE) != 0U)
			 ? STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION
			 : 0U) |
		(((usage & PSA_KEY_USAGE_VERIFY_MESSAGE) != 0U)
			 ? STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION
			 : 0U) |
		(((usage & PSA_KEY_USAGE_DERIVE) != 0U) ? STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION
							: 0U);

	return true;
}

/**
 * @brief Convert the usages of a symmetric key slot into PSA usages.
 *
 * @param device_usage Usages of the slot.
 *
 * @return PSA usages.
 */
static psa_key_usage_t crypto_interface_psa_usage(uint8_t device_usage)
{
	return (((device_usage & STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION) != 0U)
			? PSA_KEY_USAGE_ENCRYPT
			: 0U) |
	       (((device_usage & STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION) != 0U)
			? PSA_KEY_USAGE_DECRYPT
			: 0U) |
	       (((device_usage & STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION) != 0U)
			? PSA_KEY_USAGE_SIGN_MESSAGE
			: 0U) |
	       (((device_usage & STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION) != 0U)
			? PSA_KEY_USAGE_VERIFY_MESSAGE
			: 0U) |
	       (((device_usage & STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION) != 0U)
			? PSA_KEY_USAGE_DERIVE
			: 0U);
}

/**
 * @brief Describe the key of a symmetric key slot from its PSA attributes: type, mode and its
 * parameters, usages, length. The key is erasable, so that it can be destroyed.
 *
 * @param attributes Attributes of the key.
 * @param data_length Length of the key material.
 * @param[out] key Description of the key, slot included.
 *
 * @retval PSA_SUCCESS                Described.
 * @retval PSA_ERROR_INVALID_ARGUMENT A size in the attributes that is not that of the key material.
 * @retval PSA_ERROR_NOT_SUPPORTED    A type, size, algorithm or usage that no slot takes.
 */
static psa_status_t crypto_interface_describe_symmetric_key(const psa_key_attributes_t *attributes,
							    size_t data_length,
							    struct stsafe_a120_symmetric_key *key)
{
	const psa_key_type_t type = psa_get_key_type(attributes);
	const psa_algorithm_t alg = psa_get_key_algorithm(attributes);
	size_t bits = psa_get_key_bits(attributes);

	if (bits == 0U) {
		bits = PSA_BYTES_TO_BITS(data_length);
	}
	if (bits != PSA_BYTES_TO_BITS(data_length)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	*key = (struct stsafe_a120_symmetric_key){
		.slot = crypto_interface_symmetric_slot(psa_get_key_id(attributes)),
		.lock = STSAFE_A120_SYMMETRIC_KEY_ERASABLE,
		.key_length = (uint8_t)data_length,
	};

	if (type == PSA_KEY_TYPE_AES) {
		if ((bits != 128U) && (bits != 256U)) {
			return PSA_ERROR_NOT_SUPPORTED;
		}
		key->type = (bits == 128U) ? STSAFE_A120_SYMMETRIC_KEY_AES_128
					   : STSAFE_A120_SYMMETRIC_KEY_AES_256;
		key->tag_length = CRYPTO_INTERFACE_TAG_SIZE;
		if (alg == PSA_ALG_ECB_NO_PADDING) {
			key->mode = STSAFE_A120_SYMMETRIC_KEY_MODE_ECB;
			key->tag_length = 0U;
		} else if (alg == PSA_ALG_CCM) {
			key->mode = STSAFE_A120_SYMMETRIC_KEY_MODE_CCM;
		} else if (alg == PSA_ALG_GCM) {
			key->mode = STSAFE_A120_SYMMETRIC_KEY_MODE_GCM;
		} else if (alg == PSA_ALG_CMAC) {
			key->mode = STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC;
		} else {
			return PSA_ERROR_NOT_SUPPORTED;
		}
	} else if ((type == PSA_KEY_TYPE_HMAC) || (type == PSA_KEY_TYPE_DERIVE)) {
		if ((bits < CRYPTO_INTERFACE_GENERIC_SECRET_BITS_MIN) ||
		    (bits > CRYPTO_INTERFACE_GENERIC_SECRET_BITS_MAX)) {
			return PSA_ERROR_NOT_SUPPORTED;
		}
		key->type = STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET;
		if ((type == PSA_KEY_TYPE_HMAC) && (alg == PSA_ALG_HMAC(PSA_ALG_SHA_256))) {
			key->mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC;
			key->tag_length = CRYPTO_INTERFACE_HMAC_SIZE;
		} else if ((type == PSA_KEY_TYPE_DERIVE) &&
			   (alg == PSA_ALG_HKDF(PSA_ALG_SHA_256))) {
			/* The derived keys go to the local keys. */
			key->mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF;
			key->derived_key_to_host = true;
		} else {
			return PSA_ERROR_NOT_SUPPORTED;
		}
	} else {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	if (!crypto_interface_symmetric_usage(psa_get_key_usage_flags(attributes), key->mode,
					      &key->usage)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return PSA_SUCCESS;
}

/**
 * @brief Algorithm of the key of a symmetric key slot.
 *
 * @param key Description of the key.
 * @param[out] type PSA key type.
 * @param[out] alg PSA algorithm.
 *
 * @retval PSA_SUCCESS             Found.
 * @retval PSA_ERROR_NOT_SUPPORTED A key that the interface does not describe: a CCM tag of 0 bytes
 *                                 (no authentication), a type that does not suit its mode.
 */
static psa_status_t
crypto_interface_symmetric_algorithm(const struct stsafe_a120_symmetric_key *key,
				     psa_key_type_t *type, psa_algorithm_t *alg)
{
	const bool aes = (key->type == STSAFE_A120_SYMMETRIC_KEY_AES_128) ||
			 (key->type == STSAFE_A120_SYMMETRIC_KEY_AES_256);

	*type = aes ? PSA_KEY_TYPE_AES : PSA_KEY_TYPE_NONE;
	switch (key->mode) {
	case STSAFE_A120_SYMMETRIC_KEY_MODE_ECB:
		*alg = PSA_ALG_ECB_NO_PADDING;
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CCM:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_GCM:
		if (key->tag_length < 4U) {
			return PSA_ERROR_NOT_SUPPORTED;
		}
		*alg = (key->mode == STSAFE_A120_SYMMETRIC_KEY_MODE_CCM) ? PSA_ALG_CCM
									 : PSA_ALG_GCM;
		if (key->tag_length != CRYPTO_INTERFACE_TAG_SIZE) {
			*alg = PSA_ALG_AEAD_WITH_SHORTENED_TAG(*alg, key->tag_length);
		}
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC:
		*alg = (key->tag_length == CRYPTO_INTERFACE_TAG_SIZE)
			       ? PSA_ALG_CMAC
			       : PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(PSA_ALG_CMAC, key->tag_length);
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC:
		*type = aes ? PSA_KEY_TYPE_NONE : PSA_KEY_TYPE_HMAC;
		*alg = (key->tag_length == CRYPTO_INTERFACE_HMAC_SIZE)
			       ? PSA_ALG_HMAC(PSA_ALG_SHA_256)
			       : PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256),
								  key->tag_length);
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF:
		*type = aes ? PSA_KEY_TYPE_NONE : PSA_KEY_TYPE_DERIVE;
		*alg = PSA_ALG_HKDF(PSA_ALG_SHA_256);
		break;
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return (*type == PSA_KEY_TYPE_NONE) ? PSA_ERROR_NOT_SUPPORTED : PSA_SUCCESS;
}

/**
 * @brief Import a key of a symmetric key slot: describe it, then write it in the slot.
 *
 * @param attributes Attributes of the key, of the location of the secure element.
 * @param data Key material.
 * @param data_length Length of the key material.
 * @param[out] key Identifier of the key.
 *
 * @return Status of the description or of crypto_module_import_symmetric_key().
 */
static psa_status_t crypto_interface_import_symmetric_key(const psa_key_attributes_t *attributes,
							  const uint8_t *data, size_t data_length,
							  psa_key_id_t *key)
{
	struct stsafe_a120_symmetric_key description;
	psa_status_t status;

	if ((data == NULL) || (data_length == 0U)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_interface_describe_symmetric_key(attributes, data_length, &description);
	if (status == PSA_SUCCESS) {
		status = crypto_module_import_symmetric_key(&description, data);
	}
	if (status == PSA_SUCCESS) {
		*key = psa_get_key_id(attributes);
	}

	return status;
}

/**
 * @brief Number of the entry of a trusted public key.
 *
 * @param key Identifier of a trusted public key.
 *
 * @return Number of the entry.
 */
static uint8_t crypto_interface_trusted_entry(psa_key_id_t key)
{
	return (uint8_t)(key - TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0U));
}

/**
 * @brief Import a public key as a volatile local key for a verification.
 *
 * @param bits Size of the key.
 * @param public_key Uncompressed point.
 * @param length Length of the public key.
 * @param[out] key Identifier of the local key, to destroy after use.
 *
 * @return Status of psa_import_key(): PSA_ERROR_INVALID_ARGUMENT for a point that is not on the
 *         curve.
 */
static psa_status_t crypto_interface_import_verification_key(size_t bits, const uint8_t *public_key,
							     size_t length, psa_key_id_t *key)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t status;

	psa_set_key_type(&attributes, CRYPTO_INTERFACE_TRUSTED_KEY_TYPE);
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
	status = psa_import_key(&attributes, public_key, length, key);
	psa_reset_key_attributes(&attributes);

	return status;
}

/**
 * @brief Import a trusted public key: check its attributes and its point, then write it in its
 * entry.
 *
 * @param attributes Attributes of the key, of the location of the secure element.
 * @param data Uncompressed point.
 * @param data_length Length of the point.
 * @param[out] key Identifier of the key.
 *
 * @retval PSA_ERROR_NOT_SUPPORTED    Another type, size, usage or algorithm.
 * @retval PSA_ERROR_INVALID_ARGUMENT No key material, a length that is not that of the size, or
 *                                    not a point of the curve.
 * @return Otherwise the status of crypto_module_import_trusted_key().
 */
static psa_status_t crypto_interface_import_trusted_key(const psa_key_attributes_t *attributes,
							const uint8_t *data, size_t data_length,
							psa_key_id_t *key)
{
	const psa_algorithm_t alg = psa_get_key_algorithm(attributes);
	size_t bits = psa_get_key_bits(attributes);
	psa_key_id_t local = PSA_KEY_ID_NULL;
	psa_status_t status;

	if ((psa_get_key_type(attributes) != CRYPTO_INTERFACE_TRUSTED_KEY_TYPE) ||
	    ((bits != 0U) && (crypto_key_record_public_key_length(bits) == 0U)) ||
	    ((psa_get_key_usage_flags(attributes) & ~CRYPTO_INTERFACE_TRUSTED_KEY_USAGE) != 0U) ||
	    ((alg != PSA_ALG_NONE) && !PSA_ALG_IS_ECDSA(alg))) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (data == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (bits == 0U) {
		/* The size of the curve whose points have this length. */
		bits = (data_length == crypto_key_record_public_key_length(256U))   ? 256U
		       : (data_length == crypto_key_record_public_key_length(384U)) ? 384U
										    : 521U;
	}
	if (crypto_key_record_public_key_length(bits) != data_length) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	/* The local engine checks that the point is on the curve. */
	status = crypto_interface_import_verification_key(bits, data, data_length, &local);
	(void)psa_destroy_key(local);
	if (status == PSA_SUCCESS) {
		status = crypto_module_import_trusted_key(
			crypto_interface_trusted_entry(psa_get_key_id(attributes)), bits, data,
			data_length);
	}
	if (status == PSA_SUCCESS) {
		*key = psa_get_key_id(attributes);
	}

	return status;
}

/**
 * @brief Verify the signature of a hash with a trusted public key, on the local PSA engine.
 *
 * The verification is that of ECDSA over the hash as given (PSA_ALG_ECDSA_ANY), once the hash has
 * the length of the hash of the algorithm: the same for every ECDSA algorithm.
 *
 * @param key Identifier of the trusted public key.
 * @param alg Signature algorithm.
 * @param hash Signed hash.
 * @param hash_length Length of the hash.
 * @param signature Signature.
 * @param signature_length Length of the signature.
 *
 * @retval PSA_ERROR_NOT_PERMITTED    Not an ECDSA algorithm.
 * @retval PSA_ERROR_INVALID_ARGUMENT A wildcard algorithm, no hash, or a hash of the wrong length.
 * @return Otherwise the status of crypto_module_get_trusted_key() or of psa_verify_hash().
 */
static psa_status_t crypto_interface_verify_with_trusted_key(psa_key_id_t key, psa_algorithm_t alg,
							     const uint8_t *hash,
							     size_t hash_length,
							     const uint8_t *signature,
							     size_t signature_length)
{
	uint8_t public_key[CRYPTO_KEY_RECORD_PUBLIC_KEY_SIZE_MAX];
	psa_key_id_t local = PSA_KEY_ID_NULL;
	psa_algorithm_t hash_alg;
	size_t length = 0;
	size_t bits = 0;
	psa_status_t status;

	if (!PSA_ALG_IS_ECDSA(alg)) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	hash_alg = PSA_ALG_SIGN_GET_HASH(alg);
	if ((hash_alg == PSA_ALG_ANY_HASH) || (hash == NULL) || (hash_length == 0U) ||
	    ((hash_alg != PSA_ALG_NONE) && (hash_length != PSA_HASH_LENGTH(hash_alg)))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_get_trusted_key(crypto_interface_trusted_entry(key), &bits,
					       public_key, sizeof(public_key), &length);
	if (status == PSA_SUCCESS) {
		status = crypto_interface_import_verification_key(bits, public_key, length, &local);
	}
	if (status == PSA_SUCCESS) {
		status = psa_verify_hash(local, PSA_ALG_ECDSA_ANY, hash, hash_length, signature,
					 signature_length);
	}
	(void)psa_destroy_key(local);

	return status;
}

/**
 * @brief Read the attributes of a trusted public key.
 *
 * @param key Identifier of the key.
 * @param[out] attributes Attributes of the key.
 *
 * @return Status of crypto_module_get_trusted_key().
 */
static psa_status_t crypto_interface_trusted_attributes(psa_key_id_t key,
							psa_key_attributes_t *attributes)
{
	uint8_t public_key[CRYPTO_KEY_RECORD_PUBLIC_KEY_SIZE_MAX];
	size_t length = 0;
	size_t bits = 0;
	psa_status_t status;

	status = crypto_module_get_trusted_key(crypto_interface_trusted_entry(key), &bits,
					       public_key, sizeof(public_key), &length);
	if (status != PSA_SUCCESS) {
		return status;
	}

	*attributes = psa_key_attributes_init();
	psa_set_key_id(attributes, key);
	psa_set_key_lifetime(attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(attributes, CRYPTO_INTERFACE_TRUSTED_KEY_TYPE);
	psa_set_key_bits(attributes, bits);
	psa_set_key_usage_flags(attributes,
				PSA_KEY_USAGE_VERIFY_HASH | PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_set_key_algorithm(attributes, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));

	return PSA_SUCCESS;
}

/**
 * @brief Export a trusted public key.
 *
 * @param key Identifier of the key.
 * @param[out] data Uncompressed point.
 * @param data_size Size of the buffer.
 * @param[out] data_length Length of the point.
 *
 * @return Status of crypto_module_get_trusted_key().
 */
static psa_status_t crypto_interface_export_trusted_key(psa_key_id_t key, uint8_t *data,
							size_t data_size, size_t *data_length)
{
	size_t bits = 0;

	if ((data == NULL) || (data_length == NULL)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	return crypto_module_get_trusted_key(crypto_interface_trusted_entry(key), &bits, data,
					     data_size, data_length);
}

/**
 * @brief Import a key of the secure element: in a symmetric key slot, or a trusted public key.
 *
 * @param attributes Attributes of the key, of the location of the secure element.
 * @param data Key material.
 * @param data_length Length of the key material.
 * @param[out] key Identifier of the key.
 *
 * @retval PSA_ERROR_INVALID_ARGUMENT A volatile key, or an identifier of no slot.
 * @retval PSA_ERROR_NOT_SUPPORTED    A private key slot: its key pairs are generated in the
 *                                    secure element.
 * @return Otherwise the status of crypto_interface_import_symmetric_key() or of
 *         crypto_interface_import_trusted_key().
 */
static psa_status_t
crypto_interface_import_secure_element_key(const psa_key_attributes_t *attributes,
					   const uint8_t *data, size_t data_length,
					   psa_key_id_t *key)
{
	if (PSA_KEY_LIFETIME_IS_VOLATILE(psa_get_key_lifetime(attributes))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	switch (crypto_interface_slot_of(psa_get_key_id(attributes))) {
	case CRYPTO_INTERFACE_SLOT_SYMMETRIC:
		return crypto_interface_import_symmetric_key(attributes, data, data_length, key);
	case CRYPTO_INTERFACE_SLOT_TRUSTED:
		return crypto_interface_import_trusted_key(attributes, data, data_length, key);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		return PSA_ERROR_NOT_SUPPORTED;
	case CRYPTO_INTERFACE_SLOT_NONE:
	default:
		return PSA_ERROR_INVALID_ARGUMENT;
	}
}

/**
 * @brief Read the attributes of a key of a symmetric key slot.
 *
 * @param key Identifier of the key.
 * @param[out] attributes Attributes of the key.
 *
 * @return Status of crypto_module_get_symmetric_key() or of
 *         crypto_interface_symmetric_algorithm().
 */
static psa_status_t crypto_interface_symmetric_attributes(psa_key_id_t key,
							  psa_key_attributes_t *attributes)
{
	struct stsafe_a120_symmetric_key description;
	psa_key_type_t type = PSA_KEY_TYPE_NONE;
	psa_algorithm_t alg = PSA_ALG_NONE;
	psa_status_t status;

	status =
		crypto_module_get_symmetric_key(crypto_interface_symmetric_slot(key), &description);
	if (status == PSA_SUCCESS) {
		status = crypto_interface_symmetric_algorithm(&description, &type, &alg);
	}
	if (status != PSA_SUCCESS) {
		return status;
	}

	*attributes = psa_key_attributes_init();
	psa_set_key_id(attributes, key);
	psa_set_key_lifetime(attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(attributes, type);
	psa_set_key_bits(attributes, PSA_BYTES_TO_BITS(description.key_length));
	psa_set_key_usage_flags(attributes, crypto_interface_psa_usage(description.usage));
	psa_set_key_algorithm(attributes, alg);

	return PSA_SUCCESS;
}

/**
 * @brief Encrypt or decrypt with a key of a symmetric key slot: ECB, whole blocks of one frame.
 *
 * @param key Identifier of the key.
 * @param alg Cipher algorithm.
 * @param encrypt True to encrypt.
 * @param input Blocks.
 * @param input_length Length of the input.
 * @param[out] output Encrypted or decrypted blocks.
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the output.
 *
 * @retval PSA_ERROR_NOT_PERMITTED    Another cipher algorithm.
 * @retval PSA_ERROR_INVALID_ARGUMENT Not a cipher algorithm, no data, or not whole blocks.
 * @retval PSA_ERROR_NOT_SUPPORTED    No data, or more than one frame.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The output does not fit.
 * @return Otherwise the status of crypto_module_cipher().
 */
static psa_status_t crypto_interface_symmetric_cipher(psa_key_id_t key, psa_algorithm_t alg,
						      bool encrypt, const uint8_t *input,
						      size_t input_length, uint8_t *output,
						      size_t output_size, size_t *output_length)
{
	psa_status_t status;

	if (alg != PSA_ALG_ECB_NO_PADDING) {
		return PSA_ALG_IS_CIPHER(alg) ? PSA_ERROR_NOT_PERMITTED
					      : PSA_ERROR_INVALID_ARGUMENT;
	}
	if ((input == NULL) || (output == NULL) || (output_length == NULL) ||
	    ((input_length % PSA_BLOCK_CIPHER_BLOCK_LENGTH(PSA_KEY_TYPE_AES)) != 0U)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if ((input_length == 0U) || (input_length > TESSERA_CRYPTO_CIPHER_SIZE_MAX)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (output_size < input_length) {
		return PSA_ERROR_BUFFER_TOO_SMALL;
	}

	status = crypto_module_cipher(crypto_interface_symmetric_slot(key), encrypt, input, output,
				      input_length);
	if (status == PSA_SUCCESS) {
		*output_length = input_length;
	}

	return status;
}

/**
 * @brief Parameters of an authenticated encryption with a key of a symmetric key slot.
 *
 * @param key Identifier of the key.
 * @param alg AEAD algorithm: CCM or GCM, with a tag of 16 bytes.
 * @param nonce Nonce: 13 bytes for CCM, 12 for GCM.
 * @param nonce_length Length of the nonce.
 * @param additional_data Additional data.
 * @param additional_data_length Length of the additional data.
 * @param text_length Length of the plaintext or of the ciphertext without its tag.
 * @param[out] aead Parameters for the module.
 *
 * @retval PSA_SUCCESS                Valid.
 * @retval PSA_ERROR_INVALID_ARGUMENT Not an AEAD algorithm, or a missing buffer.
 * @retval PSA_ERROR_NOT_SUPPORTED    Another AEAD algorithm or tag, another nonce length, or more
 *                                    data than one frame holds.
 */
static psa_status_t crypto_interface_symmetric_aead(psa_key_id_t key, psa_algorithm_t alg,
						    const uint8_t *nonce, size_t nonce_length,
						    const uint8_t *additional_data,
						    size_t additional_data_length,
						    size_t text_length,
						    struct crypto_module_aead *aead)
{
	if (alg == PSA_ALG_CCM) {
		aead->mode = STSAFE_A120_SYMMETRIC_KEY_MODE_CCM;
		if (nonce_length != STSAFE_A120_CCM_NONCE_SIZE) {
			return PSA_ERROR_NOT_SUPPORTED;
		}
	} else if (alg == PSA_ALG_GCM) {
		aead->mode = STSAFE_A120_SYMMETRIC_KEY_MODE_GCM;
		if (nonce_length != CRYPTO_INTERFACE_GCM_NONCE_SIZE) {
			return PSA_ERROR_NOT_SUPPORTED;
		}
	} else {
		return PSA_ALG_IS_AEAD(alg) ? PSA_ERROR_NOT_SUPPORTED : PSA_ERROR_INVALID_ARGUMENT;
	}

	if ((nonce == NULL) || ((additional_data == NULL) && (additional_data_length != 0U))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if ((additional_data_length > TESSERA_CRYPTO_AEAD_SIZE_MAX) ||
	    (text_length > (TESSERA_CRYPTO_AEAD_SIZE_MAX - additional_data_length))) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	aead->slot = crypto_interface_symmetric_slot(key);
	aead->nonce = nonce;
	aead->nonce_length = nonce_length;
	aead->additional_data = additional_data;
	aead->additional_data_length = additional_data_length;
	aead->tag_length = CRYPTO_INTERFACE_TAG_SIZE;

	return PSA_SUCCESS;
}

/**
 * @brief Mode and MAC length of a MAC algorithm with a key of a symmetric key slot.
 *
 * @param alg MAC algorithm: CMAC or HMAC-SHA-256, full length.
 * @param input Message.
 * @param input_length Length of the message.
 * @param[out] mode Mode of the key.
 * @param[out] mac_length Length of the MAC.
 *
 * @retval PSA_SUCCESS                Valid.
 * @retval PSA_ERROR_INVALID_ARGUMENT Not a MAC algorithm, or no message buffer.
 * @retval PSA_ERROR_NOT_SUPPORTED    Another MAC algorithm or length, or a message of 0 bytes or
 *                                    longer than TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX.
 */
static psa_status_t crypto_interface_symmetric_mac(psa_algorithm_t alg, const uint8_t *input,
						   size_t input_length,
						   enum stsafe_a120_symmetric_key_mode *mode,
						   size_t *mac_length)
{
	if (alg == PSA_ALG_CMAC) {
		*mode = STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC;
		*mac_length = CRYPTO_INTERFACE_TAG_SIZE;
	} else if (alg == PSA_ALG_HMAC(PSA_ALG_SHA_256)) {
		*mode = STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC;
		*mac_length = CRYPTO_INTERFACE_HMAC_SIZE;
	} else {
		return PSA_ALG_IS_MAC(alg) ? PSA_ERROR_NOT_SUPPORTED : PSA_ERROR_INVALID_ARGUMENT;
	}

	if (input == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if ((input_length == 0U) || (input_length > TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return PSA_SUCCESS;
}

/**
 * @brief Initialise the PSA engine of the local keys. As psa_crypto_init().
 *
 * Call it before any operation on local keys, random numbers or hashes. It may be called again.
 *
 * @retval PSA_SUCCESS Initialised.
 * @retval other       As psa_crypto_init().
 */
psa_status_t tessera_crypto_init(void)
{
	return psa_crypto_init();
}

/**
 * @brief Generate a key. As psa_generate_key().
 *
 * A key of the secure element: lifetime TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120, identifier
 * TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(1 to 4), type
 * PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1) of 256, 384 or 521 bits, usage
 * PSA_KEY_USAGE_SIGN_HASH (verification accepted), algorithm none or randomized ECDSA.
 *
 * @param attributes Attributes of the key: a volatile local key, or a key of the secure element.
 * @param[out] key Identifier of the key.
 *
 * @retval PSA_SUCCESS                Generated.
 * @retval PSA_ERROR_ALREADY_EXISTS   The slot holds a key: destroy it first.
 * @retval PSA_ERROR_NOT_PERMITTED    The device key, or a unit that is not paired.
 * @retval PSA_ERROR_INVALID_ARGUMENT A key of the secure element without the identifier of a
 *                                    slot.
 * @retval PSA_ERROR_NOT_SUPPORTED    A persistent local key, a key of another location, or a key
 *                                    of the secure element of other attributes.
 * @retval other                      As psa_generate_key(), or common to the operations of the
 *                                    secure element (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_generate_key(const psa_key_attributes_t *attributes, psa_key_id_t *key)
{
	if ((attributes == NULL) || (key == NULL)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	switch (crypto_interface_destination_of(attributes)) {
	case CRYPTO_INTERFACE_DESTINATION_LOCAL:
		return psa_generate_key(attributes, key);
	case CRYPTO_INTERFACE_DESTINATION_SECURE_ELEMENT:
		return crypto_interface_generate_private_key(attributes, key);
	case CRYPTO_INTERFACE_DESTINATION_REFUSED:
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}
}

/**
 * @brief Import a key. As psa_import_key().
 *
 * A key of the secure element: lifetime TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120, and either
 * - identifier TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0 to 15), and one of the types, sizes,
 *   algorithms and usages of the symmetric key slots (see @ref crypto_interface); or
 * - identifier TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0 to 15), type
 *   PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1) of 256, 384 or 521 bits, an uncompressed
 *   point as key material, usages among VERIFY_HASH, VERIFY_MESSAGE and EXPORT, algorithm none or
 *   ECDSA. The point is checked on the local PSA engine before it is written.
 * The bits may be 0: the length of the key material gives them.
 *
 * @param attributes Attributes of the key: a volatile local key, or a key of the secure element.
 * @param data Key material, in the format of psa_import_key().
 * @param data_length Length of the key material.
 * @param[out] key Identifier of the key.
 *
 * @retval PSA_SUCCESS                Imported.
 * @retval PSA_ERROR_ALREADY_EXISTS   The slot or entry holds a key: destroy it first.
 * @retval PSA_ERROR_NOT_PERMITTED    The slot does not take keys in plaintext: the secure element
 *                                    is not configured; or a trusted key and a unit that is not
 *                                    paired.
 * @retval PSA_ERROR_INVALID_ARGUMENT A key of the secure element without the identifier of a slot,
 *                                    volatile, without key material, whose bits are not those of
 *                                    the key material, or not a point of its curve.
 * @retval PSA_ERROR_NOT_SUPPORTED    A persistent local key, a key of another location, a private
 *                                    key slot, or attributes that the slot or entry does not
 *                                    take.
 * @retval other                      As psa_import_key(), or common to the operations of the
 *                                    secure element (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
				       size_t data_length, psa_key_id_t *key)
{
	if ((attributes == NULL) || (key == NULL)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	switch (crypto_interface_destination_of(attributes)) {
	case CRYPTO_INTERFACE_DESTINATION_LOCAL:
		return psa_import_key(attributes, data, data_length, key);
	case CRYPTO_INTERFACE_DESTINATION_SECURE_ELEMENT:
		return crypto_interface_import_secure_element_key(attributes, data, data_length,
								  key);
	case CRYPTO_INTERFACE_DESTINATION_REFUSED:
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}
}

/**
 * @brief Export a public key. As psa_export_key(), restricted to public keys.
 *
 * A trusted public key comes from its entry in the secure element.
 *
 * @param key Identifier of a public key.
 * @param[out] data Key material, in the format of psa_export_key().
 * @param data_size Size of the buffer.
 * @param[out] data_length Length of the key material.
 *
 * @retval PSA_SUCCESS             Exported.
 * @retval PSA_ERROR_NOT_PERMITTED A private or secret key: never exported.
 * @retval other                   As psa_export_key().
 */
psa_status_t tessera_crypto_export_key(psa_key_id_t key, uint8_t *data, size_t data_size,
				       size_t *data_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_type_t type;
	psa_status_t status;

	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
	case CRYPTO_INTERFACE_SLOT_SYMMETRIC:
		/* The private and secret keys never leave the secure element. */
		return PSA_ERROR_NOT_PERMITTED;
	case CRYPTO_INTERFACE_SLOT_TRUSTED:
		return crypto_interface_export_trusted_key(key, data, data_size, data_length);
	case CRYPTO_INTERFACE_SLOT_NONE:
	default:
		break;
	}

	status = psa_get_key_attributes(key, &attributes);
	type = psa_get_key_type(&attributes);
	psa_reset_key_attributes(&attributes);
	if (status != PSA_SUCCESS) {
		return status;
	}

	/* No private or secret key leaves the service, whatever its usage flags. */
	if (!PSA_KEY_TYPE_IS_PUBLIC_KEY(type)) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	return psa_export_key(key, data, data_size, data_length);
}

/**
 * @brief Export the public key of a key pair, or a public key. As psa_export_public_key().
 *
 * The public key of a key of the secure element comes from the data zone of its slot, or from the
 * entry of a trusted public key.
 *
 * @param key Identifier of the key.
 * @param[out] data Public key, in the format of psa_export_public_key().
 * @param data_size Size of the buffer.
 * @param[out] data_length Length of the public key.
 *
 * @retval PSA_SUCCESS             Exported.
 * @retval PSA_ERROR_NOT_SUPPORTED The device key: read its certificate.
 * @retval PSA_ERROR_DATA_CORRUPT  The record of the key in its zone is not consistent.
 * @retval other                   As psa_export_public_key(), or common to the operations of the
 *                                 secure element (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_export_public_key(psa_key_id_t key, uint8_t *data, size_t data_size,
					      size_t *data_length)
{
	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_NONE:
		return psa_export_public_key(key, data, data_size, data_length);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		if (key == TESSERA_CRYPTO_KEY_ID_DEVICE) {
			/* Its public key is in the device certificate. */
			return PSA_ERROR_NOT_SUPPORTED;
		}
		return crypto_module_export_public_key(crypto_interface_private_slot(key), data,
						       data_size, data_length);
	case CRYPTO_INTERFACE_SLOT_TRUSTED:
		return crypto_interface_export_trusted_key(key, data, data_size, data_length);
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}
}

/**
 * @brief Destroy a key. As psa_destroy_key().
 *
 * A key of a private key slot is destroyed for the service: its record is erased, and its key
 * pair stays in the secure element, unused, until the next generation in the slot. A key of a
 * symmetric key slot is erased from the secure element.
 *
 * @param key Identifier of the key.
 *
 * @retval PSA_SUCCESS              Destroyed.
 * @retval PSA_ERROR_INVALID_HANDLE The slot or entry holds no key.
 * @retval PSA_ERROR_NOT_PERMITTED  The device key, or a locked key of a symmetric key slot.
 * @retval other                   As psa_destroy_key(), or common to the operations of the secure
 *                                 element (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_destroy_key(psa_key_id_t key)
{
	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_NONE:
		return psa_destroy_key(key);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		if (key == TESSERA_CRYPTO_KEY_ID_DEVICE) {
			return PSA_ERROR_NOT_PERMITTED;
		}
		return crypto_module_destroy_key(crypto_interface_private_slot(key));
	case CRYPTO_INTERFACE_SLOT_SYMMETRIC:
		return crypto_module_destroy_symmetric_key(crypto_interface_symmetric_slot(key));
	case CRYPTO_INTERFACE_SLOT_TRUSTED:
		return crypto_module_destroy_trusted_key(crypto_interface_trusted_entry(key));
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}
}

/**
 * @brief Read the attributes of a key. As psa_get_key_attributes().
 *
 * A key of a private key slot: its identifier, lifetime TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120,
 * a NIST key pair of its size, usage PSA_KEY_USAGE_SIGN_HASH, algorithm
 * PSA_ALG_ECDSA(PSA_ALG_ANY_HASH). A key of a symmetric key slot: its identifier, the same
 * lifetime, and the type, size, usages and algorithm of its slot; a key written by other means
 * with a shorter tag or MAC has the shortened algorithm (PSA_ALG_AEAD_WITH_SHORTENED_TAG,
 * PSA_ALG_AT_LEAST_THIS_LENGTH_MAC). A trusted public key: its identifier, the same lifetime, a
 * NIST public key of its size, usages PSA_KEY_USAGE_VERIFY_HASH and PSA_KEY_USAGE_VERIFY_MESSAGE,
 * algorithm PSA_ALG_ECDSA(PSA_ALG_ANY_HASH).
 *
 * @param key Identifier of the key.
 * @param[out] attributes Attributes of the key. Free them with psa_reset_key_attributes().
 *
 * @retval PSA_SUCCESS Read.
 * @retval other       As psa_get_key_attributes(), or common to the operations of the secure
 *                     element (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_get_key_attributes(psa_key_id_t key, psa_key_attributes_t *attributes)
{
	size_t bits = 0;
	psa_status_t status;

	if (attributes == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_NONE:
		return psa_get_key_attributes(key, attributes);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		break;
	case CRYPTO_INTERFACE_SLOT_SYMMETRIC:
		return crypto_interface_symmetric_attributes(key, attributes);
	case CRYPTO_INTERFACE_SLOT_TRUSTED:
		return crypto_interface_trusted_attributes(key, attributes);
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}

	status = crypto_module_get_key(crypto_interface_private_slot(key), &bits);
	if (status != PSA_SUCCESS) {
		return status;
	}

	*attributes = psa_key_attributes_init();
	psa_set_key_id(attributes, key);
	psa_set_key_lifetime(attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(attributes, bits);
	psa_set_key_usage_flags(attributes, PSA_KEY_USAGE_SIGN_HASH);
	psa_set_key_algorithm(attributes, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));

	return PSA_SUCCESS;
}

/**
 * @brief Sign a hash. As psa_sign_hash().
 *
 * A key of the secure element signs with randomized ECDSA: PSA_ALG_ECDSA(hash) with a hash of the
 * length of that algorithm, or PSA_ALG_ECDSA_ANY with a hash of 1 to 64 bytes.
 *
 * @param key Identifier of the key.
 * @param alg Signature algorithm.
 * @param hash Hash to sign.
 * @param hash_length Length of the hash.
 * @param[out] signature Signature.
 * @param signature_size Size of the buffer.
 * @param[out] signature_length Length of the signature.
 *
 * @retval PSA_SUCCESS Signed.
 * @retval other       As psa_sign_hash(), or common to the operations of the secure element (see
 *                     @ref crypto_interface).
 */
psa_status_t tessera_crypto_sign_hash(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
				      size_t hash_length, uint8_t *signature, size_t signature_size,
				      size_t *signature_length)
{
	psa_algorithm_t hash_alg;

	switch (crypto_interface_slot_of(key)) {
	case CRYPTO_INTERFACE_SLOT_NONE:
		return psa_sign_hash(key, alg, hash, hash_length, signature, signature_size,
				     signature_length);
	case CRYPTO_INTERFACE_SLOT_PRIVATE:
		break;
	default:
		return PSA_ERROR_NOT_SUPPORTED;
	}

	/* The policy of the keys of the secure element: randomized ECDSA. */
	if (!PSA_ALG_IS_RANDOMIZED_ECDSA(alg)) {
		return PSA_ERROR_NOT_PERMITTED;
	}

	hash_alg = PSA_ALG_SIGN_GET_HASH(alg);
	if ((hash_alg == PSA_ALG_ANY_HASH) || (hash == NULL) || (hash_length == 0U) ||
	    (hash_length > CRYPTO_INTERFACE_HASH_SIZE_MAX) ||
	    ((hash_alg != PSA_ALG_NONE) && (hash_length != PSA_HASH_LENGTH(hash_alg)))) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	return crypto_module_sign_digest(crypto_interface_private_slot(key), hash, hash_length,
					 signature, signature_size, signature_length);
}

/**
 * @brief Verify the signature of a hash. As psa_verify_hash().
 *
 * A trusted public key verifies ECDSA signatures (PSA_ALG_ECDSA(hash), deterministic or not, or
 * PSA_ALG_ECDSA_ANY) on the local PSA engine: its public key is read from the secure element
 * first. A key of a private key slot does not verify: import its public key as a local key.
 *
 * @param key Identifier of the key.
 * @param alg Signature algorithm.
 * @param hash Signed hash.
 * @param hash_length Length of the hash.
 * @param signature Signature.
 * @param signature_length Length of the signature.
 *
 * @retval PSA_SUCCESS                 Valid signature.
 * @retval PSA_ERROR_INVALID_SIGNATURE Wrong signature.
 * @retval other                       As psa_verify_hash(), or common to the operations of the
 *                                     secure element (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_verify_hash(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
					size_t hash_length, const uint8_t *signature,
					size_t signature_length)
{
	if (crypto_interface_slot_of(key) == CRYPTO_INTERFACE_SLOT_TRUSTED) {
		return crypto_interface_verify_with_trusted_key(key, alg, hash, hash_length,
								signature, signature_length);
	}
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_verify_hash(key, alg, hash, hash_length, signature, signature_length);
}

/**
 * @brief Encrypt with a cipher. As psa_cipher_encrypt().
 *
 * A key of a symmetric key slot: PSA_ALG_ECB_NO_PADDING only (another cipher algorithm:
 * PSA_ERROR_NOT_PERMITTED), whole blocks of one frame.
 *
 * @param key Identifier of the key.
 * @param alg Cipher algorithm.
 * @param input Plaintext.
 * @param input_length Length of the plaintext.
 * @param[out] output Initial value, if the algorithm has one, then the ciphertext.
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the output.
 *
 * @retval PSA_SUCCESS Encrypted.
 * @retval other       As psa_cipher_encrypt(), or common to the operations of the secure element
 *                     (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_cipher_encrypt(psa_key_id_t key, psa_algorithm_t alg,
					   const uint8_t *input, size_t input_length,
					   uint8_t *output, size_t output_size,
					   size_t *output_length)
{
	if (crypto_interface_slot_of(key) == CRYPTO_INTERFACE_SLOT_SYMMETRIC) {
		return crypto_interface_symmetric_cipher(key, alg, true, input, input_length,
							 output, output_size, output_length);
	}
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_cipher_encrypt(key, alg, input, input_length, output, output_size,
				  output_length);
}

/**
 * @brief Decrypt with a cipher. As psa_cipher_decrypt().
 *
 * A key of a symmetric key slot: as tessera_crypto_cipher_encrypt().
 *
 * @param key Identifier of the key.
 * @param alg Cipher algorithm.
 * @param input Initial value, if the algorithm has one, then the ciphertext.
 * @param input_length Length of the input.
 * @param[out] output Plaintext.
 * @param output_size Size of the buffer.
 * @param[out] output_length Length of the plaintext.
 *
 * @retval PSA_SUCCESS Decrypted.
 * @retval other       As psa_cipher_decrypt(), or common to the operations of the secure element
 *                     (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_cipher_decrypt(psa_key_id_t key, psa_algorithm_t alg,
					   const uint8_t *input, size_t input_length,
					   uint8_t *output, size_t output_size,
					   size_t *output_length)
{
	if (crypto_interface_slot_of(key) == CRYPTO_INTERFACE_SLOT_SYMMETRIC) {
		return crypto_interface_symmetric_cipher(key, alg, false, input, input_length,
							 output, output_size, output_length);
	}
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_cipher_decrypt(key, alg, input, input_length, output, output_size,
				  output_length);
}

/**
 * @brief Encrypt and authenticate. As psa_aead_encrypt().
 *
 * A key of a symmetric key slot: PSA_ALG_CCM with a nonce of 13 bytes, or PSA_ALG_GCM with a
 * nonce of 12 bytes; at most TESSERA_CRYPTO_AEAD_SIZE_MAX bytes of additional data and plaintext.
 *
 * @param key Identifier of the key.
 * @param alg AEAD algorithm.
 * @param nonce Nonce.
 * @param nonce_length Length of the nonce.
 * @param additional_data Data authenticated but not encrypted.
 * @param additional_data_length Length of the additional data.
 * @param plaintext Plaintext.
 * @param plaintext_length Length of the plaintext.
 * @param[out] ciphertext Ciphertext, then the tag.
 * @param ciphertext_size Size of the buffer.
 * @param[out] ciphertext_length Length of the ciphertext and the tag.
 *
 * @retval PSA_SUCCESS Encrypted.
 * @retval other       As psa_aead_encrypt(), or common to the operations of the secure element
 *                     (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_aead_encrypt(psa_key_id_t key, psa_algorithm_t alg,
					 const uint8_t *nonce, size_t nonce_length,
					 const uint8_t *additional_data,
					 size_t additional_data_length, const uint8_t *plaintext,
					 size_t plaintext_length, uint8_t *ciphertext,
					 size_t ciphertext_size, size_t *ciphertext_length)
{
	struct crypto_module_aead aead;
	psa_status_t status;

	if (crypto_interface_slot_of(key) == CRYPTO_INTERFACE_SLOT_SYMMETRIC) {
		status = crypto_interface_symmetric_aead(key, alg, nonce, nonce_length,
							 additional_data, additional_data_length,
							 plaintext_length, &aead);
		if (status != PSA_SUCCESS) {
			return status;
		}
		if ((ciphertext == NULL) || (ciphertext_length == NULL) ||
		    ((plaintext == NULL) && (plaintext_length != 0U))) {
			return PSA_ERROR_INVALID_ARGUMENT;
		}
		if (ciphertext_size < (plaintext_length + aead.tag_length)) {
			return PSA_ERROR_BUFFER_TOO_SMALL;
		}
		status = crypto_module_encrypt_aead(&aead, plaintext, plaintext_length, ciphertext,
						    &ciphertext[plaintext_length]);
		if (status == PSA_SUCCESS) {
			*ciphertext_length = plaintext_length + aead.tag_length;
		}
		return status;
	}
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_aead_encrypt(key, alg, nonce, nonce_length, additional_data,
				additional_data_length, plaintext, plaintext_length, ciphertext,
				ciphertext_size, ciphertext_length);
}

/**
 * @brief Check and decrypt. As psa_aead_decrypt().
 *
 * A key of a symmetric key slot: as tessera_crypto_aead_encrypt().
 *
 * @param key Identifier of the key.
 * @param alg AEAD algorithm.
 * @param nonce Nonce.
 * @param nonce_length Length of the nonce.
 * @param additional_data Data authenticated but not encrypted.
 * @param additional_data_length Length of the additional data.
 * @param ciphertext Ciphertext, then the tag.
 * @param ciphertext_length Length of the ciphertext and the tag.
 * @param[out] plaintext Plaintext.
 * @param plaintext_size Size of the buffer.
 * @param[out] plaintext_length Length of the plaintext.
 *
 * @retval PSA_SUCCESS                 Decrypted.
 * @retval PSA_ERROR_INVALID_SIGNATURE Wrong tag: nothing is returned.
 * @retval other                       As psa_aead_decrypt(), or common to the operations of the
 *                                     secure element (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_aead_decrypt(psa_key_id_t key, psa_algorithm_t alg,
					 const uint8_t *nonce, size_t nonce_length,
					 const uint8_t *additional_data,
					 size_t additional_data_length, const uint8_t *ciphertext,
					 size_t ciphertext_length, uint8_t *plaintext,
					 size_t plaintext_size, size_t *plaintext_length)
{
	struct crypto_module_aead aead;
	size_t text_length;
	psa_status_t status;

	if (crypto_interface_slot_of(key) == CRYPTO_INTERFACE_SLOT_SYMMETRIC) {
		if ((ciphertext == NULL) || (plaintext_length == NULL) ||
		    (ciphertext_length < CRYPTO_INTERFACE_TAG_SIZE)) {
			return PSA_ERROR_INVALID_ARGUMENT;
		}
		text_length = ciphertext_length - CRYPTO_INTERFACE_TAG_SIZE;
		status = crypto_interface_symmetric_aead(key, alg, nonce, nonce_length,
							 additional_data, additional_data_length,
							 text_length, &aead);
		if (status != PSA_SUCCESS) {
			return status;
		}
		if ((plaintext == NULL) && (text_length != 0U)) {
			return PSA_ERROR_INVALID_ARGUMENT;
		}
		if (plaintext_size < text_length) {
			return PSA_ERROR_BUFFER_TOO_SMALL;
		}
		status = crypto_module_decrypt_aead(&aead, ciphertext, text_length,
						    &ciphertext[text_length], plaintext);
		if (status == PSA_SUCCESS) {
			*plaintext_length = text_length;
		}
		return status;
	}
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_aead_decrypt(key, alg, nonce, nonce_length, additional_data,
				additional_data_length, ciphertext, ciphertext_length, plaintext,
				plaintext_size, plaintext_length);
}

/**
 * @brief Compute a MAC. As psa_mac_compute().
 *
 * A key of a symmetric key slot: PSA_ALG_CMAC or PSA_ALG_HMAC(PSA_ALG_SHA_256), over a message of
 * 1 to TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX bytes.
 *
 * @param key Identifier of the key.
 * @param alg MAC algorithm.
 * @param input Message.
 * @param input_length Length of the message.
 * @param[out] mac MAC.
 * @param mac_size Size of the buffer.
 * @param[out] mac_length Length of the MAC.
 *
 * @retval PSA_SUCCESS Computed.
 * @retval other       As psa_mac_compute(), or common to the operations of the secure element
 *                     (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_mac_compute(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
					size_t input_length, uint8_t *mac, size_t mac_size,
					size_t *mac_length)
{
	enum stsafe_a120_symmetric_key_mode mode;
	size_t length = 0;
	psa_status_t status;

	if (crypto_interface_slot_of(key) == CRYPTO_INTERFACE_SLOT_SYMMETRIC) {
		status = crypto_interface_symmetric_mac(alg, input, input_length, &mode, &length);
		if (status != PSA_SUCCESS) {
			return status;
		}
		if ((mac == NULL) || (mac_length == NULL)) {
			return PSA_ERROR_INVALID_ARGUMENT;
		}
		if (mac_size < length) {
			return PSA_ERROR_BUFFER_TOO_SMALL;
		}
		status = crypto_module_compute_mac(crypto_interface_symmetric_slot(key), mode,
						   input, input_length, mac, length);
		if (status == PSA_SUCCESS) {
			*mac_length = length;
		}
		return status;
	}
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_mac_compute(key, alg, input, input_length, mac, mac_size, mac_length);
}

/**
 * @brief Verify a MAC. As psa_mac_verify().
 *
 * A key of a symmetric key slot: as tessera_crypto_mac_compute(), a MAC of full length.
 *
 * @param key Identifier of the key.
 * @param alg MAC algorithm.
 * @param input Message.
 * @param input_length Length of the message.
 * @param mac MAC.
 * @param mac_length Length of the MAC.
 *
 * @retval PSA_SUCCESS                 Valid MAC.
 * @retval PSA_ERROR_INVALID_SIGNATURE Wrong MAC.
 * @retval other                       As psa_mac_verify(), or common to the operations of the
 *                                     secure element (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_mac_verify(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
				       size_t input_length, const uint8_t *mac, size_t mac_length)
{
	enum stsafe_a120_symmetric_key_mode mode;
	size_t length = 0;
	psa_status_t status;

	if (crypto_interface_slot_of(key) == CRYPTO_INTERFACE_SLOT_SYMMETRIC) {
		status = crypto_interface_symmetric_mac(alg, input, input_length, &mode, &length);
		if (status != PSA_SUCCESS) {
			return status;
		}
		if ((mac == NULL) || (mac_length != length)) {
			return PSA_ERROR_INVALID_SIGNATURE;
		}
		return crypto_module_verify_mac(crypto_interface_symmetric_slot(key), mode, input,
						input_length, mac, mac_length);
	}
	if (crypto_interface_is_secure_element_key(key)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}

	return psa_mac_verify(key, alg, input, input_length, mac, mac_length);
}

/**
 * @brief Generate random bytes. As psa_generate_random(): the random generator of the PSA engine,
 * seeded by the entropy source of the system.
 *
 * @param[out] output Random bytes.
 * @param output_size Number of bytes.
 *
 * @retval PSA_SUCCESS Generated.
 * @retval other       As psa_generate_random().
 */
psa_status_t tessera_crypto_generate_random(uint8_t *output, size_t output_size)
{
	return psa_generate_random(output, output_size);
}

/**
 * @brief Compute a hash. As psa_hash_compute().
 *
 * @param alg Hash algorithm.
 * @param input Message.
 * @param input_length Length of the message.
 * @param[out] hash Hash.
 * @param hash_size Size of the buffer.
 * @param[out] hash_length Length of the hash.
 *
 * @retval PSA_SUCCESS Computed.
 * @retval other       As psa_hash_compute().
 */
psa_status_t tessera_crypto_hash_compute(psa_algorithm_t alg, const uint8_t *input,
					 size_t input_length, uint8_t *hash, size_t hash_size,
					 size_t *hash_length)
{
	return psa_hash_compute(alg, input, input_length, hash, hash_size, hash_length);
}
