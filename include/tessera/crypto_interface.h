/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto_interface
 * @brief Crypto service: the cryptographic interface.
 */

#ifndef TESSERA_CRYPTO_INTERFACE_H_
#define TESSERA_CRYPTO_INTERFACE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup crypto_interface Cryptographic interface
 * @ingroup crypto
 * @brief The cryptographic interface of the other modules.
 *
 * The functions have the form of PSA Crypto: PSA types, constants and status codes, with the
 * prefix tessera_crypto_ instead of psa_. The functions of the secure element without a PSA
 * counterpart are part of the same interface. The other modules call this interface only: no
 * psa_ function other than the accessors of psa_key_attributes_t, and neither the driver of the
 * secure element nor STSELib.
 *
 * Keys:
 * - Keys of the secure element (STSAFE-A120): persistent, in its slots. Their lifetime has the
 *   location TESSERA_CRYPTO_KEY_LOCATION_STSAFE_A120, and each slot has a fixed identifier in
 *   the PSA user range (TESSERA_CRYPTO_KEY_ID_*): there is nothing to store about them.
 * - Local keys: volatile, in the PSA engine of the build, with the identifier that it assigns.
 *   They are lost at reset. The interface refuses persistent local keys, so no cryptographic
 *   operation writes flash.
 * - No private or secret key is exported, of the secure element or local: the interface exports
 *   public keys only.
 *
 * Private key slots of the secure element:
 * - Slot 0 holds the device key (TESSERA_CRYPTO_KEY_ID_DEVICE), a NIST P-256 key pair written by
 *   STMicroelectronics, whose public key is in the device certificate: it signs, it is never
 *   generated, exported or destroyed.
 * - Slots 1 to 4 hold the NIST P-256, P-384 or P-521 key pairs that the interface generates. The
 *   secure element gives their public key once: the service keeps it in the data zone of the
 *   slot, read and written with the host session, so a unit must be paired to generate, export
 *   or destroy them.
 * - The keys sign hashes with ECDSA (PSA_ALG_ECDSA(hash) or PSA_ALG_ECDSA_ANY), in the secure
 *   element. To verify a signature, import the public key as a local key.
 *
 * Certificates of the keys of the private key slots: the device certificate of the device key,
 * written by STMicroelectronics, and the certificate that the host imports for a key of slots 1 to
 * 4 (tessera_crypto_import_certificate()), kept after its record in the data zone of the slot.
 * Destroying the key erases its certificate.
 *
 * Trusted public keys (TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(0 to 15)): the NIST P-256, P-384 or P-521
 * public keys of other devices, whose ECDSA signatures the unit verifies. They are kept in a data
 * zone of the secure element that only the paired unit writes, read with the host session, and
 * replaced by destroying them and importing another one. The verification runs on the local PSA
 * engine, in the context of the caller.
 *
 * Data zones (tessera_crypto_read_data_zone(), tessera_crypto_update_data_zone()): two zones of the
 * secure element for the data of the application, read and written with the host session.
 *
 * Symmetric key slots of the secure element (TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(0 to 15)):
 * - A key is imported once into an empty slot, and destroyed to free the slot. Its key material
 *   crosses the I2C bus in plaintext: the secure element does not protect these commands. The
 *   secure element must be configured first (tessera_crypto_configure_secure_element()).
 * - Each key serves one algorithm and its usages: AES-128 or AES-256 with PSA_ALG_ECB_NO_PADDING,
 *   PSA_ALG_CCM or PSA_ALG_GCM (usages ENCRYPT, DECRYPT) or PSA_ALG_CMAC (SIGN_MESSAGE,
 *   VERIFY_MESSAGE); PSA_KEY_TYPE_HMAC of 128 to 256 bits with PSA_ALG_HMAC(PSA_ALG_SHA_256)
 *   (SIGN_MESSAGE, VERIFY_MESSAGE); PSA_KEY_TYPE_DERIVE of 128 to 256 bits with
 *   PSA_ALG_HKDF(PSA_ALG_SHA_256) (DERIVE).
 * - Each operation is one command of one frame: ECB of 16 to TESSERA_CRYPTO_CIPHER_SIZE_MAX bytes
 *   in whole blocks; CCM with a nonce of 13 bytes and GCM with a nonce of 12 bytes, a tag of 16
 *   bytes, and at most TESSERA_CRYPTO_AEAD_SIZE_MAX bytes of additional data and data together;
 *   MACs of messages of 1 to TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX bytes, of full length. Larger
 *   data, other nonces and shorter tags or MACs are refused with PSA_ERROR_NOT_SUPPORTED. The data
 *   and the results cross the I2C bus in plaintext.
 *
 * Operations on local keys, random numbers and hashes run in the context of the caller, on the PSA
 * engine, initialised by tessera_crypto_init(). The engine is thread-safe on the badge (Oberon);
 * on native_sim, the PSA engine of Mbed TLS is not. The algorithms of the local keys are those
 * that the build enables in the PSA engine (PSA_WANT_* options): a module enables those it uses.
 *
 * Multi-part operations (hash, cipher, AEAD, MAC): as the multi-part functions of PSA, for data of
 * any length given in pieces, with an operation object of this interface
 * (tessera_crypto_*_operation_t, initialised with TESSERA_CRYPTO_*_OPERATION_INIT). They take
 * local keys only: the setup with a key of the secure element is refused with
 * PSA_ERROR_NOT_SUPPORTED. An operation that fails must be aborted, as in PSA.
 *
 * Key derivation (tessera_crypto_key_derivation_*): as the key derivation of PSA, from a local
 * secret, or with HKDF-SHA-256 from the secret of a symmetric key slot of the secure element, given
 * as the secret step with tessera_crypto_key_derivation_input_key(). The secure element then
 * derives: the operation keeps the salt and the information, at most
 * TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX bytes together, and each output is one command, at most
 * TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX bytes in all. The output goes to the caller, or into a
 * volatile local key; it crosses the I2C bus in plaintext. Every derivation starts in the PSA
 * engine, so that its algorithm must be there (PSA_WANT_ALG_HKDF), even from a secret of the
 * secure element.
 *
 * Key agreement: ECDH with a local private key only (tessera_crypto_raw_key_agreement(),
 * tessera_crypto_key_derivation_key_agreement()). The keys of the secure element are refused.
 *
 * The operations of the secure element run on the queue of the crypto service, one at a time. A
 * caller waits at most CONFIG_TESSERA_CRYPTO_REQUEST_TIMEOUT_MS for the service and for the
 * operation. The service keeps the secure element powered between close operations and switches it
 * off after CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS.
 *
 * Status codes common to every operation of the secure element:
 * - PSA_ERROR_BAD_STATE: the service is not initialised, or it is stopped: the application is in
 *   the Error state, or stops, reboots or enters System OFF.
 * - PSA_ERROR_COMMUNICATION_FAILURE: the secure element does not answer, its response is
 *   corrupted (wrong CRC, length or R-MAC), or the operation did not end within the timeout. An
 *   operation that the caller gave up on still runs to its end.
 * - PSA_ERROR_HARDWARE_FAILURE: the device is not an STSAFE-A120. STSELib v1.1.11 also reports
 *   a device that does not answer its identification this way.
 * - PSA_ERROR_NOT_PERMITTED: a command that needs the host session is refused: no host keys,
 *   wrong C-MAC, host MAC key blocked, or the host session stopped after refused C-MACs.
 * @{
 */

/** Key location of the STSAFE-A120: a vendor location, "SA". */
#define TESSERA_CRYPTO_KEY_LOCATION_STSAFE_A120                                                    \
	((psa_key_location_t)(PSA_KEY_LOCATION_VENDOR_FLAG | 0x5341U))

/** Lifetime of the keys of the STSAFE-A120: persistent, in the secure element. */
#define TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120                                                    \
	PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(PSA_KEY_PERSISTENCE_DEFAULT,                \
						       TESSERA_CRYPTO_KEY_LOCATION_STSAFE_A120)

/** Last private key slot of the STSAFE-A120. Slot 0 holds the device key. */
#define TESSERA_CRYPTO_PRIVATE_SLOT_LAST 4U

/** Last symmetric key slot of the STSAFE-A120. The first one is 0. */
#define TESSERA_CRYPTO_SYMMETRIC_SLOT_LAST 15U

/** Last trusted public key. The first one is 0. */
#define TESSERA_CRYPTO_TRUSTED_KEY_LAST 15U

/**
 * @brief Identifier of the key of a private key slot of the STSAFE-A120.
 *
 * @param slot Slot, 0 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 */
#define TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(slot) ((psa_key_id_t)(0x00000100U + (slot)))

/**
 * Identifier of the device key: private key slot 0, written by STMicroelectronics, with its
 * certificate in data zone 0.
 */
#define TESSERA_CRYPTO_KEY_ID_DEVICE TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U)

/**
 * @brief Identifier of the key of a symmetric key slot of the STSAFE-A120.
 *
 * @param slot Slot, 0 to TESSERA_CRYPTO_SYMMETRIC_SLOT_LAST.
 */
#define TESSERA_CRYPTO_KEY_ID_SYMMETRIC_SLOT(slot) ((psa_key_id_t)(0x00000200U + (slot)))

/**
 * @brief Identifier of a trusted public key.
 *
 * @param entry Entry, 0 to TESSERA_CRYPTO_TRUSTED_KEY_LAST.
 */
#define TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(entry) ((psa_key_id_t)(0x00000300U + (entry)))

/** Largest device certificate: the size of the data zone that holds it. */
#define TESSERA_CRYPTO_DEVICE_CERTIFICATE_SIZE_MAX 1000U

/** Largest certificate of a key of private key slots 1 to 4: the zone of the slot after the key. */
#define TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX 744U

/** Number of data zones. */
#define TESSERA_CRYPTO_DATA_ZONE_COUNT 2U

/** Size of data zone 0, in bytes. */
#define TESSERA_CRYPTO_DATA_ZONE_0_SIZE 5120U

/**
 * Size of data zone 1, in bytes: the zone of the secure element without its last 16 bytes, which
 * hold the marker of an erase of the user data.
 */
#define TESSERA_CRYPTO_DATA_ZONE_1_SIZE 2928U

/** Most bytes of one read or write of a data zone. */
#define TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX 1000U

/** Multi-part hash operation. As psa_hash_operation_t. */
typedef struct tessera_crypto_hash_operation {
	/** Operation of the PSA engine. */
	psa_hash_operation_t psa;
} tessera_crypto_hash_operation_t;

/** Initial value of a multi-part hash operation. */
#define TESSERA_CRYPTO_HASH_OPERATION_INIT {.psa = PSA_HASH_OPERATION_INIT}

/** Multi-part cipher operation. As psa_cipher_operation_t. */
typedef struct tessera_crypto_cipher_operation {
	/** Operation of the PSA engine. */
	psa_cipher_operation_t psa;
} tessera_crypto_cipher_operation_t;

/** Initial value of a multi-part cipher operation. */
#define TESSERA_CRYPTO_CIPHER_OPERATION_INIT {.psa = PSA_CIPHER_OPERATION_INIT}

/** Multi-part AEAD operation. As psa_aead_operation_t. */
typedef struct tessera_crypto_aead_operation {
	/** Operation of the PSA engine. */
	psa_aead_operation_t psa;
} tessera_crypto_aead_operation_t;

/** Initial value of a multi-part AEAD operation. */
#define TESSERA_CRYPTO_AEAD_OPERATION_INIT {.psa = PSA_AEAD_OPERATION_INIT}

/** Multi-part MAC operation. As psa_mac_operation_t. */
typedef struct tessera_crypto_mac_operation {
	/** Operation of the PSA engine. */
	psa_mac_operation_t psa;
} tessera_crypto_mac_operation_t;

/** Initial value of a multi-part MAC operation. */
#define TESSERA_CRYPTO_MAC_OPERATION_INIT {.psa = PSA_MAC_OPERATION_INIT}

/** Most bytes of salt and information together of a derivation from a secret of the secure element.
 */
#define TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX 128U

/** Most bytes derived in all from a secret of the secure element: the longest response. */
#define TESSERA_CRYPTO_DERIVATION_OUTPUT_SIZE_MAX 751U

/** Most bytes of tessera_crypto_generate_secure_element_random(): one command of the device. */
#define TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX 255U

/**
 * Key derivation operation. As psa_key_derivation_operation_t. The fields are private to the
 * service.
 */
typedef struct tessera_crypto_key_derivation_operation {
	/** Operation of the PSA engine: the derivation from a local secret. */
	psa_key_derivation_operation_t psa;
	/** Algorithm of the derivation, PSA_ALG_NONE for an inactive operation. */
	psa_algorithm_t alg;
	/** A local secret is given: the PSA engine derives. */
	bool local_secret;
	/** The secret is the key of a symmetric key slot: the secure element derives. */
	bool secure_element;
	/** Symmetric key slot of the secret. */
	uint8_t slot;
	/** Salt, then the information, kept until the secret is known. */
	uint8_t input[TESSERA_CRYPTO_DERIVATION_INPUT_SIZE_MAX];
	/** The salt and the information given before the secret do not fit in the input. */
	bool input_too_long;
	/** Length of the salt. */
	size_t salt_length;
	/** Length of the information. */
	size_t info_length;
	/** The information is given. */
	bool info_given;
	/** Bytes output by the secure element so far. */
	size_t position;
	/** Capacity of the derivation in the secure element: bytes that may still be output. */
	size_t capacity;
} tessera_crypto_key_derivation_operation_t;

/** Initial value of a key derivation operation. */
#define TESSERA_CRYPTO_KEY_DERIVATION_OPERATION_INIT {.psa = PSA_KEY_DERIVATION_OPERATION_INIT}

/** Longest data of a cipher operation with a key of a symmetric key slot: 46 blocks. */
#define TESSERA_CRYPTO_CIPHER_SIZE_MAX 736U

/**
 * Most bytes of additional data and data together of an AEAD operation with a key of a symmetric
 * key slot.
 */
#define TESSERA_CRYPTO_AEAD_SIZE_MAX 700U

/** Longest message of a MAC operation with a key of a symmetric key slot. */
#define TESSERA_CRYPTO_MAC_MESSAGE_SIZE_MAX 255U

/**
 * @brief Initialise the PSA engine of the local keys. As psa_crypto_init().
 *
 * Call it before any operation on local keys, random numbers or hashes. It may be called again.
 *
 * @retval PSA_SUCCESS Initialised.
 * @retval other       As psa_crypto_init().
 */
psa_status_t tessera_crypto_init(void);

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
psa_status_t tessera_crypto_generate_key(const psa_key_attributes_t *attributes, psa_key_id_t *key);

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
				       size_t data_length, psa_key_id_t *key);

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
				       size_t *data_length);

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
					      size_t *data_length);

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
psa_status_t tessera_crypto_destroy_key(psa_key_id_t key);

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
psa_status_t tessera_crypto_get_key_attributes(psa_key_id_t key, psa_key_attributes_t *attributes);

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
				      size_t *signature_length);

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
					size_t signature_length);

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
					   size_t *output_length);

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
					   size_t *output_length);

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
					 size_t ciphertext_size, size_t *ciphertext_length);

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
					 size_t plaintext_size, size_t *plaintext_length);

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
					size_t *mac_length);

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
				       size_t input_length, const uint8_t *mac, size_t mac_length);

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
psa_status_t tessera_crypto_generate_random(uint8_t *output, size_t output_size);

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
					 size_t *hash_length);

/**
 * @brief Read the certificate of a key of a private key slot, in DER.
 *
 * The device certificate (TESSERA_CRYPTO_KEY_ID_DEVICE): the X.509 certificate of the device key,
 * written by STMicroelectronics in data zone 0. The host checks it against the certificate
 * authority of STMicroelectronics, then a challenge signed by the device key
 * (tessera_crypto_sign_hash() with TESSERA_CRYPTO_KEY_ID_DEVICE): the badge holds a genuine
 * STSAFE-A120. A key of slots 1 to 4: the certificate imported for it, read with the host session.
 *
 * @param key Identifier of a key of a private key slot.
 * @param[out] certificate Certificate.
 * @param size Size of the buffer: at most TESSERA_CRYPTO_DEVICE_CERTIFICATE_SIZE_MAX, or
 *             TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX for a key of slots 1 to 4, is needed.
 * @param[out] length Length of the certificate.
 *
 * @retval PSA_SUCCESS                Read.
 * @retval PSA_ERROR_NOT_SUPPORTED    Not a key of a private key slot.
 * @retval PSA_ERROR_INVALID_ARGUMENT No buffer or no length.
 * @retval PSA_ERROR_INVALID_HANDLE   The slot holds no key.
 * @retval PSA_ERROR_DOES_NOT_EXIST   No certificate imported for the key.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The buffer is too small.
 * @retval PSA_ERROR_DATA_CORRUPT     Zone 0 does not start with a DER certificate, or the record of
 *                                    the key is not consistent.
 * @retval other                      Status common to every operation (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_read_certificate(psa_key_id_t key, uint8_t *certificate, size_t size,
					     size_t *length);

/**
 * @brief Import the certificate of a key of private key slots 1 to 4: a DER certificate, written
 * after the record of the key with the host session, in place of the previous one.
 *
 * The service does not parse the certificate: the host checks that it certifies the public key of
 * the key (tessera_crypto_export_public_key()).
 *
 * @param key Identifier of a key of private key slots 1 to 4.
 * @param certificate Certificate: a DER SEQUENCE of its whole length.
 * @param length Length of the certificate, at most TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX.
 *
 * @retval PSA_SUCCESS                Imported.
 * @retval PSA_ERROR_NOT_PERMITTED    The device key, whose certificate is written for good; or a
 *                                    unit that is not paired.
 * @retval PSA_ERROR_NOT_SUPPORTED    Not a key of a private key slot.
 * @retval PSA_ERROR_INVALID_ARGUMENT No certificate, too long, or not a DER SEQUENCE of its length.
 * @retval PSA_ERROR_INVALID_HANDLE   The slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT     The record of the key is not consistent.
 * @retval other                      Status common to every operation (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_import_certificate(psa_key_id_t key, const uint8_t *certificate,
					       size_t length);

/**
 * @brief Read bytes of a data zone, with the host session.
 *
 * @param zone Data zone, 0 to TESSERA_CRYPTO_DATA_ZONE_COUNT - 1.
 * @param offset Offset of the first byte in the zone.
 * @param[out] buffer Bytes read.
 * @param length Number of bytes, 1 to TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX, inside the zone.
 *
 * @retval PSA_SUCCESS                Read.
 * @retval PSA_ERROR_INVALID_ARGUMENT No such zone, no buffer, or a length out of range or beyond
 *                                    the end of the zone.
 * @retval other                      Status common to every operation (see @ref crypto_interface):
 *                                    PSA_ERROR_NOT_PERMITTED for a unit that is not paired.
 */
psa_status_t tessera_crypto_read_data_zone(uint8_t zone, size_t offset, uint8_t *buffer,
					   size_t length);

/**
 * @brief Write bytes of a data zone, with the host session.
 *
 * Up to one frame of the secure element (743 bytes) the write is atomic. A longer one takes two
 * commands, each atomic: a failure may leave the first one written.
 *
 * @param zone Data zone, 0 to TESSERA_CRYPTO_DATA_ZONE_COUNT - 1.
 * @param offset Offset of the first byte in the zone.
 * @param data Bytes to write.
 * @param length Number of bytes, 1 to TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX, inside the zone.
 *
 * @retval PSA_SUCCESS Written.
 * @retval other       As tessera_crypto_read_data_zone().
 */
psa_status_t tessera_crypto_update_data_zone(uint8_t zone, size_t offset, const uint8_t *data,
					     size_t length);

/**
 * @brief Pair the secure element with the unit: write the host keys of the provisioning data in
 * it, then check them.
 *
 * For production, once per unit, in a trusted environment: the host keys cross the I2C bus in
 * plaintext, and the secure element accepts them once.
 *
 * @retval PSA_SUCCESS              Paired: the secure element holds the host keys of the unit.
 * @retval PSA_ERROR_DOES_NOT_EXIST No host keys in the provisioning data.
 * @retval PSA_ERROR_ALREADY_EXISTS The secure element already holds host keys. Nothing is written.
 * @retval PSA_ERROR_NOT_PERMITTED  The secure element forbids writing host keys in plaintext, or
 *                                  refuses the C-MAC of the check.
 * @retval other                    Status common to every operation (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_pair_secure_element(void);

/**
 * @brief Check that the secure element is paired with the unit: an Echo authenticated by the host
 * session.
 *
 * A secure element paired with other keys refuses the C-MAC; each refusal counts towards the
 * block of its host MAC key.
 *
 * @retval PSA_SUCCESS              Paired.
 * @retval PSA_ERROR_DOES_NOT_EXIST No host keys in the provisioning data, or none in the secure
 *                                  element: not paired.
 * @retval PSA_ERROR_NOT_PERMITTED  The secure element refuses the C-MAC (paired with other keys,
 *                                  or host MAC key blocked), its host keys are not AES-128, or the
 *                                  host session stopped after refused C-MACs.
 * @retval other                    Status common to every operation (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_check_secure_element_pairing(void);

/**
 * @brief Configure the paired secure element for the service, for good: allow the import of keys
 * in plaintext into every symmetric key slot, and restrict the update of the data zones that the
 * service writes (zones 1 to 4 and 9 to 11) to the host session.
 *
 * For production, once per unit, after tessera_crypto_pair_secure_element(): neither change can be
 * undone, and a zone restricted to the host session is updated only by a paired unit. A unit
 * already configured, or configured in part, is configured again without harm. Waits up to 10 s.
 *
 * @retval PSA_SUCCESS              Configured.
 * @retval PSA_ERROR_DOES_NOT_EXIST The unit is not paired: no host keys in the provisioning data,
 *                                  or none in the secure element. Nothing is changed.
 * @retval PSA_ERROR_NOT_PERMITTED  The secure element refuses the C-MAC of the pairing check, or
 *                                  a slot or a zone can no longer take the configuration: changed
 *                                  otherwise before.
 * @retval other                    Status common to every operation (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_configure_secure_element(void);

/**
 * @brief Generate random bytes with the random number generator of the secure element.
 *
 * The generator of the STSAFE-A120, not the one of the PSA engine
 * (tessera_crypto_generate_random()): a second source, to mix with the first one into a secret that
 * does not depend on one generator alone. One command of the secure element, which needs no
 * pairing. The bytes cross the I2C bus in plaintext.
 *
 * @param[out] output Random bytes.
 * @param output_size Number of bytes, 1 to TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX.
 *
 * @retval PSA_SUCCESS                Generated.
 * @retval PSA_ERROR_INVALID_ARGUMENT No output, or a size out of range.
 * @retval other                      Status common to every operation (see @ref crypto_interface).
 */
psa_status_t tessera_crypto_generate_secure_element_random(uint8_t *output, size_t output_size);

/*
 * Multi-part operations, on local keys. Each function is that of PSA of the same name, with the
 * operation object of this interface; the status codes are those of PSA, and
 * PSA_ERROR_NOT_SUPPORTED for a setup with a key of the secure element.
 */

/**
 * @brief Start a multi-part hash. As psa_hash_setup().
 *
 * @param operation Inactive operation.
 * @param alg Hash algorithm.
 *
 * @return As psa_hash_setup().
 */
psa_status_t tessera_crypto_hash_setup(tessera_crypto_hash_operation_t *operation,
				       psa_algorithm_t alg);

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
					const uint8_t *input, size_t input_length);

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
					size_t hash_size, size_t *hash_length);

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
					const uint8_t *hash, size_t hash_length);

/**
 * @brief Abort a hash. As psa_hash_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_hash_abort().
 */
psa_status_t tessera_crypto_hash_abort(tessera_crypto_hash_operation_t *operation);

/**
 * @brief Copy a hash in progress. As psa_hash_clone().
 *
 * @param source_operation Active operation.
 * @param target_operation Inactive operation, the copy.
 *
 * @return As psa_hash_clone().
 */
psa_status_t tessera_crypto_hash_clone(const tessera_crypto_hash_operation_t *source_operation,
				       tessera_crypto_hash_operation_t *target_operation);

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
						 psa_key_id_t key, psa_algorithm_t alg);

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
						 psa_key_id_t key, psa_algorithm_t alg);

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
					       uint8_t *iv, size_t iv_size, size_t *iv_length);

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
					  const uint8_t *iv, size_t iv_length);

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
					  size_t *output_length);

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
					  size_t *output_length);

/**
 * @brief Abort a cipher operation. As psa_cipher_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_cipher_abort().
 */
psa_status_t tessera_crypto_cipher_abort(tessera_crypto_cipher_operation_t *operation);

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
					       psa_key_id_t key, psa_algorithm_t alg);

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
					       psa_key_id_t key, psa_algorithm_t alg);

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
					     size_t additional_data_length,
					     size_t plaintext_length);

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
						size_t *nonce_length);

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
					   const uint8_t *nonce, size_t nonce_length);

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
					   const uint8_t *input, size_t input_length);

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
					size_t output_size, size_t *output_length);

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
					size_t *tag_length);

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
					size_t tag_length);

/**
 * @brief Abort an AEAD operation. As psa_aead_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_aead_abort().
 */
psa_status_t tessera_crypto_aead_abort(tessera_crypto_aead_operation_t *operation);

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
					   psa_key_id_t key, psa_algorithm_t alg);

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
					     psa_key_id_t key, psa_algorithm_t alg);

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
				       const uint8_t *input, size_t input_length);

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
					    size_t mac_size, size_t *mac_length);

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
					      const uint8_t *mac, size_t mac_length);

/**
 * @brief Abort a MAC operation. As psa_mac_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_mac_abort().
 */
psa_status_t tessera_crypto_mac_abort(tessera_crypto_mac_operation_t *operation);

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
				    psa_algorithm_t alg);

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
	const tessera_crypto_key_derivation_operation_t *operation, size_t *capacity);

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
					   size_t capacity);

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
					  size_t data_length);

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
					psa_key_derivation_step_t step, psa_key_id_t key);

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
	psa_key_id_t private_key, const uint8_t *peer_key, size_t peer_key_length);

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
					   uint8_t *output, size_t output_length);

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
					 psa_key_id_t *key);

/**
 * @brief Abort a key derivation, and erase what the operation keeps. As
 * psa_key_derivation_abort().
 *
 * @param operation Operation, in any state.
 *
 * @return As psa_key_derivation_abort().
 */
psa_status_t
tessera_crypto_key_derivation_abort(tessera_crypto_key_derivation_operation_t *operation);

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
					      size_t *output_length);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_CRYPTO_INTERFACE_H_ */
