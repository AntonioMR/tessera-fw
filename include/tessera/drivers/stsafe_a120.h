/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief STSAFE-A120 driver: public interface.
 */

#ifndef TESSERA_DRIVERS_STSAFE_A120_H_
#define TESSERA_DRIVERS_STSAFE_A120_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup stsafe_a120 STSAFE-A120 driver
 * @ingroup drivers_layer
 * @brief The secure element of STMicroelectronics on I2C (devicetree compatible "st,stsafe-a120"),
 * through STSELib, the STSAFE-A middleware of STMicroelectronics.
 *
 * - Power: the supply of the device is switched by device runtime power management. Each call
 *   powers the device and switches it off again, unless the caller holds a
 *   pm_device_runtime_get() reference, which keeps it powered between calls. A power-up takes at
 *   least the supply rise time and tI2C_READY (21 ms), and waits for the discharge of the
 *   previous power-off. Without runtime power management the device is always powered.
 * - Identification: the first call after boot identifies the device and reads the access
 *   conditions of its commands. Device initialisation does no I2C transfer. When the
 *   identification fails, the call returns its error and the next call tries again.
 * - Timing: each call waits for the responses of the device, which it polls: from 2 ms for Echo to
 *   about 25 ms for a Read.
 * - Concurrency: the calls on one device are serialised.
 * - Host session: the device and the unit share two host keys (AES-128), written in the device
 *   once by stsafe_a120_pair(). The commands that the access conditions of the device protect
 *   carry a MAC computed with the host MAC key (C-MAC) and a MAC sequence counter, and their
 *   responses a MAC of the device (R-MAC); their data may be encrypted with the host cipher key.
 *   The keys come from the provisioning data (PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS): they
 *   are read at the start of each call and erased at its end. The first call after boot reads the
 *   counter of the device; the driver reads it again after any failed call. After
 *   CONFIG_TESSERA_STSAFE_A120_C_MAC_REFUSAL_LIMIT C-MACs refused in a row, the driver sends no
 *   C-MAC until the next boot: the device blocks its host MAC key after 50.
 *
 * Errors common to every call:
 * - -EIO: the device does not answer after every retry, a bus error, or the device reports an
 *   error other than those of each call.
 * - -EBADMSG: a response is corrupted: wrong CRC, inconsistent length, or wrong R-MAC.
 * - -ENODEV: the device is not an STSAFE-A120. STSELib v1.1.11 also reports this error when the
 *   device does not answer its identification.
 * - -EACCES: a command that needs the host session is refused: no session (no host keys in the
 *   provisioning data, device not paired, or session stopped after refused C-MACs), wrong C-MAC,
 *   or host MAC key blocked.
 * @{
 */

/** Largest message of stsafe_a120_echo(), in bytes: the limit of STSELib for the STSAFE-A120. */
#define STSAFE_A120_ECHO_SIZE_MAX 750U

/** Size of the serial number of the device, in bytes. */
#define STSAFE_A120_SERIAL_NUMBER_SIZE 11U

/** Most random bytes of one stsafe_a120_generate_random(): one Generate Random command. */
#define STSAFE_A120_RANDOM_SIZE_MAX 255U

/** Data zone that holds the device certificate. */
#define STSAFE_A120_CERTIFICATE_ZONE 0U

/** Private key slot of the device key, whose certificate is in the certificate zone. */
#define STSAFE_A120_DEVICE_KEY_SLOT 0U

/** Ephemeral private key slot, for key establishment. */
#define STSAFE_A120_EPHEMERAL_KEY_SLOT 0xffU

/** Number of private key slots of the device: 0 to 4, and the ephemeral slot. */
#define STSAFE_A120_PRIVATE_KEY_SLOT_COUNT 6U

/** Largest public key: an uncompressed NIST P-521 point, 0x04 then X and Y of 66 bytes. */
#define STSAFE_A120_PUBLIC_KEY_SIZE_MAX 133U

/** Largest signature: R and S of NIST P-521, 66 bytes each. */
#define STSAFE_A120_SIGNATURE_SIZE_MAX 132U

/** Curve of a key pair of a private key slot. */
enum stsafe_a120_curve {
	/** NIST P-256. */
	STSAFE_A120_CURVE_NIST_P256,
	/** NIST P-384. */
	STSAFE_A120_CURVE_NIST_P384,
	/** NIST P-521. */
	STSAFE_A120_CURVE_NIST_P521,
	/** Another curve of the device (Brainpool, Edwards25519, Curve25519): not supported. */
	STSAFE_A120_CURVE_OTHER,
};

/** Content of a private key slot, from the private key table of the device. */
struct stsafe_a120_private_key_slot {
	/** Slot number. */
	uint8_t slot;
	/** The slot holds a key pair. */
	bool present;
	/** Curve of the key pair, when present. */
	enum stsafe_a120_curve curve;
};

/** Protection of a data zone access by the host session. */
enum stsafe_a120_protection {
	/** No MAC. */
	STSAFE_A120_PROTECTION_NONE,
	/**
	 * The commands carry a C-MAC and the responses an R-MAC: the device checks that the
	 * command comes from the unit, and the driver that the response comes from the device.
	 * Needs the host session.
	 */
	STSAFE_A120_PROTECTION_HOST_MAC,
};

/** Access condition of a data zone, for Read or for Update. */
enum stsafe_a120_access_condition {
	/** Always granted. */
	STSAFE_A120_ACCESS_ALWAYS = 0,
	/** Granted to a command with a valid C-MAC: the host session. */
	STSAFE_A120_ACCESS_HOST = 1,
	/** Granted after an entity authentication and with a valid C-MAC. */
	STSAFE_A120_ACCESS_AUTHENTICATION_AND_HOST = 6,
	/** Never granted. */
	STSAFE_A120_ACCESS_NEVER = 7,
};

/**
 * Access conditions of a data zone. An access condition can only be changed to a stricter one,
 * and only while its change right is held.
 */
struct stsafe_a120_zone_access {
	/** Access condition of Read. */
	enum stsafe_a120_access_condition read;
	/** The access condition of Read may still be changed. */
	bool read_change_right;
	/** Access condition of Update. */
	enum stsafe_a120_access_condition update;
	/** The access condition of Update may still be changed. */
	bool update_change_right;
};

/** Number of symmetric key slots of the device. */
#define STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT 16U

/** Largest key of a symmetric key slot: AES-256, or a generic secret of 32 bytes. */
#define STSAFE_A120_SYMMETRIC_KEY_SIZE_MAX 32U

/** Shortest generic secret (HMAC and HKDF keys). */
#define STSAFE_A120_GENERIC_SECRET_SIZE_MIN 16U

/** Longest data of stsafe_a120_encrypt_ecb() and stsafe_a120_decrypt_ecb(): 46 blocks. */
#define STSAFE_A120_ECB_SIZE_MAX 736U

/** Nonce of CCM: the device takes 13 bytes only. */
#define STSAFE_A120_CCM_NONCE_SIZE 13U

/** Longest nonce (initial value) of GCM that the driver sends. */
#define STSAFE_A120_GCM_NONCE_SIZE_MAX 16U

/** Largest authentication tag of CCM and GCM. */
#define STSAFE_A120_TAG_SIZE_MAX 16U

/**
 * Most bytes of additional data and data together of one authenticated encryption or decryption:
 * what fits in one frame with the longest nonce and tag.
 */
#define STSAFE_A120_AEAD_SIZE_MAX 700U

/** Largest MAC: HMAC-SHA-256. */
#define STSAFE_A120_MAC_SIZE_MAX 32U

/** Longest message of stsafe_a120_compute_mac() and stsafe_a120_verify_mac(). */
#define STSAFE_A120_MAC_MESSAGE_SIZE_MAX 255U

/** Most bytes of salt and information together of stsafe_a120_derive_key(). */
#define STSAFE_A120_DERIVATION_INPUT_SIZE_MAX 700U

/** Longest derived key of stsafe_a120_derive_key(): the longest response. */
#define STSAFE_A120_DERIVED_KEY_SIZE_MAX 751U

/** Type of a symmetric key: the codes of the device. */
enum stsafe_a120_symmetric_key_type {
	/** AES-128. */
	STSAFE_A120_SYMMETRIC_KEY_AES_128 = 0,
	/** AES-256. */
	STSAFE_A120_SYMMETRIC_KEY_AES_256 = 1,
	/** Generic secret of 16 to 32 bytes: HMAC and HKDF keys. */
	STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET = 2,
};

/** Mode of operation of a symmetric key, the only one it can be used in: the codes of the device.
 */
enum stsafe_a120_symmetric_key_mode {
	/** AES-CCM: authenticated encryption. */
	STSAFE_A120_SYMMETRIC_KEY_MODE_CCM = 0,
	/** AES-CMAC. */
	STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC = 1,
	/** AES-ECB: block encryption. */
	STSAFE_A120_SYMMETRIC_KEY_MODE_ECB = 2,
	/** AES-GCM: authenticated encryption. */
	STSAFE_A120_SYMMETRIC_KEY_MODE_GCM = 3,
	/** HKDF with SHA-256: key derivation. */
	STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF = 4,
	/** HMAC. */
	STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC = 5,
};

/**
 * Lock indicator of a symmetric key: the codes of the device. Whether an unlocked key can be
 * written over is not documented.
 */
enum stsafe_a120_symmetric_key_lock {
	/** Unlocked. */
	STSAFE_A120_SYMMETRIC_KEY_UNLOCKED = 0,
	/** Locked: never erased. */
	STSAFE_A120_SYMMETRIC_KEY_LOCKED = 1,
	/** Erasable with stsafe_a120_erase_symmetric_key(). */
	STSAFE_A120_SYMMETRIC_KEY_ERASABLE = 2,
};

/* Usages of a symmetric key: bits of struct stsafe_a120_symmetric_key, field usage. */

/** Verification of a MAC (CMAC, HMAC). */
#define STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION BIT(0)
/** Generation of a MAC (CMAC, HMAC). */
#define STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION   BIT(1)
/** Decryption (CCM, ECB, GCM). */
#define STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION       BIT(2)
/** Encryption (CCM, ECB, GCM). */
#define STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION       BIT(3)
/** Key derivation (HKDF). */
#define STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION       BIT(6)

/** A symmetric key slot and its key. */
struct stsafe_a120_symmetric_key {
	/** Slot number, 0 to STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT - 1. */
	uint8_t slot;
	/** The slot holds a key. Read from the symmetric key table; ignored when writing. */
	bool present;
	/** Lock indicator. */
	enum stsafe_a120_symmetric_key_lock lock;
	/** Type of the key. */
	enum stsafe_a120_symmetric_key_type type;
	/** Mode of operation. */
	enum stsafe_a120_symmetric_key_mode mode;
	/** Usages: STSAFE_A120_SYMMETRIC_KEY_USAGE_* bits. */
	uint8_t usage;
	/**
	 * CCM and GCM: length of the authentication tag. CMAC and HMAC: shortest MAC that a
	 * verification accepts. Unused in the other modes.
	 */
	uint8_t tag_length;
	/** HKDF: the derived keys may be returned to the host. */
	bool derived_key_to_host;
	/** Length of the key in bytes: 16 or 32 for AES, 16 to 32 for a generic secret. */
	uint8_t key_length;
};

/** Provisioning control fields of a symmetric key slot: how a key may be written in it. */
struct stsafe_a120_symmetric_key_provisioning {
	/** The control fields may still be changed, once. */
	bool change_right;
	/** Write symmetric key in plaintext is allowed. */
	bool plaintext;
	/** A key derived by the device (Derive Keys) may be stored in the slot. */
	bool derived;
	/** Write symmetric key wrapped, without host authentication, is allowed. */
	bool wrapped;
	/** Establish symmetric keys (ECDHE), without host authentication, is allowed. */
	bool key_establishment;
};

/** Parameters of an authenticated encryption with a symmetric key slot (CCM or GCM). */
struct stsafe_a120_aead {
	/** Slot number. */
	uint8_t slot;
	/** Mode of the key of the slot: CCM or GCM. */
	enum stsafe_a120_symmetric_key_mode mode;
	/** Nonce: STSAFE_A120_CCM_NONCE_SIZE bytes for CCM, the initial value for GCM. */
	const uint8_t *nonce;
	/** Length of the nonce. */
	size_t nonce_length;
	/** Additional data, authenticated but not encrypted, or NULL. */
	const uint8_t *additional_data;
	/** Length of the additional data, 0 without. */
	size_t additional_data_length;
	/** Length of the authentication tag: the tag length of the key of the slot. */
	size_t tag_length;
};

/**
 * @cond INTERNAL_HIDDEN
 *
 * Driver API. Use the functions below instead.
 */

typedef int (*stsafe_a120_echo_t)(const struct device *dev, const uint8_t *message,
				  uint8_t *echoed_message, size_t length);
typedef int (*stsafe_a120_read_serial_number_t)(const struct device *dev, uint8_t *serial_number);
typedef int (*stsafe_a120_read_zone_t)(const struct device *dev, uint8_t zone, uint16_t offset,
				       void *buffer, size_t length,
				       enum stsafe_a120_protection protection);
typedef int (*stsafe_a120_update_zone_t)(const struct device *dev, uint8_t zone, uint16_t offset,
					 const void *data, size_t length,
					 enum stsafe_a120_protection protection);
typedef int (*stsafe_a120_pair_t)(const struct device *dev);
typedef int (*stsafe_a120_check_pairing_t)(const struct device *dev);
typedef int (*stsafe_a120_read_private_key_table_t)(const struct device *dev,
						    struct stsafe_a120_private_key_slot *slots,
						    size_t size, size_t *count);
typedef int (*stsafe_a120_generate_key_pair_t)(const struct device *dev, uint8_t slot,
					       enum stsafe_a120_curve curve, uint8_t *public_key,
					       size_t size, size_t *length);
typedef int (*stsafe_a120_sign_digest_t)(const struct device *dev, uint8_t slot,
					 enum stsafe_a120_curve curve, const uint8_t *digest,
					 size_t digest_length, uint8_t *signature, size_t size,
					 size_t *length);
typedef int (*stsafe_a120_read_zone_access_t)(const struct device *dev, uint8_t zone,
					      struct stsafe_a120_zone_access *access);
typedef int (*stsafe_a120_restrict_zone_update_t)(const struct device *dev, uint8_t zone,
						  enum stsafe_a120_access_condition access);
typedef int (*stsafe_a120_read_symmetric_key_provisioning_t)(
	const struct device *dev, uint8_t slot,
	struct stsafe_a120_symmetric_key_provisioning *provisioning);
typedef int (*stsafe_a120_allow_symmetric_key_plaintext_t)(const struct device *dev, uint8_t slot);
typedef int (*stsafe_a120_read_symmetric_key_table_t)(const struct device *dev,
						      struct stsafe_a120_symmetric_key *keys,
						      size_t size, size_t *count);
typedef int (*stsafe_a120_write_symmetric_key_t)(const struct device *dev,
						 const struct stsafe_a120_symmetric_key *key,
						 const uint8_t *value);
typedef int (*stsafe_a120_erase_symmetric_key_t)(const struct device *dev, uint8_t slot);
typedef int (*stsafe_a120_ecb_t)(const struct device *dev, uint8_t slot, bool encrypt,
				 const uint8_t *input, uint8_t *output, size_t length);
typedef int (*stsafe_a120_encrypt_aead_t)(const struct device *dev,
					  const struct stsafe_a120_aead *aead,
					  const uint8_t *plaintext, size_t length,
					  uint8_t *ciphertext, uint8_t *tag);
typedef int (*stsafe_a120_decrypt_aead_t)(const struct device *dev,
					  const struct stsafe_a120_aead *aead,
					  const uint8_t *ciphertext, size_t length,
					  const uint8_t *tag, uint8_t *plaintext, bool *authentic);
typedef int (*stsafe_a120_compute_mac_t)(const struct device *dev, uint8_t slot,
					 const uint8_t *message, size_t length, uint8_t *mac,
					 size_t mac_length);
typedef int (*stsafe_a120_verify_mac_t)(const struct device *dev, uint8_t slot,
					const uint8_t *message, size_t length, const uint8_t *mac,
					size_t mac_length, bool *authentic);
typedef int (*stsafe_a120_derive_key_t)(const struct device *dev, uint8_t slot, const uint8_t *salt,
					size_t salt_length, const uint8_t *info, size_t info_length,
					uint8_t *output, size_t output_length);
typedef int (*stsafe_a120_generate_random_t)(const struct device *dev, uint8_t *random,
					     size_t size);

__subsystem struct stsafe_a120_driver_api {
	stsafe_a120_echo_t echo;
	stsafe_a120_read_serial_number_t read_serial_number;
	stsafe_a120_read_zone_t read_zone;
	stsafe_a120_update_zone_t update_zone;
	stsafe_a120_pair_t pair;
	stsafe_a120_check_pairing_t check_pairing;
	stsafe_a120_read_private_key_table_t read_private_key_table;
	stsafe_a120_generate_key_pair_t generate_key_pair;
	stsafe_a120_sign_digest_t sign_digest;
	stsafe_a120_read_zone_access_t read_zone_access;
	stsafe_a120_restrict_zone_update_t restrict_zone_update;
	stsafe_a120_read_symmetric_key_provisioning_t read_symmetric_key_provisioning;
	stsafe_a120_allow_symmetric_key_plaintext_t allow_symmetric_key_plaintext;
	stsafe_a120_read_symmetric_key_table_t read_symmetric_key_table;
	stsafe_a120_write_symmetric_key_t write_symmetric_key;
	stsafe_a120_erase_symmetric_key_t erase_symmetric_key;
	stsafe_a120_ecb_t ecb;
	stsafe_a120_encrypt_aead_t encrypt_aead;
	stsafe_a120_decrypt_aead_t decrypt_aead;
	stsafe_a120_compute_mac_t compute_mac;
	stsafe_a120_verify_mac_t verify_mac;
	stsafe_a120_derive_key_t derive_key;
	stsafe_a120_generate_random_t generate_random;
};

/** @endcond */

/**
 * @brief Send a message to the device and read it back.
 *
 * Checks the communication with the device.
 *
 * @param dev STSAFE-A120 device.
 * @param message Message to send.
 * @param[out] echoed_message Message returned by the device.
 * @param length Length of the message, 1 to STSAFE_A120_ECHO_SIZE_MAX bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL Length out of range.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_echo(const struct device *dev, const uint8_t *message,
				   uint8_t *echoed_message, size_t length)
{
	return DEVICE_API_GET(stsafe_a120, dev)->echo(dev, message, echoed_message, length);
}

/**
 * @brief Read the serial number of the device.
 *
 * The serial number of the device certificate, in the certificate zone at offset 15, which
 * STSELib reads as the device identifier.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] serial_number Serial number, STSAFE_A120_SERIAL_NUMBER_SIZE bytes.
 *
 * @retval 0       Success.
 * @retval -EACCES The certificate zone is not readable.
 * @retval -ENOENT The device has no certificate zone.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_read_serial_number(const struct device *dev, uint8_t *serial_number)
{
	return DEVICE_API_GET(stsafe_a120, dev)->read_serial_number(dev, serial_number);
}

/**
 * @brief Read bytes of a data zone.
 *
 * A long read is split into several Read commands.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param[out] buffer Bytes read.
 * @param length Number of bytes, at least 1.
 * @param protection Protection of the Read commands by the host session.
 *
 * @retval 0       Success.
 * @retval -EINVAL Length 0, or the range goes beyond the end of the zone.
 * @retval -EACCES The access condition of the zone is not satisfied (a zone protected by the host
 *                 session, read without its protection), or the host session refuses or is not
 *                 open.
 * @retval -ENOENT No such zone.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_read_zone(const struct device *dev, uint8_t zone, uint16_t offset,
					void *buffer, size_t length,
					enum stsafe_a120_protection protection)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->read_zone(dev, zone, offset, buffer, length, protection);
}

/**
 * @brief Write bytes of a data zone.
 *
 * A long write is split into several Update commands, each atomic on the device: a call that
 * fails may leave the first commands written.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param data Bytes to write.
 * @param length Number of bytes, at least 1.
 * @param protection Protection of the Update commands by the host session.
 *
 * @retval 0       Success.
 * @retval -EINVAL Length 0, the range goes beyond the end of the zone, or a counter zone, whose
 *                 data change with Decrement only.
 * @retval -EACCES The access condition of the zone is not satisfied, or the host session refuses
 *                 or is not open.
 * @retval -ENOENT No such zone.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_update_zone(const struct device *dev, uint8_t zone, uint16_t offset,
					  const void *data, size_t length,
					  enum stsafe_a120_protection protection)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->update_zone(dev, zone, offset, data, length, protection);
}

/**
 * @brief Pair the device with the unit: write the host keys of the provisioning data in it.
 *
 * Writes the host keys in plaintext (Write host key), then checks them with an Echo authenticated
 * by the host session. The host key slot of the device is written once: the call leaves a device
 * that already holds host keys untouched. The keys cross the I2C bus in plaintext: pair the unit
 * once, in production, in a trusted environment.
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval 0         Paired: the device holds the host keys of the provisioning data.
 * @retval -ENOENT   No host keys in the provisioning data.
 * @retval -EALREADY The device already holds host keys. Nothing is written.
 * @retval -EACCES   The device forbids writing host keys in plaintext, or refuses the C-MAC of
 *                   the check.
 * @retval <0        Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_pair(const struct device *dev)
{
	return DEVICE_API_GET(stsafe_a120, dev)->pair(dev);
}

/**
 * @brief Check that the device is paired with the unit: an Echo authenticated by the host session.
 *
 * A device paired with other keys refuses the C-MAC; each refusal counts towards the block of its
 * host MAC key.
 *
 * @param dev STSAFE-A120 device.
 *
 * @retval 0         Paired: the device accepts the C-MAC and answers with a valid R-MAC.
 * @retval -ENOENT   No host keys in the provisioning data.
 * @retval -ENOTCONN The device holds no host keys: not paired.
 * @retval -EACCES   The device refuses the C-MAC (paired with other keys, or host MAC key
 *                   blocked), its host keys are not AES-128, or the driver has stopped the host
 *                   session after refused C-MACs.
 * @retval -EBADMSG  Wrong R-MAC or echoed message: the response did not come from the device.
 * @retval <0        Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_check_pairing(const struct device *dev)
{
	return DEVICE_API_GET(stsafe_a120, dev)->check_pairing(dev);
}

/**
 * @brief Read the private key table: the private key slots, whether each one holds a key pair,
 * and on which curve.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] slots Slots, in the order of the device.
 * @param size Number of entries of the array, at least STSAFE_A120_PRIVATE_KEY_SLOT_COUNT.
 * @param[out] count Number of slots of the device.
 *
 * @retval 0        Success.
 * @retval -ENOBUFS The device has more slots than the array holds.
 * @retval <0       Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_read_private_key_table(const struct device *dev,
						     struct stsafe_a120_private_key_slot *slots,
						     size_t size, size_t *count)
{
	return DEVICE_API_GET(stsafe_a120, dev)->read_private_key_table(dev, slots, size, count);
}

/**
 * @brief Generate a key pair in a private key slot. The private key never leaves the device; the
 * device answers the public key once, in this call.
 *
 * The key pair replaces the previous one of the slot. It gets the largest usage limit (0xFFFF):
 * whether the device enforces a limit is not documented.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param curve NIST P-256, P-384 or P-521.
 * @param[out] public_key Uncompressed point: 0x04, X, then Y.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @retval 0        Success.
 * @retval -EINVAL  Curve not supported.
 * @retval -ENOBUFS The buffer is too small for the curve.
 * @retval -ENOENT  No such slot.
 * @retval -EACCES  The slot forbids key generation (the device key slot), or the host session
 *                  refuses (a command protected by the access conditions of the device).
 * @retval <0       Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_generate_key_pair(const struct device *dev, uint8_t slot,
						enum stsafe_a120_curve curve, uint8_t *public_key,
						size_t size, size_t *length)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->generate_key_pair(dev, slot, curve, public_key, size, length);
}

/**
 * @brief Sign a digest with the key pair of a private key slot: ECDSA, computed by the device.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param curve Curve of the key pair of the slot, which gives the size of the signature.
 * @param digest Digest to sign.
 * @param digest_length Length of the digest, at least 1.
 * @param[out] signature R, then S, each of the size of a coordinate of the curve.
 * @param size Size of the buffer.
 * @param[out] length Length of the signature.
 *
 * @retval 0        Success.
 * @retval -EINVAL  Curve not supported, digest length 0, or a digest the device refuses.
 * @retval -ENOBUFS The buffer is too small for the curve.
 * @retval -ENOENT  The slot holds no key pair, or there is no such slot.
 * @retval -EACCES  The slot forbids signatures (the ephemeral slot), or the host session refuses.
 * @retval <0       Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_sign_digest(const struct device *dev, uint8_t slot,
					  enum stsafe_a120_curve curve, const uint8_t *digest,
					  size_t digest_length, uint8_t *signature, size_t size,
					  size_t *length)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->sign_digest(dev, slot, curve, digest, digest_length, signature, size, length);
}

/**
 * @brief Read the access conditions of a data zone, from the data partition of the device.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param[out] access Access conditions and change rights.
 *
 * @retval 0       Success.
 * @retval -ENOENT No such zone.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_read_zone_access(const struct device *dev, uint8_t zone,
					       struct stsafe_a120_zone_access *access)
{
	return DEVICE_API_GET(stsafe_a120, dev)->read_zone_access(dev, zone, access);
}

/**
 * @brief Change the access condition of Update of a data zone to a stricter one, for good: the
 * change right is given up.
 *
 * The change rides on an Update that writes the first byte of the zone back with its value: the
 * byte is read first, then written under the current access conditions, with the host session
 * when they require it. A zone that already has the access condition and no change right is left
 * untouched. The change cannot be undone.
 *
 * @param dev STSAFE-A120 device.
 * @param zone Zone index.
 * @param access New access condition of Update: as strict as the current one or stricter.
 *
 * @retval 0       The zone has the access condition and no change right.
 * @retval -EINVAL The access condition is less strict than the current one, or the zone is a
 *                 counter zone.
 * @retval -EACCES The change right has been given up, the first byte cannot be read or written
 *                 under the current access conditions, or the host session refuses.
 * @retval -ENOENT No such zone.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_restrict_zone_update(const struct device *dev, uint8_t zone,
						   enum stsafe_a120_access_condition access)
{
	return DEVICE_API_GET(stsafe_a120, dev)->restrict_zone_update(dev, zone, access);
}

/**
 * @brief Read the provisioning control fields of a symmetric key slot.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param[out] provisioning Control fields.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such slot.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_read_symmetric_key_provisioning(
	const struct device *dev, uint8_t slot,
	struct stsafe_a120_symmetric_key_provisioning *provisioning)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->read_symmetric_key_provisioning(dev, slot, provisioning);
}

/**
 * @brief Allow Write symmetric key in plaintext in a symmetric key slot, for good.
 *
 * The control fields of a slot change once (PUT ATTRIBUTE): the call allows the plaintext method,
 * keeps the other fields and gives up the change right. A slot that already allows it is left
 * untouched. The change cannot be undone.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 *
 * @retval 0       The slot allows the plaintext method.
 * @retval -EACCES The slot forbids it and its change right has been given up.
 * @retval -EINVAL No such slot.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_allow_symmetric_key_plaintext(const struct device *dev, uint8_t slot)
{
	return DEVICE_API_GET(stsafe_a120, dev)->allow_symmetric_key_plaintext(dev, slot);
}

/**
 * @brief Read the symmetric key table: the slots, and the description of the key of each one.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] keys Slots, in slot order.
 * @param size Number of entries of the array, at least STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT.
 * @param[out] count Number of slots of the device.
 *
 * @retval 0        Success.
 * @retval -ENOBUFS The device has more slots than the array holds.
 * @retval -EBADMSG The table cannot be decoded.
 * @retval <0       Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_read_symmetric_key_table(const struct device *dev,
						       struct stsafe_a120_symmetric_key *keys,
						       size_t size, size_t *count)
{
	return DEVICE_API_GET(stsafe_a120, dev)->read_symmetric_key_table(dev, keys, size, count);
}

/**
 * @brief Write a key in an empty symmetric key slot, in plaintext.
 *
 * The key crosses the I2C bus in plaintext: the device does not protect this command.
 *
 * @param dev STSAFE-A120 device.
 * @param key Slot, lock indicator and description of the key: an AES key for CCM, CMAC, ECB and
 *            GCM, a generic secret for HKDF and HMAC.
 * @param value Key, key->key_length bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL Inconsistent description, or refused by the device.
 * @retval -EACCES The slot forbids the plaintext method, or holds a key.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_write_symmetric_key(const struct device *dev,
						  const struct stsafe_a120_symmetric_key *key,
						  const uint8_t *value)
{
	return DEVICE_API_GET(stsafe_a120, dev)->write_symmetric_key(dev, key, value);
}

/**
 * @brief Erase the key of a symmetric key slot.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 *
 * @retval 0       Success.
 * @retval -EACCES The key is locked.
 * @retval -EINVAL No such slot.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_erase_symmetric_key(const struct device *dev, uint8_t slot)
{
	return DEVICE_API_GET(stsafe_a120, dev)->erase_symmetric_key(dev, slot);
}

/**
 * @brief Encrypt blocks with the AES key of a symmetric key slot, in ECB mode.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number: a key in ECB mode with the encryption usage.
 * @param plaintext Blocks to encrypt.
 * @param[out] ciphertext Encrypted blocks.
 * @param length Length in bytes: whole blocks of 16 bytes, at most STSAFE_A120_ECB_SIZE_MAX.
 *
 * @retval 0       Success.
 * @retval -EINVAL Not whole blocks, too long, or the key of the slot is not in ECB mode.
 * @retval -EACCES The key of the slot does not have the usage.
 * @retval -ENOENT The slot holds no key.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_encrypt_ecb(const struct device *dev, uint8_t slot,
					  const uint8_t *plaintext, uint8_t *ciphertext,
					  size_t length)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->ecb(dev, slot, true, plaintext, ciphertext, length);
}

/**
 * @brief Decrypt blocks with the AES key of a symmetric key slot, in ECB mode.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number: a key in ECB mode with the decryption usage.
 * @param ciphertext Blocks to decrypt.
 * @param[out] plaintext Decrypted blocks.
 * @param length Length in bytes: whole blocks of 16 bytes, at most STSAFE_A120_ECB_SIZE_MAX.
 *
 * @return See stsafe_a120_encrypt_ecb().
 */
static inline int stsafe_a120_decrypt_ecb(const struct device *dev, uint8_t slot,
					  const uint8_t *ciphertext, uint8_t *plaintext,
					  size_t length)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->ecb(dev, slot, false, ciphertext, plaintext, length);
}

/**
 * @brief Encrypt and authenticate with the AES key of a symmetric key slot, in CCM or GCM mode.
 *
 * The additional data and the plaintext travel in one frame: together at most
 * STSAFE_A120_AEAD_SIZE_MAX bytes.
 *
 * @param dev STSAFE-A120 device.
 * @param aead Slot, mode, nonce, additional data and tag length.
 * @param plaintext Data to encrypt, or NULL.
 * @param length Length of the data, 0 without.
 * @param[out] ciphertext Encrypted data, length bytes.
 * @param[out] tag Authentication tag, aead->tag_length bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL Wrong nonce or tag length, nothing to authenticate (GCM), too long, or the key
 *                 of the slot is not in this mode.
 * @retval -EACCES The key of the slot does not have the encryption usage.
 * @retval -ENOENT The slot holds no key.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_encrypt_aead(const struct device *dev,
					   const struct stsafe_a120_aead *aead,
					   const uint8_t *plaintext, size_t length,
					   uint8_t *ciphertext, uint8_t *tag)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->encrypt_aead(dev, aead, plaintext, length, ciphertext, tag);
}

/**
 * @brief Check and decrypt data with the AES key of a symmetric key slot, in CCM or GCM mode.
 *
 * @param dev STSAFE-A120 device.
 * @param aead Slot, mode, nonce, additional data and tag length.
 * @param ciphertext Encrypted data, or NULL.
 * @param length Length of the data, 0 without.
 * @param tag Authentication tag, aead->tag_length bytes.
 * @param[out] plaintext Decrypted data, length bytes: zeros when the tag is wrong.
 * @param[out] authentic The tag is right.
 *
 * @retval 0  The device checked the tag: see authentic.
 * @retval <0 Error of stsafe_a120_encrypt_aead(), with the decryption usage.
 */
static inline int stsafe_a120_decrypt_aead(const struct device *dev,
					   const struct stsafe_a120_aead *aead,
					   const uint8_t *ciphertext, size_t length,
					   const uint8_t *tag, uint8_t *plaintext, bool *authentic)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->decrypt_aead(dev, aead, ciphertext, length, tag, plaintext, authentic);
}

/**
 * @brief Compute the MAC of a message with the key of a symmetric key slot: CMAC or HMAC.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number: a key in CMAC or HMAC mode with the MAC generation usage.
 * @param message Message.
 * @param length Length of the message, 1 to STSAFE_A120_MAC_MESSAGE_SIZE_MAX bytes.
 * @param[out] mac MAC.
 * @param mac_length Length of the MAC: 2, 4, 8 or 16 bytes for CMAC, 16 to 32 for HMAC.
 *
 * @retval 0       Success.
 * @retval -EINVAL Length out of range, or the key of the slot is not in a MAC mode.
 * @retval -EACCES The key of the slot does not have the usage.
 * @retval -ENOENT The slot holds no key.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_compute_mac(const struct device *dev, uint8_t slot,
					  const uint8_t *message, size_t length, uint8_t *mac,
					  size_t mac_length)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->compute_mac(dev, slot, message, length, mac, mac_length);
}

/**
 * @brief Verify the MAC of a message with the key of a symmetric key slot: CMAC or HMAC.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number: a key in CMAC or HMAC mode with the MAC verification usage.
 * @param message Message.
 * @param length Length of the message, 1 to STSAFE_A120_MAC_MESSAGE_SIZE_MAX bytes.
 * @param mac MAC to verify.
 * @param mac_length Length of the MAC: at least the shortest MAC of the key of the slot.
 * @param[out] authentic The MAC is right.
 *
 * @retval 0  The device checked the MAC: see authentic.
 * @retval <0 Error of stsafe_a120_compute_mac(), with the MAC verification usage.
 */
static inline int stsafe_a120_verify_mac(const struct device *dev, uint8_t slot,
					 const uint8_t *message, size_t length, const uint8_t *mac,
					 size_t mac_length, bool *authentic)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->verify_mac(dev, slot, message, length, mac, mac_length, authentic);
}

/**
 * @brief Derive a key with HKDF-SHA-256 (RFC 5869) from the generic secret of a symmetric key
 * slot, and return it.
 *
 * The secret stays in the device: the command runs the extraction with the salt, then the
 * expansion with the information, and answers the derived key. The derived key crosses the I2C
 * bus in plaintext: the device does not protect this command.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number: a generic secret in HKDF mode, with the derivation usage and the
 *             derived keys returned to the host.
 * @param salt Salt, or NULL: HKDF then uses zeros.
 * @param salt_length Length of the salt, 0 without.
 * @param info Information, or NULL.
 * @param info_length Length of the information, 0 without. Salt and information together: at
 *                    most STSAFE_A120_DERIVATION_INPUT_SIZE_MAX bytes.
 * @param[out] output Derived key.
 * @param output_length Length of the derived key, 1 to STSAFE_A120_DERIVED_KEY_SIZE_MAX bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL Length out of range, or refused by the device.
 * @retval -EACCES The key of the slot does not allow the derivation to the host.
 * @retval -ENOENT The slot holds no key.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_derive_key(const struct device *dev, uint8_t slot,
					 const uint8_t *salt, size_t salt_length,
					 const uint8_t *info, size_t info_length, uint8_t *output,
					 size_t output_length)
{
	return DEVICE_API_GET(stsafe_a120, dev)
		->derive_key(dev, slot, salt, salt_length, info, info_length, output,
			     output_length);
}

/**
 * @brief Generate random bytes with the random number generator of the device.
 *
 * One Generate Random command. Its access condition is free in the SPL05 profile: no host session
 * is needed, and the bytes cross the I2C bus in plaintext.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] random Random bytes.
 * @param size Number of bytes, 1 to STSAFE_A120_RANDOM_SIZE_MAX.
 *
 * @retval 0       Success.
 * @retval -EINVAL Size out of range.
 * @retval <0      Error common to every call (see the top of this file).
 */
static inline int stsafe_a120_generate_random(const struct device *dev, uint8_t *random,
					      size_t size)
{
	return DEVICE_API_GET(stsafe_a120, dev)->generate_random(dev, random, size);
}

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_STSAFE_A120_H_ */
