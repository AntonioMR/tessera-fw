/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * STSAFE-A120 driver: the secure element of STMicroelectronics on I2C (devicetree compatible
 * "st,stsafe-a120"), through STSELib, the STSAFE-A middleware of STMicroelectronics.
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
 */

#ifndef TESSERA_DRIVERS_STSAFE_A120_H_
#define TESSERA_DRIVERS_STSAFE_A120_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Largest message of stsafe_a120_echo(), in bytes: the limit of STSELib for the STSAFE-A120. */
#define STSAFE_A120_ECHO_SIZE_MAX 750U

/** Size of the serial number of the device, in bytes. */
#define STSAFE_A120_SERIAL_NUMBER_SIZE 11U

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

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_STSAFE_A120_H_ */
