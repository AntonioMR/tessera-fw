/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120_emulator
 * @brief STSAFE-A120 emulator for native_sim.
 *
 * See <tessera/drivers/stsafe_a120_emulator.h> and README.md.
 *
 * The emulator registers on the I2C emulation controller at the node address. It watches the
 * supply switch control (enable-gpios of the power domain of the node) and RESET (reset-gpios)
 * through the GPIO emulator, checks the power sequence of DS14609 section 7.2 on each change, and
 * acknowledges transfers only while the device is powered, out of reset and past tI2C_READY.
 *
 * Frames, as STSELib encodes them. A command frame is a command code, its data and a CRC. A
 * response frame is a status, the length of its data and CRC, its data and a CRC. The CRC is a
 * CRC-16/X-25 of the code or status and of the data, most significant byte first. A command is
 * processed when its frame is written; the device does not acknowledge any transfer until the end
 * of the processing time, then each read returns the response from its start.
 *
 * Host session, as STSELib computes it. A protected command has the three high bits of its first
 * byte set and a C-MAC after its data. The MACs are AES-CMAC with the host MAC key, truncated to
 * 4 bytes, over a subject block (MAC sequence counter, subject, padding) and the frame: the
 * C-MAC over the command, with the counter before the command; the R-MAC over the command and the
 * response, with the counter after it. A valid C-MAC increments the counter. Encrypted data is
 * AES-CBC with the host cipher key, padded with 0x80 and zeros, under an initial value that is the
 * AES-ECB encryption of a subject block with the counter after the command. The MACs cover the
 * encrypted data. The cryptography uses PSA, with volatile keys destroyed after each operation.
 *
 * Private key slots, as the SPL05 profile configures them. Each key pair is a volatile PSA key
 * that lives as long as the slot holds it: NIST P-256, P-384 or P-521, ECDSA signatures over the
 * digest that the command gives.
 *
 * Symmetric key slots: stsafe_a120_emulator_symmetric.c.
 *
 * Change of access condition: the option byte of Read or Update may change the access condition of
 * its operation, to one at least as strict, while the change right of the zone is held. The command
 * must satisfy the current access condition; the new one, and the new change right (kept only if
 * held and requested), apply after it.
 */

/** Devicetree compatible of the STSAFE-A120. */
#define DT_DRV_COMPAT st_stsafe_a120

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/drivers/i2c_emul.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/drivers/stsafe_a120_emulator.h>

#include "stsafe_a120_emulator_symmetric.h"

/** Delay from the release of RESET to the first acknowledged transfer: tI2C_READY, maximum. */
#define STSAFE_A120_EMULATOR_I2C_READY_TIME_MS 20U

/** Wake-up time from standby: tWAKE-STDBY, typical. */
#define STSAFE_A120_EMULATOR_WAKE_TIME_US 60U

/** Longest frame of the STSAFE-A120: command code or status, and data. */
#define STSAFE_A120_EMULATOR_FRAME_SIZE_MAX 752U

/** Size of the CRC of a frame. */
#define STSAFE_A120_EMULATOR_CRC_SIZE    2U
/** Size of the length field of a response. */
#define STSAFE_A120_EMULATOR_LENGTH_SIZE 2U

/** Longest command frame: the longest frame and its CRC. */
#define STSAFE_A120_EMULATOR_COMMAND_SIZE_MAX                                                      \
	(STSAFE_A120_EMULATOR_FRAME_SIZE_MAX + STSAFE_A120_EMULATOR_CRC_SIZE)

/** Offset of the data in a response frame: after the status and the length. */
#define STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET (1U + STSAFE_A120_EMULATOR_LENGTH_SIZE)

/** Largest response data: the longest frame without its status. */
#define STSAFE_A120_EMULATOR_RESPONSE_DATA_SIZE_MAX (STSAFE_A120_EMULATOR_FRAME_SIZE_MAX - 1U)

/** Longest response frame: status, length, data and CRC. */
#define STSAFE_A120_EMULATOR_RESPONSE_SIZE_MAX                                                     \
	(STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET + STSAFE_A120_EMULATOR_RESPONSE_DATA_SIZE_MAX + \
	 STSAFE_A120_EMULATOR_CRC_SIZE)

/** Seed of the CRC-16/X-25 of the frames: polynomial 0x1021 reflected. */
#define STSAFE_A120_EMULATOR_CRC_SEED      0xFFFFU
/** Final XOR of the CRC-16/X-25 of the frames. */
#define STSAFE_A120_EMULATOR_CRC_FINAL_XOR 0xFFFFU

/** Host encryption flag of a command authorization record: the command is encrypted. */
#define STSAFE_A120_EMULATOR_ENCRYPT_COMMAND  BIT(1)
/** Host encryption flag of a command authorization record: the response is encrypted. */
#define STSAFE_A120_EMULATOR_ENCRYPT_RESPONSE BIT(0)

/** All the protection bits: what STSELib sets on a command of the host session. */
#define STSAFE_A120_EMULATOR_PROTECTION_ALL                                                        \
	(STSAFE_A120_EMULATOR_PROTECTION_COMMAND_MAC |                                             \
	 STSAFE_A120_EMULATOR_PROTECTION_RESPONSE_MAC | STSAFE_A120_EMULATOR_PROTECTION_HOST)

/** First byte of the MAC input, after the subject block, of a C-MAC. */
#define STSAFE_A120_EMULATOR_MAC_TYPE_COMMAND  0x00U
/** First byte of the MAC input, after the subject block, of an R-MAC. */
#define STSAFE_A120_EMULATOR_MAC_TYPE_RESPONSE 0x80U

/** Subject of the subject block: C-MAC. */
#define STSAFE_A120_EMULATOR_SUBJECT_COMMAND_MAC         0x00U
/** Subject of the subject block: R-MAC. */
#define STSAFE_A120_EMULATOR_SUBJECT_RESPONSE_MAC        0x40U
/** Subject of the subject block: command encryption. */
#define STSAFE_A120_EMULATOR_SUBJECT_COMMAND_ENCRYPTION  0x80U
/** Subject of the subject block: response encryption. */
#define STSAFE_A120_EMULATOR_SUBJECT_RESPONSE_ENCRYPTION 0xc0U

/** First padding byte: of the subject block and of encrypted data. */
#define STSAFE_A120_EMULATOR_PADDING_START 0x80U

/** AES block size. */
#define STSAFE_A120_EMULATOR_AES_BLOCK_SIZE   16U
/** Size of an AES-128 host key. */
#define STSAFE_A120_EMULATOR_AES_128_KEY_SIZE 16U
/** Size of an AES-256 host key. */
#define STSAFE_A120_EMULATOR_AES_256_KEY_SIZE 32U

/** Write host key V2 in plaintext: padding and key type before the keys. */
#define STSAFE_A120_EMULATOR_HOST_KEY_HEADER_LENGTH 4U

/** Host key provisioning control fields, first byte as STSELib declares it: plaintext. */
#define STSAFE_A120_EMULATOR_PROVISIONING_PLAINTEXT    BIT(1)
/** Host key provisioning control fields, first byte as STSELib declares it: reprovision. */
#define STSAFE_A120_EMULATOR_PROVISIONING_REPROVISION  BIT(2)
/** Host key provisioning control fields, first byte as STSELib declares it: change right. */
#define STSAFE_A120_EMULATOR_PROVISIONING_CHANGE_RIGHT BIT(3)

/** Read command data: option, zone, offset and length. */
#define STSAFE_A120_EMULATOR_READ_DATA_LENGTH 6U

/** Update command data before the bytes to write: option, zone and offset. */
#define STSAFE_A120_EMULATOR_UPDATE_HEADER_LENGTH 4U

/** Value of the one-way counter of a counter zone of a new device: 2^32 - 1 (AN6053 table 4). */
#define STSAFE_A120_EMULATOR_COUNTER_INITIAL_VALUE UINT32_MAX

/** Access condition byte of a data partition record: change right of the read condition. */
#define STSAFE_A120_EMULATOR_READ_CHANGE_RIGHT   BIT(7)
/** Access condition byte of a data partition record: change right of the update condition. */
#define STSAFE_A120_EMULATOR_UPDATE_CHANGE_RIGHT BIT(3)

/** Seed of the random bytes: a fixed sequence, the same after each reset. */
#define STSAFE_A120_EMULATOR_RANDOM_SEED 0x2545f491U

/** One data zone of the partition, as on a new device. */
struct stsafe_a120_emulator_zone {
	/** Size in bytes. */
	size_t size;
	/** Counter zone: a one-way counter, data written by Decrement only. */
	bool counter;
	/** The access conditions may be changed to stricter ones. */
	bool change_right;
	/** Access condition of Read. */
	uint8_t read_access;
	/** Access condition of Update. */
	uint8_t update_access;
};

/** Data partition of the SPL05 profile, in zone order (AN6053 table 4). */
static const struct stsafe_a120_emulator_zone
	stsafe_a120_emulator_zones[STSAFE_A120_EMULATOR_ZONE_COUNT] = {
		{STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE, false, false,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER},
		{STSAFE_A120_EMULATOR_DATA_ZONE_SIZE, false, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_DATA_ZONE_SIZE, false, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_DATA_ZONE_SIZE, false, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_DATA_ZONE_SIZE, false, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_COUNTER_ZONE_SIZE, true, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_COUNTER_ZONE_SIZE, true, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_COUNTER_ZONE_SIZE, true, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_COUNTER_ZONE_SIZE, true, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_ZONE_9_SIZE, false, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_ZONE_10_SIZE, false, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
		{STSAFE_A120_EMULATOR_ZONE_11_SIZE, false, true,
		 STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS},
};

BUILD_ASSERT((STSAFE_A120_EMULATOR_CERTIFICATE_ZONE == 0U) &&
		     (STSAFE_A120_EMULATOR_DATA_ZONE == 1U) &&
		     (STSAFE_A120_EMULATOR_COUNTER_ZONE == 5U),
	     "the zone table is in zone order");

/** Generate Key: subject tag of a private key slot. */
#define STSAFE_A120_EMULATOR_SUBJECT_PRIVATE_KEY_SLOT 0x13U

/** Generate Key command data before the curve identifier: tag, slot, usage limit and filler. */
#define STSAFE_A120_EMULATOR_GENERATE_KEY_HEADER_LENGTH 6U

/** Generate Signature command data before the digest: slot and length of the digest. */
#define STSAFE_A120_EMULATOR_SIGNATURE_HEADER_LENGTH 3U

/** Point representation of an uncompressed point: the first byte of a NIST public key. */
#define STSAFE_A120_EMULATOR_UNCOMPRESSED_POINT 0x04U

/** Global usage limit of the private key table: its meaning is not documented. */
#define STSAFE_A120_EMULATOR_GLOBAL_USAGE_LIMIT 0xffffU

/** Access condition of key generation in a private key slot record: never. */
#define STSAFE_A120_EMULATOR_GENERATE_KEY_NEVER 0U
/** Access condition of key generation in a private key slot record: free. */
#define STSAFE_A120_EMULATOR_GENERATE_KEY_FREE  1U

/** Curve identifier (OID) of NIST P-256, as STSELib encodes it. */
static const uint8_t stsafe_a120_emulator_p256_oid[] = {0x2a, 0x86, 0x48, 0xce,
							0x3d, 0x03, 0x01, 0x07};
/** Curve identifier (OID) of NIST P-384, as STSELib encodes it. */
static const uint8_t stsafe_a120_emulator_p384_oid[] = {0x2b, 0x81, 0x04, 0x00, 0x22};
/** Curve identifier (OID) of NIST P-521, as STSELib encodes it. */
static const uint8_t stsafe_a120_emulator_p521_oid[] = {0x2b, 0x81, 0x04, 0x00, 0x23};

/** A curve that the emulator generates key pairs on. */
struct stsafe_a120_emulator_curve_description {
	/** Curve identifier. */
	const uint8_t *oid;
	/** Length of the curve identifier. */
	size_t oid_length;
	/** Size of the curve in bits. */
	size_t bits;
	/** Size of one coordinate, and of R and S of a signature, in bytes. */
	size_t coordinate_size;
	/** Hash of the HMAC that derives the nonce of a deterministic signature (RFC 6979). */
	psa_algorithm_t nonce_hash;
};

/** Curves, in the order of enum stsafe_a120_emulator_curve. */
static const struct stsafe_a120_emulator_curve_description stsafe_a120_emulator_curves[] = {
	[STSAFE_A120_EMULATOR_CURVE_NIST_P256] = {stsafe_a120_emulator_p256_oid,
						  sizeof(stsafe_a120_emulator_p256_oid), 256U, 32U,
						  PSA_ALG_SHA_256},
	[STSAFE_A120_EMULATOR_CURVE_NIST_P384] = {stsafe_a120_emulator_p384_oid,
						  sizeof(stsafe_a120_emulator_p384_oid), 384U, 48U,
						  PSA_ALG_SHA_384},
	[STSAFE_A120_EMULATOR_CURVE_NIST_P521] = {stsafe_a120_emulator_p521_oid,
						  sizeof(stsafe_a120_emulator_p521_oid), 521U, 66U,
						  PSA_ALG_SHA_512},
};

/** Authorization flags of a private key slot of the SPL05 profile (AN6053 section 2). */
struct stsafe_a120_emulator_private_key_policy {
	/** Slot number. */
	uint8_t slot;
	/** Generate Key is allowed, without authentication. */
	bool generation_allowed;
	/** Generate Signature is allowed. */
	bool signature_allowed;
	/** Establish Key is allowed. Not modelled: only reported in the private key table. */
	bool key_establishment_allowed;
	/** The flags may be changed once. */
	bool change_right;
};

/** Private key slots, in the order of the private key table. */
static const struct stsafe_a120_emulator_private_key_policy
	stsafe_a120_emulator_private_key_policies[STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT] = {
		{STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, false, true, false, false},
		{1U, true, true, false, true},
		{2U, true, true, false, true},
		{3U, true, true, false, true},
		{4U, true, true, false, true},
		{STSAFE_A120_EMULATOR_EPHEMERAL_KEY_SLOT, true, false, true, true},
};

/** Run-time content of a private key slot. */
struct stsafe_a120_emulator_key_pair {
	/** Content reported by the backend API. */
	struct stsafe_a120_emulator_private_key_slot content;
	/** Volatile PSA key of the key pair, PSA_KEY_ID_NULL when the slot is empty. */
	psa_key_id_t key;
};

/**
 * Start of the device certificate in zone 0: an X.509 certificate up to its serial number, the
 * 11 bytes at offset 15 that STSELib reads as the device identifier. The rest of the zone is 0.
 */
static const uint8_t stsafe_a120_emulator_certificate_start[] = {
	0x30, 0x82, 0x01, 0xf0,       /* Certificate: SEQUENCE of 496 bytes */
	0x30, 0x82, 0x01, 0x96,       /* To-be-signed certificate: SEQUENCE of 406 bytes */
	0xa0, 0x03, 0x02, 0x01, 0x02, /* Version 3 */
	0x02, 0x0b,                   /* Serial number: INTEGER of 11 bytes */
	0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
};

/**
 * Product data: entries of a sub-tag, a length and a value. The first one is the mask
 * identification, whose last two bytes are the mask number: 0x6000 and above for an STSAFE-A120
 * in STSELib. A second entry with arbitrary content follows, which a host must skip.
 */
static const uint8_t stsafe_a120_emulator_product_data[] = {
	0x01, 0x03, 0x00, 0x00, 0x00, /* Mask identification: the mask number goes in bytes 3-4 */
	0x02, 0x02, 0x5a, 0xa5,       /* Further entry */
};

/** Offset of the mask number in the product data. */
#define STSAFE_A120_EMULATOR_MASK_NUMBER_OFFSET 3U

/** Command authorization record of one command. */
struct stsafe_a120_emulator_authorization {
	/** Command code. */
	uint8_t command;
	/** Code of the extended command, when the command is the extended command prefix. */
	uint8_t extended_command;
	/** Access condition: enum stsafe_a120_emulator_command_access. */
	uint8_t access;
	/** Host encryption flags: STSAFE_A120_EMULATOR_ENCRYPT_*. */
	uint8_t encryption;
};

/**
 * Command authorization of a new device: every command modelled is free, without encryption, like
 * the SPL05 profile (AN6053 table 5).
 */
static const struct stsafe_a120_emulator_authorization
	stsafe_a120_emulator_default_authorizations[] = {
		{.command = STSAFE_A120_EMULATOR_COMMAND_ECHO,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_RESET,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_READ,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_UPDATE,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_VERIFY_MAC,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_PUT_ATTRIBUTE,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_QUERY,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_ENCRYPT,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_DECRYPT,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		 .extended_command = STSAFE_A120_EMULATOR_EXTENDED_WRITE_HOST_KEY_PLAINTEXT,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		 .extended_command = STSAFE_A120_EMULATOR_EXTENDED_DERIVE_KEYS,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		 .extended_command = STSAFE_A120_EMULATOR_EXTENDED_WRITE_SYMMETRIC_KEY_PLAINTEXT,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
		{.command = STSAFE_A120_EMULATOR_COMMAND_EXTENDED,
		 .extended_command = STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY,
		 .access = STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE},
};

/** Number of commands modelled. */
#define STSAFE_A120_EMULATOR_AUTHORIZATION_COUNT                                                   \
	ARRAY_SIZE(stsafe_a120_emulator_default_authorizations)

/** Piece of the input of a MAC. */
struct stsafe_a120_emulator_segment {
	/** Bytes. */
	const uint8_t *bytes;
	/** Number of bytes. */
	size_t length;
};

/** Constant configuration of one emulator, from the devicetree. */
struct stsafe_a120_emulator_configuration {
	/** Supply switch control: enable-gpios of the power domain. Pulled to off (R27). */
	struct gpio_dt_spec supply_control;
	/** Active-low RESET line. Pulled low (R42). */
	struct gpio_dt_spec reset;
	/** Time for VCC to fall to 0.3 V after power-off: off-on-delay-us of the power domain. */
	uint32_t discharge_time_us;
};

/** Run-time state of one emulator. */
struct stsafe_a120_emulator_data {
	/** The emulator, for the GPIO callbacks. */
	const struct emul *target;
	/** GPIO callback of the supply switch control. */
	struct gpio_callback supply_control_callback;
	/** GPIO callback of RESET. */
	struct gpio_callback reset_callback;
	/** The supply is on. */
	bool supply_on;
	/** RESET is low. */
	bool reset_low;
	/** Uptime in ticks from which the device answers, once powered and out of reset. */
	int64_t ready_at;
	/** Uptime in ticks at which VCC has fallen to 0.3 V after the last power-off. */
	int64_t discharged_at;
	/** Uptime in ticks at which the processing of the last command ends. */
	int64_t processing_until;
	/** Uptime in ticks of the last bus activity: transfer, end of reset or wake-up. */
	int64_t last_activity;
	/** Uptime in ticks at which the device is awake, after a wake-up from standby. */
	int64_t awake_at;
	/** The standby mode is enabled (LOW POWER MODE attribute). */
	bool standby_enabled;
	/** Idle bus time to standby, in milliseconds. */
	uint32_t idle_time_to_standby_ms;
	/** Transfers still to refuse. */
	unsigned int refusals_to_inject;
	/** The next response gets a wrong CRC. */
	bool corrupt_next_response;
	/** The next R-MAC gets a wrong bit. */
	bool corrupt_next_response_mac;
	/** State of the random byte generator. */
	uint32_t random_state;
	/** Mask number in the product data. */
	uint16_t mask_number;
	/** Host key slot. */
	struct stsafe_a120_emulator_host_key_slot host_key_slot;
	/** Provisioning control field: write host key in plaintext allowed. */
	bool plaintext_provisioning_allowed;
	/** Provisioning control field: host keys may be written over provisioned ones. */
	bool reprovisioning_allowed;
	/** Command authorization records, in the order of the default records. */
	struct stsafe_a120_emulator_authorization
		authorizations[STSAFE_A120_EMULATOR_AUTHORIZATION_COUNT];
	/** Command data in plaintext, when the command data is encrypted. */
	uint8_t command_plaintext[STSAFE_A120_EMULATOR_FRAME_SIZE_MAX];
	/** Response of the last command: status, length, data and CRC. */
	uint8_t response[STSAFE_A120_EMULATOR_RESPONSE_SIZE_MAX];
	/** Length of the response, 0 when there is none. */
	size_t response_length;
	/** Content of the data zones. */
	uint8_t zones[STSAFE_A120_EMULATOR_ZONES_SIZE];
	/** Access condition of Read of each zone. */
	uint8_t zone_read_access[STSAFE_A120_EMULATOR_ZONE_COUNT];
	/** Access condition of Update of each zone. */
	uint8_t zone_update_access[STSAFE_A120_EMULATOR_ZONE_COUNT];
	/** The access condition of Read of each zone may still be changed. */
	bool zone_read_change_right[STSAFE_A120_EMULATOR_ZONE_COUNT];
	/** The access condition of Update of each zone may still be changed. */
	bool zone_update_change_right[STSAFE_A120_EMULATOR_ZONE_COUNT];
	/** Symmetric key slots. */
	struct stsafe_a120_emulator_symmetric_key_table symmetric_keys;
	/** Private key slots, in the order of stsafe_a120_emulator_private_key_policies. */
	struct stsafe_a120_emulator_key_pair key_pairs[STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT];
	/** Counters. */
	struct stsafe_a120_emulator_statistics statistics;
};

/**
 * @brief Physical level of a line: the output level of the GPIO emulator, or the board pull when
 * the pin is not an output.
 *
 * @param line Line on the GPIO emulator.
 * @param pulled_high The board pulls the line high when it is not driven.
 *
 * @retval true  The line is high.
 * @retval false The line is low.
 */
static bool stsafe_a120_emulator_line_is_high(const struct gpio_dt_spec *line, bool pulled_high)
{
	gpio_flags_t flags = 0;

	(void)gpio_emul_flags_get_dt(line, &flags);
	if ((flags & GPIO_OUTPUT) == 0U) {
		return pulled_high;
	}

	return gpio_emul_output_get_dt(line) == 1;
}

/**
 * @brief Follow the supply switch control and RESET, and check the power sequence.
 *
 * The volatile state of the device starts again each time it leaves reset.
 *
 * @param data Emulator state.
 * @param configuration Emulator configuration.
 */
static void
stsafe_a120_emulator_update_power(struct stsafe_a120_emulator_data *data,
				  const struct stsafe_a120_emulator_configuration *configuration)
{
	bool control_active_low = (configuration->supply_control.dt_flags & GPIO_ACTIVE_LOW) != 0U;
	bool control_high = stsafe_a120_emulator_line_is_high(&configuration->supply_control, true);
	bool supply_on = control_high != control_active_low;
	bool reset_low = !stsafe_a120_emulator_line_is_high(&configuration->reset, false);
	bool back_powered = !supply_on && !reset_low;
	bool was_back_powered = !data->supply_on && !data->reset_low;
	int64_t now = k_uptime_ticks();

	if (supply_on && !data->supply_on) {
		data->statistics.power_ups++;
		if (!reset_low) {
			data->statistics.supply_on_with_reset_released++;
		}
		if (now < data->discharged_at) {
			data->statistics.supply_on_before_discharge++;
		}
	}

	if (!supply_on && data->supply_on) {
		if (!reset_low) {
			data->statistics.supply_off_with_reset_released++;
		}
		data->discharged_at =
			now + (int64_t)k_us_to_ticks_ceil64(configuration->discharge_time_us);
	}

	if (back_powered && !was_back_powered) {
		data->statistics.reset_released_without_supply++;
	}

	/* The device leaves reset: RESET released with the supply on, or the supply rises with
	 * RESET high.
	 */
	if (supply_on && !reset_low && (!data->supply_on || data->reset_low)) {
		data->ready_at =
			now + (int64_t)k_ms_to_ticks_ceil64(STSAFE_A120_EMULATOR_I2C_READY_TIME_MS);
		data->processing_until = 0;
		data->last_activity = data->ready_at;
		data->awake_at = 0;
		data->response_length = 0;
	}

	data->supply_on = supply_on;
	data->reset_low = reset_low;
}

/**
 * @brief GPIO callback: the supply switch control changed.
 *
 * @param port GPIO emulator port.
 * @param callback Callback of the emulator.
 * @param pins Pins that changed.
 */
static void stsafe_a120_emulator_supply_control_changed(const struct device *port,
							struct gpio_callback *callback,
							gpio_port_pins_t pins)
{
	struct stsafe_a120_emulator_data *data =
		CONTAINER_OF(callback, struct stsafe_a120_emulator_data, supply_control_callback);

	ARG_UNUSED(port);
	ARG_UNUSED(pins);

	stsafe_a120_emulator_update_power(data, data->target->cfg);
}

/**
 * @brief GPIO callback: RESET changed.
 *
 * @param port GPIO emulator port.
 * @param callback Callback of the emulator.
 * @param pins Pins that changed.
 */
static void stsafe_a120_emulator_reset_changed(const struct device *port,
					       struct gpio_callback *callback,
					       gpio_port_pins_t pins)
{
	struct stsafe_a120_emulator_data *data =
		CONTAINER_OF(callback, struct stsafe_a120_emulator_data, reset_callback);

	ARG_UNUSED(port);
	ARG_UNUSED(pins);

	stsafe_a120_emulator_update_power(data, data->target->cfg);
}

/**
 * @brief Check whether the device acknowledges its address.
 *
 * @param data Emulator state.
 *
 * @retval true  The device is powered, out of reset and past tI2C_READY.
 * @retval false The device does not answer.
 */
static bool stsafe_a120_emulator_answers(const struct stsafe_a120_emulator_data *data)
{
	return data->supply_on && !data->reset_low && (k_uptime_ticks() >= data->ready_at);
}

/**
 * @brief Wake the device from standby, if it is in standby or waking up.
 *
 * The device enters standby when the bus has been idle for the idle time, counted from the end of
 * the processing of the last command. The first transfer in standby wakes it up.
 *
 * @param data Emulator state.
 * @param now Uptime in ticks.
 *
 * @retval true  The device is in standby or still waking up: the transfer is not acknowledged.
 * @retval false The device is awake.
 */
static bool stsafe_a120_emulator_wakes_up(struct stsafe_a120_emulator_data *data, int64_t now)
{
	int64_t idle_since;

	if (!data->standby_enabled) {
		return false;
	}
	if (now < data->awake_at) {
		return true;
	}

	idle_since = MAX(data->last_activity, data->processing_until);
	if (now < idle_since + (int64_t)k_ms_to_ticks_ceil64(data->idle_time_to_standby_ms)) {
		return false;
	}

	data->awake_at = now + (int64_t)k_us_to_ticks_ceil64(STSAFE_A120_EMULATOR_WAKE_TIME_US);
	data->last_activity = data->awake_at;

	return true;
}

/**
 * @brief Processing time of a command.
 *
 * The execution times that STSELib waits for on the STSAFE-A120 when it does not poll the
 * response. STSELib gives none for Write host key, Put attribute, Write symmetric key plaintext and
 * Erase symmetric key slot: the time of Update, which also writes the non-volatile memory, is
 * assumed. Nor for Encrypt, Decrypt and Derive keys: the time of Generate MAC is assumed.
 *
 * @param command Command code.
 * @param extended_command Code of the extended command, for the extended command prefix.
 *
 * @return Processing time in milliseconds.
 */
static uint32_t stsafe_a120_emulator_processing_time_ms(uint8_t command, uint8_t extended_command)
{
	switch (command) {
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM:
		return 4U;
	case STSAFE_A120_EMULATOR_COMMAND_READ:
		return 23U;
	case STSAFE_A120_EMULATOR_COMMAND_UPDATE:
	case STSAFE_A120_EMULATOR_COMMAND_PUT_ATTRIBUTE:
		return 22U;
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC:
	case STSAFE_A120_EMULATOR_COMMAND_VERIFY_MAC:
	case STSAFE_A120_EMULATOR_COMMAND_ENCRYPT:
	case STSAFE_A120_EMULATOR_COMMAND_DECRYPT:
		return 23U;
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY:
		return 32U;
	case STSAFE_A120_EMULATOR_COMMAND_QUERY:
		return 5U;
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE:
		return 37U;
	case STSAFE_A120_EMULATOR_COMMAND_EXTENDED:
		switch (extended_command) {
		case STSAFE_A120_EMULATOR_EXTENDED_WRITE_HOST_KEY_PLAINTEXT:
		case STSAFE_A120_EMULATOR_EXTENDED_WRITE_SYMMETRIC_KEY_PLAINTEXT:
		case STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY:
			return 22U;
		case STSAFE_A120_EMULATOR_EXTENDED_DERIVE_KEYS:
			return 23U;
		default:
			return 2U;
		}
	default:
		/* Echo, Reset, and the frames and commands that are refused. */
		return 2U;
	}
}

/**
 * @brief Find the command authorization record of a command.
 *
 * @param data Emulator state.
 * @param command Command code.
 * @param extended_command Code of the extended command, for the extended command prefix.
 *
 * @return The record, or NULL if the command is not modelled.
 */
static struct stsafe_a120_emulator_authorization *
stsafe_a120_emulator_find_authorization(struct stsafe_a120_emulator_data *data, uint8_t command,
					uint8_t extended_command)
{
	for (size_t index = 0; index < STSAFE_A120_EMULATOR_AUTHORIZATION_COUNT; index++) {
		struct stsafe_a120_emulator_authorization *record = &data->authorizations[index];

		if ((record->command == command) &&
		    ((command != STSAFE_A120_EMULATOR_COMMAND_EXTENDED) ||
		     (record->extended_command == extended_command))) {
			return record;
		}
	}

	return NULL;
}

/**
 * @brief Size of one host key of the host key slot.
 *
 * @param slot Host key slot.
 *
 * @return Size of the host MAC key, and of the host cipher key, in bytes.
 */
static size_t
stsafe_a120_emulator_host_key_size(const struct stsafe_a120_emulator_host_key_slot *slot)
{
	return (slot->key_type == STSAFE_A120_EMULATOR_HOST_KEY_AES_256)
		       ? STSAFE_A120_EMULATOR_AES_256_KEY_SIZE
		       : STSAFE_A120_EMULATOR_AES_128_KEY_SIZE;
}

/**
 * @brief Import a host key as a volatile PSA key.
 *
 * PSA is initialised first: the tests may send frames before the driver initialises it.
 *
 * @param key Key material.
 * @param key_size Size of the key in bytes.
 * @param usage Usage of the key.
 * @param algorithm Algorithm of the key.
 * @param[out] key_identifier Identifier of the key, to destroy after use.
 *
 * @return Status of psa_crypto_init() or of psa_import_key().
 */
static psa_status_t stsafe_a120_emulator_import_key(const uint8_t *key, size_t key_size,
						    psa_key_usage_t usage,
						    psa_algorithm_t algorithm,
						    psa_key_id_t *key_identifier)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t status;

	status = psa_crypto_init();
	if (status != PSA_SUCCESS) {
		return status;
	}

	psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attributes, PSA_BYTES_TO_BITS(key_size));
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, algorithm);
	status = psa_import_key(&attributes, key, key_size, key_identifier);
	psa_reset_key_attributes(&attributes);

	return status;
}

/**
 * @brief Fill a subject block: MAC sequence counter, most significant byte first, subject, then
 * the padding 0x80 and zeros.
 *
 * @param[out] block Subject block, one AES block.
 * @param counter MAC sequence counter.
 * @param subject Subject: MAC or encryption, of the command or of the response.
 */
static void stsafe_a120_emulator_subject_block(uint8_t *block, uint32_t counter, uint8_t subject)
{
	memset(block, 0, STSAFE_A120_EMULATOR_AES_BLOCK_SIZE);
	sys_put_be32(counter, block);
	block[sizeof(counter)] = subject;
	block[sizeof(counter) + 1U] = STSAFE_A120_EMULATOR_PADDING_START;
}

/**
 * @brief Compute a MAC of the host session: AES-CMAC with the host MAC key over a subject block
 * and segments, truncated to STSAFE_A120_EMULATOR_MAC_SIZE bytes.
 *
 * @param slot Host key slot, provisioned.
 * @param counter MAC sequence counter of the subject block.
 * @param subject Subject of the subject block: C-MAC or R-MAC.
 * @param segments Pieces of the MAC input after the subject block.
 * @param segment_count Number of pieces.
 * @param[out] mac MAC, STSAFE_A120_EMULATOR_MAC_SIZE bytes.
 *
 * @retval true  Success.
 * @retval false PSA failed.
 */
static bool stsafe_a120_emulator_session_mac(const struct stsafe_a120_emulator_host_key_slot *slot,
					     uint32_t counter, uint8_t subject,
					     const struct stsafe_a120_emulator_segment *segments,
					     size_t segment_count, uint8_t *mac)
{
	psa_mac_operation_t operation = PSA_MAC_OPERATION_INIT;
	psa_key_id_t key_identifier = PSA_KEY_ID_NULL;
	uint8_t block[STSAFE_A120_EMULATOR_AES_BLOCK_SIZE];
	uint8_t full_mac[STSAFE_A120_EMULATOR_AES_BLOCK_SIZE];
	size_t length = 0;
	psa_status_t status;

	stsafe_a120_emulator_subject_block(block, counter, subject);

	status = stsafe_a120_emulator_import_key(
		slot->keys, stsafe_a120_emulator_host_key_size(slot), PSA_KEY_USAGE_SIGN_MESSAGE,
		PSA_ALG_CMAC, &key_identifier);
	if (status == PSA_SUCCESS) {
		status = psa_mac_sign_setup(&operation, key_identifier, PSA_ALG_CMAC);
	}
	if (status == PSA_SUCCESS) {
		status = psa_mac_update(&operation, block, sizeof(block));
	}
	for (size_t index = 0; (status == PSA_SUCCESS) && (index < segment_count); index++) {
		status = psa_mac_update(&operation, segments[index].bytes, segments[index].length);
	}
	if (status == PSA_SUCCESS) {
		status = psa_mac_sign_finish(&operation, full_mac, sizeof(full_mac), &length);
	}
	(void)psa_mac_abort(&operation);
	(void)psa_destroy_key(key_identifier);

	if (status != PSA_SUCCESS) {
		return false;
	}
	memcpy(mac, full_mac, STSAFE_A120_EMULATOR_MAC_SIZE);

	return true;
}

/**
 * @brief Encrypt or decrypt data of the host session in place: AES-CBC with the host cipher key,
 * under the AES-ECB encryption of a subject block as initial value.
 *
 * The CBC chaining is done here over single AES-ECB blocks, not with the CBC mode of PSA that the
 * platform layer of the driver uses: a misuse of either is not hidden by the other.
 *
 * @param slot Host key slot, provisioned.
 * @param counter MAC sequence counter of the subject block.
 * @param subject Subject of the subject block: command or response encryption.
 * @param encrypt True to encrypt, false to decrypt.
 * @param[in,out] buffer Data, whole blocks.
 * @param length Length of the data in bytes.
 *
 * @retval true  Success.
 * @retval false PSA failed.
 */
static bool
stsafe_a120_emulator_session_cipher(const struct stsafe_a120_emulator_host_key_slot *slot,
				    uint32_t counter, uint8_t subject, bool encrypt,
				    uint8_t *buffer, size_t length)
{
	const size_t key_size = stsafe_a120_emulator_host_key_size(slot);
	psa_key_id_t key_identifier = PSA_KEY_ID_NULL;
	uint8_t chaining[STSAFE_A120_EMULATOR_AES_BLOCK_SIZE];
	uint8_t input[STSAFE_A120_EMULATOR_AES_BLOCK_SIZE];
	uint8_t output[STSAFE_A120_EMULATOR_AES_BLOCK_SIZE];
	size_t output_length = 0;
	psa_status_t status;

	status = stsafe_a120_emulator_import_key(&slot->keys[key_size], key_size,
						 PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
						 PSA_ALG_ECB_NO_PADDING, &key_identifier);

	/* Initial value: the subject block encrypted with AES-ECB. */
	stsafe_a120_emulator_subject_block(input, counter, subject);
	if (status == PSA_SUCCESS) {
		status = psa_cipher_encrypt(key_identifier, PSA_ALG_ECB_NO_PADDING, input,
					    sizeof(input), chaining, sizeof(chaining),
					    &output_length);
	}

	for (size_t offset = 0; (status == PSA_SUCCESS) && (offset < length);
	     offset += STSAFE_A120_EMULATOR_AES_BLOCK_SIZE) {
		uint8_t *block = &buffer[offset];

		if (encrypt) {
			/* C(i) = E(P(i) xor C(i-1)) */
			for (size_t index = 0; index < sizeof(input); index++) {
				input[index] = block[index] ^ chaining[index];
			}
			status = psa_cipher_encrypt(key_identifier, PSA_ALG_ECB_NO_PADDING, input,
						    sizeof(input), output, sizeof(output),
						    &output_length);
			memcpy(block, output, sizeof(output));
			memcpy(chaining, output, sizeof(chaining));
		} else {
			/* P(i) = D(C(i)) xor C(i-1) */
			memcpy(input, block, sizeof(input));
			status = psa_cipher_decrypt(key_identifier, PSA_ALG_ECB_NO_PADDING, input,
						    sizeof(input), output, sizeof(output),
						    &output_length);
			for (size_t index = 0; index < sizeof(output); index++) {
				block[index] = output[index] ^ chaining[index];
			}
			memcpy(chaining, input, sizeof(chaining));
		}
	}
	(void)psa_destroy_key(key_identifier);

	return status == PSA_SUCCESS;
}

/**
 * @brief Find a data zone.
 *
 * @param zone Zone index.
 *
 * @return The zone, or NULL if there is no such zone.
 */
static const struct stsafe_a120_emulator_zone *stsafe_a120_emulator_find_zone(uint8_t zone)
{
	return (zone < STSAFE_A120_EMULATOR_ZONE_COUNT) ? &stsafe_a120_emulator_zones[zone] : NULL;
}

/**
 * @brief Offset of a data zone in the zone memory of the emulator: the sizes of the zones before
 * it.
 *
 * @param zone Zone index, valid.
 *
 * @return Offset of the first byte of the zone.
 */
static size_t stsafe_a120_emulator_zone_start(uint8_t zone)
{
	size_t start = 0;

	for (uint8_t index = 0; index < zone; index++) {
		start += stsafe_a120_emulator_zones[index].size;
	}

	return start;
}

/**
 * @brief Check that an access stays inside a zone.
 *
 * @param zone Data zone.
 * @param offset Offset of the first byte in the zone.
 * @param length Number of bytes.
 *
 * @retval true  The access ends inside the zone.
 * @retval false It goes beyond its end.
 */
static bool stsafe_a120_emulator_fits_in_zone(const struct stsafe_a120_emulator_zone *zone,
					      size_t offset, size_t length)
{
	return (offset <= zone->size) && (length <= (zone->size - offset));
}

/**
 * @brief Check the access condition of a data zone.
 *
 * @param access Access condition of the zone.
 * @param authenticated The command carried a valid C-MAC.
 *
 * @retval true  Always granted, or host access with a valid C-MAC.
 * @retval false Not granted.
 */
static bool stsafe_a120_emulator_access_is_granted(uint8_t access, bool authenticated)
{
	return (access == STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS) ||
	       ((access == STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST) && authenticated);
}

/**
 * @brief Next random byte: a 32-bit xorshift sequence.
 *
 * @param data Emulator state.
 *
 * @return Random byte.
 */
static uint8_t stsafe_a120_emulator_random_byte(struct stsafe_a120_emulator_data *data)
{
	uint32_t state = data->random_state;

	state ^= state << 13;
	state ^= state >> 17;
	state ^= state << 5;
	data->random_state = state;

	return (uint8_t)state;
}

/**
 * @brief Echo command: answer the data of the command.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_echo(struct stsafe_a120_emulator_data *data,
					 const uint8_t *command_data, size_t command_length,
					 uint8_t *response_data, size_t *response_length)
{
	ARG_UNUSED(data);

	memcpy(response_data, command_data, command_length);
	*response_length = command_length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Reset command: no data. The emulator has no volatile state to end.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_reset_command(struct stsafe_a120_emulator_data *data,
						  const uint8_t *command_data,
						  size_t command_length, uint8_t *response_data,
						  size_t *response_length)
{
	ARG_UNUSED(data);
	ARG_UNUSED(command_data);
	ARG_UNUSED(response_data);
	ARG_UNUSED(response_length);

	return (command_length == 0U) ? STSAFE_A120_EMULATOR_STATUS_OK
				      : STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
}

/**
 * @brief Generate Random command: subject 0x00 and a number of bytes.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_generate_random(struct stsafe_a120_emulator_data *data,
						    const uint8_t *command_data,
						    size_t command_length, uint8_t *response_data,
						    size_t *response_length)
{
	size_t length;

	if ((command_length != 2U) || (command_data[1] == 0U)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (command_data[0] != 0x00U) {
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	length = command_data[1];
	for (size_t index = 0; index < length; index++) {
		response_data[index] = stsafe_a120_emulator_random_byte(data);
	}
	*response_length = length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Check the change of access condition that the option byte of Read or Update requests.
 *
 * @param option Option byte.
 * @param access Current access condition of the operation.
 * @param change_right The change right of the access condition is held.
 *
 * @return STSAFE_A120_EMULATOR_STATUS_OK when no change is requested or the change is allowed,
 *         STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED without the change right,
 *         STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA for an unknown or less strict
 *         access condition.
 */
static uint8_t stsafe_a120_emulator_check_access_change(uint8_t option, uint8_t access,
							bool change_right)
{
	const uint8_t new_access = option & STSAFE_A120_EMULATOR_OPTION_ACCESS_MASK;

	if ((option & STSAFE_A120_EMULATOR_OPTION_CHANGE) == 0U) {
		return STSAFE_A120_EMULATOR_STATUS_OK;
	}
	if (!change_right) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}
	if (((new_access != STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS) &&
	     (new_access != STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST) &&
	     (new_access != STSAFE_A120_EMULATOR_ZONE_ACCESS_AUTHENTICATION_AND_HOST) &&
	     (new_access != STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER)) ||
	    (new_access < access)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Apply the change of access condition that the option byte of Read or Update requests,
 * after the command: the new access condition, and the change right kept only if requested.
 *
 * @param option Option byte, its change checked.
 * @param[in,out] access Access condition of the operation.
 * @param[in,out] change_right Change right of the access condition.
 */
static void stsafe_a120_emulator_apply_access_change(uint8_t option, uint8_t *access,
						     bool *change_right)
{
	if ((option & STSAFE_A120_EMULATOR_OPTION_CHANGE) != 0U) {
		*access = option & STSAFE_A120_EMULATOR_OPTION_ACCESS_MASK;
		*change_right = *change_right &&
				((option & STSAFE_A120_EMULATOR_OPTION_CHANGE_RIGHT) != 0U);
	}
}

/**
 * @brief Read command: option, zone, offset and length, offset and length most significant byte
 * first. The option may change the access condition of Read.
 *
 * @param data Emulator state.
 * @param authenticated The command carried a valid C-MAC.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_read(struct stsafe_a120_emulator_data *data, bool authenticated,
					 const uint8_t *command_data, size_t command_length,
					 uint8_t *response_data, size_t *response_length)
{
	const struct stsafe_a120_emulator_zone *zone;
	size_t offset;
	size_t length;

	uint8_t status;

	if (command_length != STSAFE_A120_EMULATOR_READ_DATA_LENGTH) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	zone = stsafe_a120_emulator_find_zone(command_data[1]);
	if (zone == NULL) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}
	status = stsafe_a120_emulator_check_access_change(
		command_data[0], data->zone_read_access[command_data[1]],
		data->zone_read_change_right[command_data[1]]);
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		return status;
	}

	offset = sys_get_be16(&command_data[2]);
	length = sys_get_be16(&command_data[4]);
	if (length == 0U) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (length > STSAFE_A120_EMULATOR_RESPONSE_DATA_SIZE_MAX) {
		return STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED;
	}
	if (!stsafe_a120_emulator_access_is_granted(data->zone_read_access[command_data[1]],
						    authenticated)) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}
	if (!stsafe_a120_emulator_fits_in_zone(zone, offset, length)) {
		return STSAFE_A120_EMULATOR_STATUS_BOUNDARY_EXCEEDED;
	}

	memcpy(response_data,
	       &data->zones[stsafe_a120_emulator_zone_start(command_data[1]) + offset], length);
	*response_length = length;
	data->statistics.read_bytes += length;
	stsafe_a120_emulator_apply_access_change(command_data[0],
						 &data->zone_read_access[command_data[1]],
						 &data->zone_read_change_right[command_data[1]]);

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Update command: option, zone, offset most significant byte first, and the bytes to
 * write. The update is atomic whatever the option. The data of a counter zone are written by
 * Decrement only. The option may change the access condition of Update.
 *
 * @param data Emulator state.
 * @param authenticated The command carried a valid C-MAC.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_update(struct stsafe_a120_emulator_data *data,
					   bool authenticated, const uint8_t *command_data,
					   size_t command_length, uint8_t *response_data,
					   size_t *response_length)
{
	const struct stsafe_a120_emulator_zone *zone;
	size_t offset;
	size_t length;

	uint8_t status;

	ARG_UNUSED(response_data);
	ARG_UNUSED(response_length);

	if (command_length <= STSAFE_A120_EMULATOR_UPDATE_HEADER_LENGTH) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	zone = stsafe_a120_emulator_find_zone(command_data[1]);
	if (zone == NULL) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}

	if (zone->counter) {
		return STSAFE_A120_EMULATOR_STATUS_WRONG_ZONE_TYPE;
	}
	status = stsafe_a120_emulator_check_access_change(
		command_data[0], data->zone_update_access[command_data[1]],
		data->zone_update_change_right[command_data[1]]);
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		return status;
	}

	offset = sys_get_be16(&command_data[2]);
	length = command_length - STSAFE_A120_EMULATOR_UPDATE_HEADER_LENGTH;
	if (!stsafe_a120_emulator_access_is_granted(data->zone_update_access[command_data[1]],
						    authenticated)) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}
	if (!stsafe_a120_emulator_fits_in_zone(zone, offset, length)) {
		return STSAFE_A120_EMULATOR_STATUS_BOUNDARY_EXCEEDED;
	}

	memcpy(&data->zones[stsafe_a120_emulator_zone_start(command_data[1]) + offset],
	       &command_data[STSAFE_A120_EMULATOR_UPDATE_HEADER_LENGTH], length);
	stsafe_a120_emulator_apply_access_change(command_data[0],
						 &data->zone_update_access[command_data[1]],
						 &data->zone_update_change_right[command_data[1]]);

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Find a private key slot.
 *
 * @param data Emulator state.
 * @param slot Slot number.
 * @param[out] policy Authorization flags of the slot.
 *
 * @return The key pair of the slot, or NULL if there is no such slot.
 */
static struct stsafe_a120_emulator_key_pair *
stsafe_a120_emulator_find_key_pair(struct stsafe_a120_emulator_data *data, uint8_t slot,
				   const struct stsafe_a120_emulator_private_key_policy **policy)
{
	for (size_t index = 0; index < STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT; index++) {
		if (stsafe_a120_emulator_private_key_policies[index].slot == slot) {
			*policy = &stsafe_a120_emulator_private_key_policies[index];
			return &data->key_pairs[index];
		}
	}

	return NULL;
}

/**
 * @brief Put a key pair in a private key slot, in place of its previous key pair.
 *
 * PSA is initialised first: the tests may send frames before the driver initialises it. The key
 * may be exported, for stsafe_a120_emulator_get_content().
 *
 * @param pair Private key slot.
 * @param content Content of the slot: curve and usage limit of the key pair.
 * @param private_key Private key to import, or NULL to generate a key pair.
 *
 * @return Status of psa_crypto_init(), psa_generate_key() or psa_import_key(). On failure the
 *         slot is empty.
 */
static psa_status_t
stsafe_a120_emulator_put_key_pair(struct stsafe_a120_emulator_key_pair *pair,
				  const struct stsafe_a120_emulator_private_key_slot *content,
				  const uint8_t *private_key)
{
	const struct stsafe_a120_emulator_curve_description *curve =
		&stsafe_a120_emulator_curves[content->curve];
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t status;

	status = psa_crypto_init();
	if (status != PSA_SUCCESS) {
		return status;
	}

	if (pair->key != PSA_KEY_ID_NULL) {
		(void)psa_destroy_key(pair->key);
	}
	memset(pair, 0, sizeof(*pair));

	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, curve->bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
	psa_set_key_algorithm(&attributes, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_ANY_HASH));
	if (private_key == NULL) {
		status = psa_generate_key(&attributes, &pair->key);
	} else {
		status = psa_import_key(&attributes, private_key, curve->coordinate_size,
					&pair->key);
	}
	psa_reset_key_attributes(&attributes);
	if (status != PSA_SUCCESS) {
		pair->key = PSA_KEY_ID_NULL;
		return status;
	}

	pair->content = *content;

	return PSA_SUCCESS;
}

/**
 * @brief Generate a key pair in a private key slot, in place of its previous key pair.
 *
 * @param pair Private key slot.
 * @param curve Curve of the key pair.
 * @param usage_limit Usage limit given by the command.
 *
 * @return Status of stsafe_a120_emulator_put_key_pair(). On failure the slot is empty.
 */
static psa_status_t
stsafe_a120_emulator_generate_key_pair(struct stsafe_a120_emulator_key_pair *pair,
				       enum stsafe_a120_emulator_curve curve, uint16_t usage_limit)
{
	const struct stsafe_a120_emulator_private_key_slot content = {
		.present = true,
		.curve = curve,
		.usage_limit = usage_limit,
	};

	return stsafe_a120_emulator_put_key_pair(pair, &content, NULL);
}

/**
 * @brief Generate the device key of slot 0 if the slot is still empty, as the part is delivered
 * with it.
 *
 * @param data Emulator state.
 *
 * @retval true  Slot 0 holds the device key.
 * @retval false PSA failed.
 */
static bool stsafe_a120_emulator_prepare_device_key(struct stsafe_a120_emulator_data *data)
{
	const struct stsafe_a120_emulator_private_key_policy *policy;
	struct stsafe_a120_emulator_key_pair *pair = stsafe_a120_emulator_find_key_pair(
		data, STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, &policy);

	if (pair->content.present) {
		return true;
	}

	return stsafe_a120_emulator_generate_key_pair(pair, STSAFE_A120_EMULATOR_CURVE_NIST_P256,
						      STSAFE_A120_EMULATOR_GLOBAL_USAGE_LIMIT) ==
	       PSA_SUCCESS;
}

/**
 * @brief Find a curve by its identifier.
 *
 * @param oid Curve identifier.
 * @param oid_length Length of the curve identifier.
 * @param[out] curve Curve.
 *
 * @retval true  A curve that the emulator generates key pairs on.
 * @retval false Any other curve.
 */
static bool stsafe_a120_emulator_find_curve(const uint8_t *oid, size_t oid_length,
					    enum stsafe_a120_emulator_curve *curve)
{
	for (size_t index = 0; index < ARRAY_SIZE(stsafe_a120_emulator_curves); index++) {
		if ((stsafe_a120_emulator_curves[index].oid_length == oid_length) &&
		    (memcmp(stsafe_a120_emulator_curves[index].oid, oid, oid_length) == 0)) {
			*curve = (enum stsafe_a120_emulator_curve)index;
			return true;
		}
	}

	return false;
}

/**
 * @brief Generate Key command in a private key slot: subject tag, slot, usage limit and filler,
 * then the curve identifier as a length and an OID, values most significant byte first. Answers
 * the public key: point representation 0x04, then X and Y, each after its length.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_generate_key(struct stsafe_a120_emulator_data *data,
						 const uint8_t *command_data, size_t command_length,
						 uint8_t *response_data, size_t *response_length)
{
	const size_t oid_offset =
		STSAFE_A120_EMULATOR_GENERATE_KEY_HEADER_LENGTH + sizeof(uint16_t);
	const struct stsafe_a120_emulator_private_key_policy *policy;
	struct stsafe_a120_emulator_key_pair *pair;
	enum stsafe_a120_emulator_curve curve;
	uint8_t public_key[STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX];
	size_t coordinate_size;
	size_t public_key_length;
	size_t length = 0;

	if (command_length < oid_offset) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (command_data[0] != STSAFE_A120_EMULATOR_SUBJECT_PRIVATE_KEY_SLOT) {
		/* Generation of other keys, for example local envelope keys. */
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}
	if (sys_get_be16(&command_data[STSAFE_A120_EMULATOR_GENERATE_KEY_HEADER_LENGTH]) !=
	    (command_length - oid_offset)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	pair = stsafe_a120_emulator_find_key_pair(data, command_data[1], &policy);
	if (pair == NULL) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}
	if (!policy->generation_allowed) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}
	if (!stsafe_a120_emulator_find_curve(&command_data[oid_offset], command_length - oid_offset,
					     &curve)) {
		/* Brainpool, Edwards25519 and Curve25519 are not modelled. */
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	if ((stsafe_a120_emulator_generate_key_pair(pair, curve, sys_get_be16(&command_data[2])) !=
	     PSA_SUCCESS) ||
	    (psa_export_public_key(pair->key, public_key, sizeof(public_key), &public_key_length) !=
	     PSA_SUCCESS)) {
		return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
	}

	coordinate_size = stsafe_a120_emulator_curves[curve].coordinate_size;
	response_data[length++] = STSAFE_A120_EMULATOR_UNCOMPRESSED_POINT;
	for (size_t coordinate = 0; coordinate < 2U; coordinate++) {
		sys_put_be16((uint16_t)coordinate_size, &response_data[length]);
		length += sizeof(uint16_t);
		memcpy(&response_data[length], &public_key[1U + (coordinate * coordinate_size)],
		       coordinate_size);
		length += coordinate_size;
	}
	*response_length = length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Generate Signature command with a private key slot: slot, length of the digest (most
 * significant byte first) and digest. Answers the ECDSA signature: R, then S, each after its
 * length.
 *
 * The signature is deterministic (RFC 6979), whatever the length of the digest: the randomized
 * ECDSA of the Oberon PSA engine draws each P-521 nonce on 528 bits and retries until it is below
 * the order of the curve, about 128 times, which takes many seconds on an emulated CPU.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_generate_signature(struct stsafe_a120_emulator_data *data,
						       const uint8_t *command_data,
						       size_t command_length,
						       uint8_t *response_data,
						       size_t *response_length)
{
	const struct stsafe_a120_emulator_private_key_policy *policy;
	struct stsafe_a120_emulator_key_pair *pair;
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	size_t signature_length;
	size_t coordinate_size;
	size_t length = 0;
	psa_status_t status;

	if ((command_length <= STSAFE_A120_EMULATOR_SIGNATURE_HEADER_LENGTH) ||
	    (sys_get_be16(&command_data[1]) !=
	     (command_length - STSAFE_A120_EMULATOR_SIGNATURE_HEADER_LENGTH))) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	pair = stsafe_a120_emulator_find_key_pair(data, command_data[0], &policy);
	if (pair == NULL) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}
	if ((command_data[0] == STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT) &&
	    !stsafe_a120_emulator_prepare_device_key(data)) {
		return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
	}
	if (!pair->content.present) {
		return STSAFE_A120_EMULATOR_STATUS_KEY_NOT_FOUND;
	}
	if (!policy->signature_allowed) {
		return STSAFE_A120_EMULATOR_STATUS_WRONG_KEY_USAGE;
	}

	status = psa_sign_hash(pair->key,
			       PSA_ALG_DETERMINISTIC_ECDSA(
				       stsafe_a120_emulator_curves[pair->content.curve].nonce_hash),
			       &command_data[STSAFE_A120_EMULATOR_SIGNATURE_HEADER_LENGTH],
			       command_length - STSAFE_A120_EMULATOR_SIGNATURE_HEADER_LENGTH,
			       signature, sizeof(signature), &signature_length);
	if (status == PSA_ERROR_INVALID_ARGUMENT) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (status != PSA_SUCCESS) {
		return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
	}

	/* PSA gives R then S, each of the size of a coordinate. */
	coordinate_size = signature_length / 2U;
	for (size_t half = 0; half < 2U; half++) {
		sys_put_be16((uint16_t)coordinate_size, &response_data[length]);
		length += sizeof(uint16_t);
		memcpy(&response_data[length], &signature[half * coordinate_size], coordinate_size);
		length += coordinate_size;
	}
	*response_length = length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Private key table: number of slots, filler, global usage limit, then per slot its number,
 * a presence flag, two bytes of authorization flags and, for a slot that holds a key pair, the
 * curve identifier as a length and an OID. Values most significant byte first.
 *
 * Authorization flags in the bit order of the STSELib structure, first field in bit 0. First
 * byte: bit 7 change right. Second byte: bit 0 key establishment, bit 2 signature generation over
 * a digest, bits 4 and 5 access condition of key generation (0 never, 1 free).
 *
 * @param data Emulator state.
 * @param[out] response_data Response data.
 * @param[out] response_length Length of the response data.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_private_key_table(struct stsafe_a120_emulator_data *data,
						      uint8_t *response_data,
						      size_t *response_length)
{
	size_t length = 0;

	if (!stsafe_a120_emulator_prepare_device_key(data)) {
		return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
	}

	response_data[length++] = STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT;
	response_data[length++] = 0x00;
	sys_put_be16(STSAFE_A120_EMULATOR_GLOBAL_USAGE_LIMIT, &response_data[length]);
	length += sizeof(uint16_t);

	for (size_t index = 0; index < STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT; index++) {
		const struct stsafe_a120_emulator_private_key_policy *policy =
			&stsafe_a120_emulator_private_key_policies[index];
		const struct stsafe_a120_emulator_private_key_slot *content =
			&data->key_pairs[index].content;

		response_data[length++] = policy->slot;
		response_data[length++] = content->present ? 1U : 0U;
		response_data[length++] = policy->change_right ? BIT(7) : 0U;
		response_data[length++] =
			(policy->key_establishment_allowed ? BIT(0) : 0U) |
			(policy->signature_allowed ? BIT(2) : 0U) |
			(uint8_t)((policy->generation_allowed
					   ? STSAFE_A120_EMULATOR_GENERATE_KEY_FREE
					   : STSAFE_A120_EMULATOR_GENERATE_KEY_NEVER)
				  << 4);
		if (content->present) {
			const struct stsafe_a120_emulator_curve_description *curve =
				&stsafe_a120_emulator_curves[content->curve];

			sys_put_be16((uint16_t)curve->oid_length, &response_data[length]);
			length += sizeof(uint16_t);
			memcpy(&response_data[length], curve->oid, curve->oid_length);
			length += curve->oid_length;
		}
	}
	*response_length = length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Data partition record of each zone: index, type (0x00 data zone, 0x01 counter zone),
 * access conditions with their change rights, size, and for a counter zone the counter value.
 * Values most significant byte first.
 *
 * @param data Emulator state.
 * @param[out] response_data Number of zones, then the records.
 *
 * @return Length of the response data.
 */
static size_t stsafe_a120_emulator_data_partition(const struct stsafe_a120_emulator_data *data,
						  uint8_t *response_data)
{
	size_t length = 0;

	response_data[length++] = STSAFE_A120_EMULATOR_ZONE_COUNT;
	for (uint8_t index = 0; index < STSAFE_A120_EMULATOR_ZONE_COUNT; index++) {
		const struct stsafe_a120_emulator_zone *zone = &stsafe_a120_emulator_zones[index];
		const uint8_t change_rights = (data->zone_read_change_right[index]
						       ? STSAFE_A120_EMULATOR_READ_CHANGE_RIGHT
						       : 0U) |
					      (data->zone_update_change_right[index]
						       ? STSAFE_A120_EMULATOR_UPDATE_CHANGE_RIGHT
						       : 0U);

		response_data[length++] = index;
		response_data[length++] = zone->counter ? 0x01U : 0x00U;
		response_data[length++] =
			(uint8_t)(change_rights | (data->zone_read_access[index] << 4) |
				  data->zone_update_access[index]);
		sys_put_be16((uint16_t)zone->size, &response_data[length]);
		length += sizeof(uint16_t);
		if (zone->counter) {
			sys_put_be32(STSAFE_A120_EMULATOR_COUNTER_INITIAL_VALUE,
				     &response_data[length]);
			length += sizeof(uint32_t);
		}
	}

	return length;
}

/**
 * @brief Command authorization: change rights (none), number of records, then per command its
 * code, the code of the extended command for the extended command prefix, its access condition
 * and its host encryption flags.
 *
 * @param data Emulator state.
 * @param[out] response_data Response data.
 *
 * @return Length of the response data.
 */
static size_t
stsafe_a120_emulator_command_authorization(const struct stsafe_a120_emulator_data *data,
					   uint8_t *response_data)
{
	size_t length = 0;

	response_data[length++] = 0x00;
	response_data[length++] = STSAFE_A120_EMULATOR_AUTHORIZATION_COUNT;
	for (size_t index = 0; index < STSAFE_A120_EMULATOR_AUTHORIZATION_COUNT; index++) {
		const struct stsafe_a120_emulator_authorization *record =
			&data->authorizations[index];

		response_data[length++] = record->command;
		if (record->command == STSAFE_A120_EMULATOR_COMMAND_EXTENDED) {
			response_data[length++] = record->extended_command;
		}
		response_data[length++] = record->access;
		response_data[length++] = record->encryption;
	}

	return length;
}

/**
 * @brief Host key slot V2: presence flag, key type, then the MAC sequence counter most significant
 * byte first.
 *
 * @param data Emulator state.
 * @param[out] response_data Response data.
 *
 * @return Length of the response data.
 */
static size_t
stsafe_a120_emulator_host_key_slot_record(const struct stsafe_a120_emulator_data *data,
					  uint8_t *response_data)
{
	const struct stsafe_a120_emulator_host_key_slot *slot = &data->host_key_slot;

	response_data[0] = slot->provisioned ? 1U : 0U;
	response_data[1] = slot->provisioned ? (uint8_t)slot->key_type : 0U;
	sys_put_be32(slot->provisioned ? slot->counter : 0U, &response_data[2]);

	return 2U + sizeof(uint32_t);
}

/**
 * @brief Query command: a subject tag, followed by the slot number for the provisioning control
 * fields of a symmetric key slot.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_query(struct stsafe_a120_emulator_data *data,
					  const uint8_t *command_data, size_t command_length,
					  uint8_t *response_data, size_t *response_length)
{
	if ((command_length != 0U) &&
	    (command_data[0] == STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_PROVISIONING)) {
		return stsafe_a120_emulator_symmetric_query_provisioning(
			&data->symmetric_keys, &command_data[1], command_length - 1U, response_data,
			response_length);
	}
	if (command_length != 1U) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	switch (command_data[0]) {
	case STSAFE_A120_EMULATOR_QUERY_PRODUCT_DATA:
		memcpy(response_data, stsafe_a120_emulator_product_data,
		       sizeof(stsafe_a120_emulator_product_data));
		sys_put_be16(data->mask_number,
			     &response_data[STSAFE_A120_EMULATOR_MASK_NUMBER_OFFSET]);
		*response_length = sizeof(stsafe_a120_emulator_product_data);
		return STSAFE_A120_EMULATOR_STATUS_OK;
	case STSAFE_A120_EMULATOR_QUERY_DATA_PARTITION:
		*response_length = stsafe_a120_emulator_data_partition(data, response_data);
		return STSAFE_A120_EMULATOR_STATUS_OK;
	case STSAFE_A120_EMULATOR_QUERY_PRIVATE_KEY_TABLE:
		return stsafe_a120_emulator_private_key_table(data, response_data, response_length);
	case STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_TABLE:
		return stsafe_a120_emulator_symmetric_query_table(&data->symmetric_keys,
								  response_data, response_length);
	case STSAFE_A120_EMULATOR_QUERY_COMMAND_AUTHORIZATION:
		*response_length = stsafe_a120_emulator_command_authorization(data, response_data);
		return STSAFE_A120_EMULATOR_STATUS_OK;
	case STSAFE_A120_EMULATOR_QUERY_HOST_KEY_SLOT:
		*response_length = stsafe_a120_emulator_host_key_slot_record(data, response_data);
		return STSAFE_A120_EMULATOR_STATUS_OK;
	case STSAFE_A120_EMULATOR_QUERY_HOST_KEY_PROVISIONING:
		/* Flags in the bit order of STSELib, change right still available; no
		 * authentication key slot.
		 */
		response_data[0] = STSAFE_A120_EMULATOR_PROVISIONING_CHANGE_RIGHT |
				   (data->plaintext_provisioning_allowed
					    ? STSAFE_A120_EMULATOR_PROVISIONING_PLAINTEXT
					    : 0U) |
				   (data->reprovisioning_allowed
					    ? STSAFE_A120_EMULATOR_PROVISIONING_REPROVISION
					    : 0U);
		response_data[1] = 0x00;
		*response_length = 2U;
		return STSAFE_A120_EMULATOR_STATUS_OK;
	default:
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}
}

/**
 * @brief Write host key V2 in plaintext: three bytes of padding, the key type, then the host MAC
 * key and the host cipher key. The MAC sequence counter starts at 0.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_write_host_key_plaintext(struct stsafe_a120_emulator_data *data,
							     const uint8_t *command_data,
							     size_t command_length)
{
	struct stsafe_a120_emulator_host_key_slot *slot = &data->host_key_slot;
	uint8_t key_type;
	size_t keys_length;

	if (command_length <= STSAFE_A120_EMULATOR_HOST_KEY_HEADER_LENGTH) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	key_type = command_data[STSAFE_A120_EMULATOR_HOST_KEY_HEADER_LENGTH - 1U];
	keys_length = command_length - STSAFE_A120_EMULATOR_HOST_KEY_HEADER_LENGTH;
	if (((key_type == STSAFE_A120_EMULATOR_HOST_KEY_AES_128) &&
	     (keys_length != (2U * STSAFE_A120_EMULATOR_AES_128_KEY_SIZE))) ||
	    ((key_type == STSAFE_A120_EMULATOR_HOST_KEY_AES_256) &&
	     (keys_length != (2U * STSAFE_A120_EMULATOR_AES_256_KEY_SIZE))) ||
	    (key_type > STSAFE_A120_EMULATOR_HOST_KEY_AES_256)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (!data->plaintext_provisioning_allowed ||
	    (slot->provisioned && !data->reprovisioning_allowed)) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}

	memset(slot, 0, sizeof(*slot));
	memcpy(slot->keys, &command_data[STSAFE_A120_EMULATOR_HOST_KEY_HEADER_LENGTH], keys_length);
	slot->key_type = (enum stsafe_a120_emulator_host_key_type)key_type;
	slot->provisioned = true;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Put attribute command: a subject tag, then the attribute. Only the provisioning control
 * fields of a symmetric key slot are modelled.
 *
 * @param data Emulator state.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_put_attribute(struct stsafe_a120_emulator_data *data,
						  const uint8_t *command_data,
						  size_t command_length)
{
	if ((command_length == 0U) ||
	    (command_data[0] != STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_PROVISIONING)) {
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	return stsafe_a120_emulator_symmetric_put_provisioning(
		&data->symmetric_keys, &command_data[1], command_length - 1U);
}

/**
 * @brief Execute an extended command.
 *
 * @param data Emulator state.
 * @param extended_command Code of the extended command.
 * @param command_data Data of the command, in plaintext.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response, in plaintext.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_execute_extended(struct stsafe_a120_emulator_data *data,
						     uint8_t extended_command,
						     const uint8_t *command_data,
						     size_t command_length, uint8_t *response_data,
						     size_t *response_length)
{
	switch (extended_command) {
	case STSAFE_A120_EMULATOR_EXTENDED_WRITE_HOST_KEY_PLAINTEXT:
		return stsafe_a120_emulator_write_host_key_plaintext(data, command_data,
								     command_length);
	case STSAFE_A120_EMULATOR_EXTENDED_DERIVE_KEYS:
		return stsafe_a120_emulator_symmetric_derive(&data->symmetric_keys, command_data,
							     command_length, response_data,
							     response_length);
	case STSAFE_A120_EMULATOR_EXTENDED_WRITE_SYMMETRIC_KEY_PLAINTEXT:
		return stsafe_a120_emulator_symmetric_write(&data->symmetric_keys, command_data,
							    command_length);
	case STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY:
		return stsafe_a120_emulator_symmetric_erase(&data->symmetric_keys, command_data,
							    command_length);
	default:
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}
}

/**
 * @brief Execute a command.
 *
 * @param data Emulator state.
 * @param command Command code.
 * @param extended_command Code of the extended command, for the extended command prefix.
 * @param authenticated The command carried a valid C-MAC.
 * @param command_data Data of the command, in plaintext.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response, in plaintext.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_execute(struct stsafe_a120_emulator_data *data, uint8_t command,
					    uint8_t extended_command, bool authenticated,
					    const uint8_t *command_data, size_t command_length,
					    uint8_t *response_data, size_t *response_length)
{
	switch (command) {
	case STSAFE_A120_EMULATOR_COMMAND_ECHO:
		return stsafe_a120_emulator_echo(data, command_data, command_length, response_data,
						 response_length);
	case STSAFE_A120_EMULATOR_COMMAND_RESET:
		return stsafe_a120_emulator_reset_command(data, command_data, command_length,
							  response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM:
		return stsafe_a120_emulator_generate_random(data, command_data, command_length,
							    response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_READ:
		return stsafe_a120_emulator_read(data, authenticated, command_data, command_length,
						 response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_UPDATE:
		return stsafe_a120_emulator_update(data, authenticated, command_data,
						   command_length, response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC:
	case STSAFE_A120_EMULATOR_COMMAND_VERIFY_MAC:
		return stsafe_a120_emulator_symmetric_mac(
			&data->symmetric_keys, command == STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC,
			command_data, command_length, response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_PUT_ATTRIBUTE:
		return stsafe_a120_emulator_put_attribute(data, command_data, command_length);
	case STSAFE_A120_EMULATOR_COMMAND_ENCRYPT:
	case STSAFE_A120_EMULATOR_COMMAND_DECRYPT:
		return stsafe_a120_emulator_symmetric_cipher(
			&data->symmetric_keys, command == STSAFE_A120_EMULATOR_COMMAND_ENCRYPT,
			command_data, command_length, response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY:
		return stsafe_a120_emulator_generate_key(data, command_data, command_length,
							 response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_QUERY:
		return stsafe_a120_emulator_query(data, command_data, command_length, response_data,
						  response_length);
	case STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE:
		return stsafe_a120_emulator_generate_signature(data, command_data, command_length,
							       response_data, response_length);
	case STSAFE_A120_EMULATOR_COMMAND_EXTENDED:
		return stsafe_a120_emulator_execute_extended(data, extended_command, command_data,
							     command_length, response_data,
							     response_length);
	default:
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}
}

/**
 * @brief Check the C-MAC of a command and count it: a valid C-MAC increments the MAC sequence
 * counter and clears the count of wrong ones; the last allowed wrong C-MAC blocks the host MAC key.
 *
 * C-MAC input after the subject block (counter before the command, C-MAC subject): 0x00, the
 * first bytes of the frame as sent, the length of the command data most significant byte first,
 * the command data as sent.
 *
 * @param data Emulator state.
 * @param header First bytes of the frame: command code, and the extended command code if any.
 * @param header_length Number of first bytes.
 * @param command_data Command data as sent, encrypted or not, without the C-MAC.
 * @param command_length Length of the command data.
 * @param mac C-MAC of the command.
 *
 * @return STSAFE_A120_EMULATOR_STATUS_OK for a valid C-MAC, or the status of the refusal.
 */
static uint8_t stsafe_a120_emulator_check_command_mac(struct stsafe_a120_emulator_data *data,
						      const uint8_t *header, size_t header_length,
						      const uint8_t *command_data,
						      size_t command_length, const uint8_t *mac)
{
	struct stsafe_a120_emulator_host_key_slot *slot = &data->host_key_slot;
	const uint8_t mac_type = STSAFE_A120_EMULATOR_MAC_TYPE_COMMAND;
	uint8_t length_field[sizeof(uint16_t)];
	uint8_t expected[STSAFE_A120_EMULATOR_MAC_SIZE];
	volatile uint8_t difference = 0U;
	const struct stsafe_a120_emulator_segment segments[] = {
		{&mac_type, sizeof(mac_type)},
		{header, header_length},
		{length_field, sizeof(length_field)},
		{command_data, command_length},
	};

	if (!slot->provisioned) {
		return STSAFE_A120_EMULATOR_STATUS_KEY_NOT_FOUND;
	}
	if (slot->blocked) {
		return STSAFE_A120_EMULATOR_STATUS_KEY_BLOCKED;
	}
	if (slot->counter == STSAFE_A120_EMULATOR_MAC_COUNTER_MAX) {
		return STSAFE_A120_EMULATOR_STATUS_MAC_COUNTER_MAXIMUM_REACHED;
	}

	sys_put_be16((uint16_t)command_length, length_field);
	if (!stsafe_a120_emulator_session_mac(slot, slot->counter,
					      STSAFE_A120_EMULATOR_SUBJECT_COMMAND_MAC, segments,
					      ARRAY_SIZE(segments), expected)) {
		return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
	}
	for (size_t index = 0; index < sizeof(expected); index++) {
		difference |= expected[index] ^ mac[index];
	}

	if (difference != 0U) {
		data->statistics.invalid_c_macs++;
		slot->consecutive_invalid_c_macs++;
		if (slot->consecutive_invalid_c_macs >= STSAFE_A120_EMULATOR_C_MAC_FAILURE_LIMIT) {
			slot->blocked = true;
		}
		return STSAFE_A120_EMULATOR_STATUS_INVALID_C_MAC;
	}

	data->statistics.valid_c_macs++;
	slot->consecutive_invalid_c_macs = 0;
	slot->counter++;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Remove the padding of decrypted command data: 0x80, then zeros up to the end of the last
 * block.
 *
 * @param plaintext Decrypted command data.
 * @param[in,out] length Length with the padding, then without it.
 *
 * @retval true  Valid padding, removed.
 * @retval false No valid padding in the last block.
 */
static bool stsafe_a120_emulator_remove_padding(const uint8_t *plaintext, size_t *length)
{
	size_t end = *length;

	while ((end > 0U) && ((*length - end) < STSAFE_A120_EMULATOR_AES_BLOCK_SIZE)) {
		end--;
		if (plaintext[end] == STSAFE_A120_EMULATOR_PADDING_START) {
			*length = end;
			return true;
		}
		if (plaintext[end] != 0x00U) {
			return false;
		}
	}

	return false;
}

/**
 * @brief Protect the response data of a command of the host session: encrypt it if the command
 * authorization says so, then append the R-MAC.
 *
 * Encryption pads the data with 0x80 and zeros to whole blocks (a full block when the data fills
 * its last block); empty data stays empty. R-MAC input after the subject block (counter after the
 * command, R-MAC subject): 0x80, the first bytes of the command frame, the length and the data of
 * the command as sent, the status, the length and the data of the response as sent.
 *
 * @param data Emulator state, with the response data in place.
 * @param encrypt The response data is encrypted.
 * @param header First bytes of the command frame.
 * @param header_length Number of first bytes.
 * @param command_data Command data as sent, without the C-MAC.
 * @param command_length Length of the command data.
 * @param[in,out] response_length Length of the response data, then of the protected response data.
 *
 * @return STSAFE_A120_EMULATOR_STATUS_OK, or the status of the failure.
 */
static uint8_t stsafe_a120_emulator_protect_response(struct stsafe_a120_emulator_data *data,
						     bool encrypt, const uint8_t *header,
						     size_t header_length,
						     const uint8_t *command_data,
						     size_t command_length, size_t *response_length)
{
	const struct stsafe_a120_emulator_host_key_slot *slot = &data->host_key_slot;
	uint8_t *response_data = &data->response[STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET];
	const uint8_t mac_type = STSAFE_A120_EMULATOR_MAC_TYPE_RESPONSE;
	const uint8_t status = STSAFE_A120_EMULATOR_STATUS_OK;
	const size_t length = *response_length;
	const size_t padded_length =
		(encrypt && (length > 0U))
			? ROUND_UP(length + 1U, STSAFE_A120_EMULATOR_AES_BLOCK_SIZE)
			: length;
	uint8_t command_length_field[sizeof(uint16_t)];
	uint8_t response_length_field[sizeof(uint16_t)];
	const struct stsafe_a120_emulator_segment segments[] = {
		{&mac_type, sizeof(mac_type)},
		{header, header_length},
		{command_length_field, sizeof(command_length_field)},
		{command_data, command_length},
		{&status, sizeof(status)},
		{response_length_field, sizeof(response_length_field)},
		{response_data, padded_length},
	};

	if ((padded_length + STSAFE_A120_EMULATOR_MAC_SIZE) >
	    STSAFE_A120_EMULATOR_RESPONSE_DATA_SIZE_MAX) {
		return STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED;
	}

	if (padded_length > length) {
		response_data[length] = STSAFE_A120_EMULATOR_PADDING_START;
		memset(&response_data[length + 1U], 0, padded_length - length - 1U);
		if (!stsafe_a120_emulator_session_cipher(
			    slot, slot->counter, STSAFE_A120_EMULATOR_SUBJECT_RESPONSE_ENCRYPTION,
			    true, response_data, padded_length)) {
			return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
		}
	}

	sys_put_be16((uint16_t)command_length, command_length_field);
	sys_put_be16((uint16_t)padded_length, response_length_field);

	if (!stsafe_a120_emulator_session_mac(
		    slot, slot->counter, STSAFE_A120_EMULATOR_SUBJECT_RESPONSE_MAC, segments,
		    ARRAY_SIZE(segments), &response_data[padded_length])) {
		return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
	}
	if (data->corrupt_next_response_mac) {
		data->corrupt_next_response_mac = false;
		response_data[padded_length] ^= 0x01U;
	}
	*response_length = padded_length + STSAFE_A120_EMULATOR_MAC_SIZE;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Handle a command frame with a valid CRC: protection, access condition, decryption,
 * execution, then protection of the response.
 *
 * @param data Emulator state.
 * @param frame Command frame without its CRC.
 * @param length Length of the frame without its CRC.
 * @param[out] command Command code, for the processing time.
 * @param[out] extended_command Code of the extended command, for the processing time.
 * @param[out] response_length Length of the response data.
 *
 * @return Response status.
 */
static uint8_t stsafe_a120_emulator_handle(struct stsafe_a120_emulator_data *data,
					   const uint8_t *frame, size_t length, uint8_t *command,
					   uint8_t *extended_command, size_t *response_length)
{
	uint8_t *response_data = &data->response[STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET];
	const struct stsafe_a120_emulator_authorization *authorization;
	const uint8_t protection = frame[0] & (uint8_t)~STSAFE_A120_EMULATOR_COMMAND_MASK;
	const uint8_t *command_data;
	size_t header_length = 1U;
	size_t command_length;
	bool authenticated = false;
	uint8_t status;

	*command = frame[0] & STSAFE_A120_EMULATOR_COMMAND_MASK;
	if (*command == STSAFE_A120_EMULATOR_COMMAND_EXTENDED) {
		if (length < 2U) {
			return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
		}
		*extended_command = frame[1];
		header_length = 2U;
	}
	command_data = &frame[header_length];
	command_length = length - header_length;

	authorization = stsafe_a120_emulator_find_authorization(data, *command, *extended_command);
	if ((authorization == NULL) ||
	    ((protection != 0U) && (protection != STSAFE_A120_EMULATOR_PROTECTION_ALL))) {
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	if (protection != 0U) {
		if (command_length < STSAFE_A120_EMULATOR_MAC_SIZE) {
			return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
		}
		command_length -= STSAFE_A120_EMULATOR_MAC_SIZE;
		status = stsafe_a120_emulator_check_command_mac(data, frame, header_length,
								command_data, command_length,
								&command_data[command_length]);
		if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
			return status;
		}
		authenticated = true;
	}

	if (((authorization->access == STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST) &&
	     !authenticated) ||
	    (authorization->access == STSAFE_A120_EMULATOR_COMMAND_ACCESS_NEVER) ||
	    ((authorization->encryption != 0U) && !authenticated)) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}

	if ((authorization->encryption & STSAFE_A120_EMULATOR_ENCRYPT_COMMAND) != 0U) {
		size_t plaintext_length = command_length;

		if ((command_length == 0U) ||
		    ((command_length % STSAFE_A120_EMULATOR_AES_BLOCK_SIZE) != 0U)) {
			return STSAFE_A120_EMULATOR_STATUS_COMMAND_DECRYPTION_ERROR;
		}
		memcpy(data->command_plaintext, command_data, command_length);
		if (!stsafe_a120_emulator_session_cipher(
			    &data->host_key_slot, data->host_key_slot.counter,
			    STSAFE_A120_EMULATOR_SUBJECT_COMMAND_ENCRYPTION, false,
			    data->command_plaintext, command_length)) {
			return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
		}
		if (!stsafe_a120_emulator_remove_padding(data->command_plaintext,
							 &plaintext_length)) {
			return STSAFE_A120_EMULATOR_STATUS_COMMAND_DECRYPTION_ERROR;
		}
		status = stsafe_a120_emulator_execute(
			data, *command, *extended_command, authenticated, data->command_plaintext,
			plaintext_length, response_data, response_length);
	} else {
		status = stsafe_a120_emulator_execute(data, *command, *extended_command,
						      authenticated, command_data, command_length,
						      response_data, response_length);
	}

	if ((status != STSAFE_A120_EMULATOR_STATUS_OK) || !authenticated) {
		return status;
	}

	return stsafe_a120_emulator_protect_response(
		data, (authorization->encryption & STSAFE_A120_EMULATOR_ENCRYPT_RESPONSE) != 0U,
		frame, header_length, command_data, command_length, response_length);
}

/**
 * @brief Check the length and the CRC of a command frame.
 *
 * @param frame Command frame.
 * @param length Length of the frame.
 *
 * @retval true  The frame holds a command code and a correct CRC, and is not too long.
 * @retval false The frame is invalid.
 */
static bool stsafe_a120_emulator_frame_is_valid(const uint8_t *frame, size_t length)
{
	size_t crc_offset;
	uint16_t crc;

	if ((length < (1U + STSAFE_A120_EMULATOR_CRC_SIZE)) ||
	    (length > STSAFE_A120_EMULATOR_COMMAND_SIZE_MAX)) {
		return false;
	}

	crc_offset = length - STSAFE_A120_EMULATOR_CRC_SIZE;
	crc = crc16_ccitt(STSAFE_A120_EMULATOR_CRC_SEED, frame, crc_offset) ^
	      STSAFE_A120_EMULATOR_CRC_FINAL_XOR;

	return crc == sys_get_be16(&frame[crc_offset]);
}

/**
 * @brief Complete the response: status, length and CRC around the response data.
 *
 * @param data Emulator state, with the response data in place.
 * @param status Response status.
 * @param response_length Length of the response data.
 */
static void stsafe_a120_emulator_respond(struct stsafe_a120_emulator_data *data, uint8_t status,
					 size_t response_length)
{
	uint8_t *response = data->response;
	size_t crc_offset = STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET + response_length;
	uint16_t crc;

	response[0] = status;
	sys_put_be16((uint16_t)(response_length + STSAFE_A120_EMULATOR_CRC_SIZE), &response[1]);

	crc = crc16_ccitt(STSAFE_A120_EMULATOR_CRC_SEED, &response[0], 1U);
	crc = crc16_ccitt(crc, &response[STSAFE_A120_EMULATOR_RESPONSE_DATA_OFFSET],
			  response_length);
	crc ^= STSAFE_A120_EMULATOR_CRC_FINAL_XOR;
	if (data->corrupt_next_response) {
		data->corrupt_next_response = false;
		crc = (uint16_t)~crc;
	}
	sys_put_be16(crc, &response[crc_offset]);

	data->response_length = crc_offset + STSAFE_A120_EMULATOR_CRC_SIZE;
}

/**
 * @brief Process a command frame: check it, execute it and prepare the response.
 *
 * @param data Emulator state.
 * @param frame Command frame.
 * @param length Length of the frame.
 * @param now Uptime in ticks.
 */
static void stsafe_a120_emulator_process(struct stsafe_a120_emulator_data *data,
					 const uint8_t *frame, size_t length, int64_t now)
{
	size_t response_length = 0;
	uint8_t command = 0;
	uint8_t extended_command = 0;
	uint8_t status;

	data->statistics.commands++;

	if (stsafe_a120_emulator_frame_is_valid(frame, length)) {
		status = stsafe_a120_emulator_handle(data, frame,
						     length - STSAFE_A120_EMULATOR_CRC_SIZE,
						     &command, &extended_command, &response_length);
	} else {
		data->statistics.invalid_frames++;
		status = STSAFE_A120_EMULATOR_STATUS_COMMUNICATION_ERROR;
	}

	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		response_length = 0;
	}
	stsafe_a120_emulator_respond(data, status, response_length);

	data->processing_until =
		now + (int64_t)k_ms_to_ticks_ceil64(
			      stsafe_a120_emulator_processing_time_ms(command, extended_command));
}

/**
 * @brief I2C emulation transfer: process the command frames written, return the response on reads.
 *
 * @param target STSAFE-A120 emulator.
 * @param messages Messages of the transfer.
 * @param count Number of messages.
 * @param address Target address.
 *
 * @retval 0    Success.
 * @retval -EIO The device does not acknowledge: not ready, processing a command, no response to
 *              read, waking from standby, or a refusal injected by the test.
 */
static int stsafe_a120_emulator_transfer(const struct emul *target, struct i2c_msg *messages,
					 int count, int address)
{
	struct stsafe_a120_emulator_data *data = target->data;
	int64_t now = k_uptime_ticks();

	ARG_UNUSED(address);

	if (!stsafe_a120_emulator_answers(data)) {
		data->statistics.refused_transfers++;
		return -EIO;
	}
	if (data->refusals_to_inject > 0U) {
		data->refusals_to_inject--;
		data->statistics.refused_by_injection++;
		return -EIO;
	}
	if (stsafe_a120_emulator_wakes_up(data, now)) {
		data->statistics.refused_in_standby++;
		return -EIO;
	}
	if (now < data->processing_until) {
		data->statistics.refused_while_processing++;
		return -EIO;
	}

	for (int index = 0; index < count; index++) {
		struct i2c_msg *message = &messages[index];
		size_t copied;

		if ((message->flags & I2C_MSG_READ) == 0U) {
			/* A write without data (address only) is not a command frame. */
			if (message->len != 0U) {
				stsafe_a120_emulator_process(data, message->buf, message->len, now);
			}
			continue;
		}

		if (data->response_length == 0U) {
			data->statistics.refused_while_processing++;
			return -EIO;
		}

		copied = MIN(message->len, data->response_length);
		memcpy(message->buf, data->response, copied);
		memset(&message->buf[copied], 0, message->len - copied);
	}

	data->last_activity = now;
	data->statistics.accepted_transfers++;

	return 0;
}

/** I2C emulation API of the emulator. */
static const struct i2c_emul_api stsafe_a120_emulator_bus_api = {
	.transfer = stsafe_a120_emulator_transfer,
};

/**
 * @brief Reset the emulator to a new device.
 *
 * Restores the content of the data zones and their access conditions, empties the host key slot
 * and restores its provisioning control fields, empties the private and symmetric key slots and
 * restores the control fields of the symmetric ones, restores the command authorization records,
 * disables standby, drops the response in progress, clears the injected conditions and the
 * statistics. The power state follows the supply switch and RESET lines.
 *
 * @param target STSAFE-A120 emulator.
 */
void stsafe_a120_emulator_reset(const struct emul *target)
{
	struct stsafe_a120_emulator_data *data = target->data;

	memset(&data->statistics, 0, sizeof(data->statistics));
	memset(data->zones, 0, sizeof(data->zones));
	memcpy(data->zones, stsafe_a120_emulator_certificate_start,
	       sizeof(stsafe_a120_emulator_certificate_start));
	data->processing_until = 0;
	data->response_length = 0;
	data->standby_enabled = false;
	data->awake_at = 0;
	data->refusals_to_inject = 0;
	data->corrupt_next_response = false;
	data->corrupt_next_response_mac = false;
	data->random_state = STSAFE_A120_EMULATOR_RANDOM_SEED;
	data->mask_number = STSAFE_A120_EMULATOR_DEFAULT_MASK_NUMBER;
	memset(&data->host_key_slot, 0, sizeof(data->host_key_slot));
	data->plaintext_provisioning_allowed = true;
	data->reprovisioning_allowed = false;
	memcpy(data->authorizations, stsafe_a120_emulator_default_authorizations,
	       sizeof(data->authorizations));
	for (uint8_t zone = 0; zone < STSAFE_A120_EMULATOR_ZONE_COUNT; zone++) {
		data->zone_read_access[zone] = stsafe_a120_emulator_zones[zone].read_access;
		data->zone_update_access[zone] = stsafe_a120_emulator_zones[zone].update_access;
		data->zone_read_change_right[zone] = stsafe_a120_emulator_zones[zone].change_right;
		data->zone_update_change_right[zone] =
			stsafe_a120_emulator_zones[zone].change_right;
	}
	stsafe_a120_emulator_symmetric_reset(&data->symmetric_keys);

	/* The device key of a new device is generated when first needed. */
	for (size_t index = 0; index < STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT; index++) {
		if (data->key_pairs[index].key != PSA_KEY_ID_NULL) {
			(void)psa_destroy_key(data->key_pairs[index].key);
		}
	}
	memset(data->key_pairs, 0, sizeof(data->key_pairs));
}

/**
 * @brief Get the statistics since the last reset.
 *
 * @param target STSAFE-A120 emulator.
 * @param[out] statistics Counters.
 */
void stsafe_a120_emulator_get_statistics(const struct emul *target,
					 struct stsafe_a120_emulator_statistics *statistics)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	*statistics = data->statistics;
}

/**
 * @brief Number of power sequence violations since the last reset.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @return Sum of the violation counters of the statistics.
 */
unsigned int stsafe_a120_emulator_violations(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->statistics.supply_on_with_reset_released +
	       data->statistics.supply_on_before_discharge +
	       data->statistics.supply_off_with_reset_released +
	       data->statistics.reset_released_without_supply;
}

/**
 * @brief Check whether the supply of the device is on.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @retval true  The supply switch is on.
 * @retval false The supply switch is off.
 */
bool stsafe_a120_emulator_is_powered(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->supply_on;
}

/**
 * @brief Check whether RESET is low.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @retval true  RESET is driven low, or not driven (board pull-down).
 * @retval false RESET is driven high.
 */
bool stsafe_a120_emulator_is_in_reset(const struct emul *target)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	return data->reset_low;
}

/**
 * @brief Read a data zone directly, without access conditions.
 *
 * @param target STSAFE-A120 emulator.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param[out] buffer Data read.
 * @param length Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such zone, or beyond its end.
 */
int stsafe_a120_emulator_read_zone(const struct emul *target, uint8_t zone, size_t offset,
				   uint8_t *buffer, size_t length)
{
	const struct stsafe_a120_emulator_data *data = target->data;
	const struct stsafe_a120_emulator_zone *found = stsafe_a120_emulator_find_zone(zone);

	if ((found == NULL) || !stsafe_a120_emulator_fits_in_zone(found, offset, length)) {
		return -EINVAL;
	}

	memcpy(buffer, &data->zones[stsafe_a120_emulator_zone_start(zone) + offset], length);

	return 0;
}

/**
 * @brief Write a data zone directly, without access conditions.
 *
 * @param target STSAFE-A120 emulator.
 * @param zone Zone index.
 * @param offset Offset of the first byte in the zone.
 * @param content Bytes to write.
 * @param length Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such zone, or beyond its end.
 */
int stsafe_a120_emulator_write_zone(const struct emul *target, uint8_t zone, size_t offset,
				    const uint8_t *content, size_t length)
{
	struct stsafe_a120_emulator_data *data = target->data;
	const struct stsafe_a120_emulator_zone *found = stsafe_a120_emulator_find_zone(zone);

	if ((found == NULL) || !stsafe_a120_emulator_fits_in_zone(found, offset, length)) {
		return -EINVAL;
	}

	memcpy(&data->zones[stsafe_a120_emulator_zone_start(zone) + offset], content, length);

	return 0;
}

/**
 * @brief Change the access conditions of a data zone, as a change of access condition would (to a
 * stricter one on the real device).
 *
 * @param target STSAFE-A120 emulator.
 * @param zone Zone index.
 * @param read_access Access condition of Read.
 * @param update_access Access condition of Update.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such zone.
 */
int stsafe_a120_emulator_set_zone_access(const struct emul *target, uint8_t zone,
					 enum stsafe_a120_emulator_zone_access read_access,
					 enum stsafe_a120_emulator_zone_access update_access)
{
	struct stsafe_a120_emulator_data *data = target->data;

	if (stsafe_a120_emulator_find_zone(zone) == NULL) {
		return -EINVAL;
	}

	data->zone_read_access[zone] = (uint8_t)read_access;
	data->zone_update_access[zone] = (uint8_t)update_access;

	return 0;
}

/**
 * @brief Get the access conditions of a data zone and their change rights.
 *
 * @param target STSAFE-A120 emulator.
 * @param zone Zone index.
 * @param[out] rights Access conditions and change rights.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such zone.
 */
int stsafe_a120_emulator_get_zone_access(const struct emul *target, uint8_t zone,
					 struct stsafe_a120_emulator_zone_access_rights *rights)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	if (stsafe_a120_emulator_find_zone(zone) == NULL) {
		return -EINVAL;
	}

	rights->read = (enum stsafe_a120_emulator_zone_access)data->zone_read_access[zone];
	rights->read_change_right = data->zone_read_change_right[zone];
	rights->update = (enum stsafe_a120_emulator_zone_access)data->zone_update_access[zone];
	rights->update_change_right = data->zone_update_change_right[zone];

	return 0;
}

/**
 * @brief Get the content of a symmetric key slot, its key included, for the tests.
 *
 * @param target STSAFE-A120 emulator.
 * @param slot Slot number.
 * @param[out] content Content of the slot.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such slot.
 */
int stsafe_a120_emulator_get_symmetric_key_slot(
	const struct emul *target, uint8_t slot,
	struct stsafe_a120_emulator_symmetric_key_slot *content)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	if (slot >= STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT) {
		return -EINVAL;
	}

	*content = data->symmetric_keys.slots[slot];

	return 0;
}

/**
 * @brief Set the provisioning control fields of a symmetric key slot, as for a unit configured
 * before the test.
 *
 * A new device forbids every provisioning method and holds the change right, like the SPL05
 * profile.
 *
 * @param target STSAFE-A120 emulator.
 * @param slot Slot number.
 * @param flags Flags: STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_* bits. The authentication key
 *              bytes of the control fields are unchanged.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such slot.
 */
int stsafe_a120_emulator_set_symmetric_key_provisioning(const struct emul *target, uint8_t slot,
							uint8_t flags)
{
	struct stsafe_a120_emulator_data *data = target->data;

	if (slot >= STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT) {
		return -EINVAL;
	}

	data->symmetric_keys.provisioning[slot][0] = flags;

	return 0;
}

/**
 * @brief Get the content of a private key slot.
 *
 * The device key of slot 0 is generated by the first command or call that needs it.
 *
 * @param target STSAFE-A120 emulator.
 * @param slot Slot number: 0 to 4, or STSAFE_A120_EMULATOR_EPHEMERAL_KEY_SLOT.
 * @param[out] content Content of the slot.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such slot.
 * @retval -EIO    The device key could not be generated.
 */
int stsafe_a120_emulator_get_private_key_slot(const struct emul *target, uint8_t slot,
					      struct stsafe_a120_emulator_private_key_slot *content)
{
	struct stsafe_a120_emulator_data *data = target->data;
	const struct stsafe_a120_emulator_private_key_policy *policy;
	const struct stsafe_a120_emulator_key_pair *pair =
		stsafe_a120_emulator_find_key_pair(data, slot, &policy);

	if (pair == NULL) {
		return -EINVAL;
	}
	if ((slot == STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT) &&
	    !stsafe_a120_emulator_prepare_device_key(data)) {
		return -EIO;
	}

	*content = pair->content;

	return 0;
}

/**
 * @brief Get the public key of the key pair of a private key slot, for the tests that check a
 * signature.
 *
 * @param target STSAFE-A120 emulator.
 * @param slot Slot number.
 * @param[out] public_key Uncompressed point: 0x04, X, then Y.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @retval 0        Success.
 * @retval -EINVAL  No such slot.
 * @retval -ENOENT  The slot holds no key pair.
 * @retval -ENOBUFS The buffer is too small.
 * @retval -EIO     The device key could not be generated, or PSA failed.
 */
int stsafe_a120_emulator_get_public_key(const struct emul *target, uint8_t slot,
					uint8_t *public_key, size_t size, size_t *length)
{
	struct stsafe_a120_emulator_private_key_slot content;
	struct stsafe_a120_emulator_data *data = target->data;
	const struct stsafe_a120_emulator_private_key_policy *policy;
	const struct stsafe_a120_emulator_key_pair *pair;
	int result;

	result = stsafe_a120_emulator_get_private_key_slot(target, slot, &content);
	if (result < 0) {
		return result;
	}
	if (!content.present) {
		return -ENOENT;
	}

	pair = stsafe_a120_emulator_find_key_pair(data, slot, &policy);
	switch (psa_export_public_key(pair->key, public_key, size, length)) {
	case PSA_SUCCESS:
		return 0;
	case PSA_ERROR_BUFFER_TOO_SMALL:
		return -ENOBUFS;
	default:
		return -EIO;
	}
}

/**
 * @brief Enable or disable the standby mode, as the LOW POWER MODE attribute would.
 *
 * With standby enabled, the device enters standby when the bus has been idle for the idle time,
 * after the processing of the last command. In standby it does not acknowledge the first
 * transfer, and wakes up in tWAKE-STDBY (60 us).
 *
 * @param target STSAFE-A120 emulator.
 * @param enabled Standby mode enabled.
 * @param idle_time_ms Idle bus time to standby (IDLE BUS TIME TO STANDBY), in milliseconds.
 */
void stsafe_a120_emulator_set_standby(const struct emul *target, bool enabled,
				      uint32_t idle_time_ms)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->standby_enabled = enabled;
	data->idle_time_to_standby_ms = idle_time_ms;
}

/**
 * @brief Refuse the next transfers, as a bus fault would.
 *
 * @param target STSAFE-A120 emulator.
 * @param count Number of transfers to refuse.
 */
void stsafe_a120_emulator_refuse_next_transfers(const struct emul *target, unsigned int count)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->refusals_to_inject = count;
}

/**
 * @brief Send the next response with a wrong CRC, as a corrupted transfer would.
 *
 * @param target STSAFE-A120 emulator.
 */
void stsafe_a120_emulator_corrupt_next_response(const struct emul *target)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->corrupt_next_response = true;
}

/**
 * @brief Send the next R-MAC with a wrong bit, as a response forged on the bus would. The CRC of
 * the response stays correct.
 *
 * @param target STSAFE-A120 emulator.
 */
void stsafe_a120_emulator_corrupt_next_response_mac(const struct emul *target)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->corrupt_next_response_mac = true;
}

/**
 * @brief Change the mask number of the product data, to emulate another model.
 *
 * STSELib takes the model from it: STSAFE-A100 from 0x4000, STSAFE-A110 from 0x4600, STSAFE-A120
 * from 0x6000, and no known model below 0x4000.
 *
 * @param target STSAFE-A120 emulator.
 * @param mask_number Mask number.
 */
void stsafe_a120_emulator_set_mask_number(const struct emul *target, uint16_t mask_number)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->mask_number = mask_number;
}

/**
 * @brief Get the host key slot.
 *
 * @param target STSAFE-A120 emulator.
 * @param[out] slot Content of the slot.
 */
void stsafe_a120_emulator_get_host_key_slot(const struct emul *target,
					    struct stsafe_a120_emulator_host_key_slot *slot)
{
	const struct stsafe_a120_emulator_data *data = target->data;

	*slot = data->host_key_slot;
}

/**
 * @brief Write the host key slot directly, as for a unit paired before the test.
 *
 * @param target STSAFE-A120 emulator.
 * @param key_type Type of the host keys.
 * @param keys Host MAC key, then host cipher key.
 * @param length Length of the keys: 32 bytes for AES-128 keys, 64 for AES-256 keys.
 * @param counter MAC sequence counter.
 *
 * @retval 0       Success.
 * @retval -EINVAL Unknown key type, or wrong length.
 */
int stsafe_a120_emulator_provision_host_keys(const struct emul *target,
					     enum stsafe_a120_emulator_host_key_type key_type,
					     const uint8_t *keys, size_t length, uint32_t counter)
{
	struct stsafe_a120_emulator_data *data = target->data;
	struct stsafe_a120_emulator_host_key_slot *slot = &data->host_key_slot;

	if (((key_type != STSAFE_A120_EMULATOR_HOST_KEY_AES_128) ||
	     (length != (2U * STSAFE_A120_EMULATOR_AES_128_KEY_SIZE))) &&
	    ((key_type != STSAFE_A120_EMULATOR_HOST_KEY_AES_256) ||
	     (length != (2U * STSAFE_A120_EMULATOR_AES_256_KEY_SIZE)))) {
		return -EINVAL;
	}

	memset(slot, 0, sizeof(*slot));
	memcpy(slot->keys, keys, length);
	slot->key_type = key_type;
	slot->counter = counter;
	slot->provisioned = true;

	return 0;
}

/**
 * @brief Set the provisioning control fields of the host key slot.
 *
 * A new device allows plaintext provisioning and forbids reprovisioning, like the SPL05 profile.
 *
 * @param target STSAFE-A120 emulator.
 * @param plaintext_allowed Write host key in plaintext is allowed.
 * @param reprovision_allowed Host keys may be written again over provisioned ones.
 */
void stsafe_a120_emulator_set_host_key_provisioning(const struct emul *target,
						    bool plaintext_allowed,
						    bool reprovision_allowed)
{
	struct stsafe_a120_emulator_data *data = target->data;

	data->plaintext_provisioning_allowed = plaintext_allowed;
	data->reprovisioning_allowed = reprovision_allowed;
}

/**
 * @brief Get the non-volatile content of the device.
 *
 * Generates the device key of slot 0 first if nothing needed it yet: it never changes.
 *
 * @param target STSAFE-A120 emulator.
 * @param[out] content Content, private keys included.
 *
 * @retval 0    Success.
 * @retval -EIO The device key could not be generated, or PSA did not export a private key.
 */
int stsafe_a120_emulator_get_content(const struct emul *target,
				     struct stsafe_a120_emulator_content *content)
{
	struct stsafe_a120_emulator_data *data = target->data;
	size_t length;

	if (!stsafe_a120_emulator_prepare_device_key(data)) {
		return -EIO;
	}

	memset(content, 0, sizeof(*content));
	memcpy(content->zones, data->zones, sizeof(content->zones));
	for (uint8_t zone = 0; zone < STSAFE_A120_EMULATOR_ZONE_COUNT; zone++) {
		(void)stsafe_a120_emulator_get_zone_access(target, zone,
							   &content->zone_access[zone]);
	}
	content->host_key_slot = data->host_key_slot;
	content->plaintext_provisioning_allowed = data->plaintext_provisioning_allowed;
	content->reprovisioning_allowed = data->reprovisioning_allowed;
	memcpy(content->symmetric_keys, data->symmetric_keys.slots,
	       sizeof(content->symmetric_keys));
	memcpy(content->symmetric_provisioning, data->symmetric_keys.provisioning,
	       sizeof(content->symmetric_provisioning));
	for (size_t index = 0; index < STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT; index++) {
		const struct stsafe_a120_emulator_key_pair *pair = &data->key_pairs[index];
		struct stsafe_a120_emulator_private_key_content *key =
			&content->private_keys[index];

		key->slot = pair->content;
		if (pair->content.present &&
		    (psa_export_key(pair->key, key->private_key, sizeof(key->private_key),
				    &length) != PSA_SUCCESS)) {
			return -EIO;
		}
	}
	content->random_state = data->random_state;

	return 0;
}

/**
 * @brief Start the emulator again with the content of another run, as after a power loss.
 *
 * The rest of the state is the one of stsafe_a120_emulator_reset(). The command authorization
 * records, the mask number and the standby mode, which are not in the content, are then those of
 * a new device.
 *
 * @param target STSAFE-A120 emulator.
 * @param content Content, from stsafe_a120_emulator_get_content().
 *
 * @retval 0       Success.
 * @retval -EINVAL Unknown curve in a private key slot. The device is unchanged.
 * @retval -EIO    PSA did not import a private key. The content of the device is incomplete.
 */
int stsafe_a120_emulator_set_content(const struct emul *target,
				     const struct stsafe_a120_emulator_content *content)
{
	struct stsafe_a120_emulator_data *data = target->data;

	for (size_t index = 0; index < STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT; index++) {
		if ((size_t)content->private_keys[index].slot.curve >=
		    ARRAY_SIZE(stsafe_a120_emulator_curves)) {
			return -EINVAL;
		}
	}

	stsafe_a120_emulator_reset(target);
	memcpy(data->zones, content->zones, sizeof(data->zones));
	for (uint8_t zone = 0; zone < STSAFE_A120_EMULATOR_ZONE_COUNT; zone++) {
		const struct stsafe_a120_emulator_zone_access_rights *rights =
			&content->zone_access[zone];

		data->zone_read_access[zone] = (uint8_t)rights->read;
		data->zone_read_change_right[zone] = rights->read_change_right;
		data->zone_update_access[zone] = (uint8_t)rights->update;
		data->zone_update_change_right[zone] = rights->update_change_right;
	}
	data->host_key_slot = content->host_key_slot;
	data->plaintext_provisioning_allowed = content->plaintext_provisioning_allowed;
	data->reprovisioning_allowed = content->reprovisioning_allowed;
	memcpy(data->symmetric_keys.slots, content->symmetric_keys,
	       sizeof(data->symmetric_keys.slots));
	memcpy(data->symmetric_keys.provisioning, content->symmetric_provisioning,
	       sizeof(data->symmetric_keys.provisioning));
	data->random_state = content->random_state;
	for (size_t index = 0; index < STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT; index++) {
		const struct stsafe_a120_emulator_private_key_content *key =
			&content->private_keys[index];

		if (key->slot.present &&
		    (stsafe_a120_emulator_put_key_pair(&data->key_pairs[index], &key->slot,
						       key->private_key) != PSA_SUCCESS)) {
			return -EIO;
		}
	}

	return 0;
}

/**
 * @brief Change the command authorization record of a command, as a reprogramming of the command
 * authorization table would.
 *
 * A new device has every command it models free and without encryption, like the SPL05 profile.
 *
 * @param target STSAFE-A120 emulator.
 * @param command Command code, or STSAFE_A120_EMULATOR_COMMAND_EXTENDED.
 * @param extended_command Code of the extended command. Ignored for the other commands.
 * @param access Access condition.
 * @param encrypt_command The command data is encrypted with the host cipher key.
 * @param encrypt_response The response data is encrypted with the host cipher key.
 *
 * @retval 0       Success.
 * @retval -ENOENT Command not modelled by the emulator.
 */
int stsafe_a120_emulator_set_command_authorization(const struct emul *target, uint8_t command,
						   uint8_t extended_command,
						   enum stsafe_a120_emulator_command_access access,
						   bool encrypt_command, bool encrypt_response)
{
	struct stsafe_a120_emulator_data *data = target->data;
	struct stsafe_a120_emulator_authorization *record =
		stsafe_a120_emulator_find_authorization(data, command, extended_command);

	if (record == NULL) {
		return -ENOENT;
	}

	record->access = (uint8_t)access;
	record->encryption = (encrypt_command ? STSAFE_A120_EMULATOR_ENCRYPT_COMMAND : 0U) |
			     (encrypt_response ? STSAFE_A120_EMULATOR_ENCRYPT_RESPONSE : 0U);

	return 0;
}

/**
 * @brief Initialise the emulator: new device, supply off and discharged, watch the supply and
 * RESET lines.
 *
 * @param target STSAFE-A120 emulator.
 * @param parent I2C emulation controller.
 *
 * @retval 0  Success.
 * @retval <0 Error from the GPIO emulator.
 */
static int stsafe_a120_emulator_init(const struct emul *target, const struct device *parent)
{
	const struct stsafe_a120_emulator_configuration *configuration = target->cfg;
	struct stsafe_a120_emulator_data *data = target->data;
	int result;

	ARG_UNUSED(parent);

	data->target = target;
	data->supply_on = false;
	data->reset_low = true;
	data->discharged_at = 0;
	stsafe_a120_emulator_reset(target);
	stsafe_a120_emulator_update_power(data, configuration);

	gpio_init_callback(&data->supply_control_callback,
			   stsafe_a120_emulator_supply_control_changed,
			   BIT(configuration->supply_control.pin));
	result = gpio_add_callback_dt(&configuration->supply_control,
				      &data->supply_control_callback);
	if (result < 0) {
		return result;
	}

	gpio_init_callback(&data->reset_callback, stsafe_a120_emulator_reset_changed,
			   BIT(configuration->reset.pin));

	return gpio_add_callback_dt(&configuration->reset, &data->reset_callback);
}

/** Power domain of an instance: the supply switch. */
#define STSAFE_A120_EMULATOR_POWER_DOMAIN(inst) DT_INST_PHANDLE(inst, power_domains)

/**
 * @brief Define the emulator of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define STSAFE_A120_EMULATOR_DEFINE(inst)                                                          \
	BUILD_ASSERT(                                                                              \
		DT_NODE_HAS_COMPAT(STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), power_domain_gpio),    \
		"st,stsafe-a120 emulator: the power domain must be a power-domain-gpio");          \
                                                                                                   \
	static const struct stsafe_a120_emulator_configuration                                     \
		stsafe_a120_emulator_configuration_##inst = {                                      \
			.supply_control = GPIO_DT_SPEC_GET(                                        \
				STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), enable_gpios),            \
			.reset = GPIO_DT_SPEC_INST_GET(inst, reset_gpios),                         \
			.discharge_time_us =                                                       \
				DT_PROP(STSAFE_A120_EMULATOR_POWER_DOMAIN(inst), off_on_delay_us), \
	};                                                                                         \
                                                                                                   \
	static struct stsafe_a120_emulator_data stsafe_a120_emulator_data_##inst;                  \
                                                                                                   \
	EMUL_DT_INST_DEFINE(inst, stsafe_a120_emulator_init, &stsafe_a120_emulator_data_##inst,    \
			    &stsafe_a120_emulator_configuration_##inst,                            \
			    &stsafe_a120_emulator_bus_api, NULL);

DT_INST_FOREACH_STATUS_OKAY(STSAFE_A120_EMULATOR_DEFINE)
