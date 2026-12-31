/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120_emulator
 * @brief STSAFE-A120 emulator: public interface.
 */

#ifndef TESSERA_DRIVERS_STSAFE_A120_EMULATOR_H_
#define TESSERA_DRIVERS_STSAFE_A120_EMULATOR_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/drivers/emul.h>
#include <zephyr/sys/util.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup stsafe_a120_emulator STSAFE-A120 emulator
 * @ingroup stsafe_a120
 * @brief Backend API for the tests (native_sim).
 *
 * The emulator answers on the I2C emulation controller in place of the device of the
 * "st,stsafe-a120" devicetree node, and watches its supply switch and RESET line on the GPIO
 * emulator. Get it with EMUL_DT_GET(). What it models is described in
 * drivers/crypto/stsafe_a120/emulator/README.md.
 * @{
 */

/**
 * Command codes of the emulator: the five low bits of the first byte of a command frame. The three
 * high bits are the protection of the host session (STSAFE_A120_EMULATOR_PROTECTION_*).
 */
enum stsafe_a120_emulator_command {
	/** Echo: answers the bytes of the command. */
	STSAFE_A120_EMULATOR_COMMAND_ECHO = 0x00,
	/** Reset: ends the volatile state of the device. */
	STSAFE_A120_EMULATOR_COMMAND_RESET = 0x01,
	/** Generate random: subject 0x00, then the number of bytes. */
	STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM = 0x02,
	/**
	 * Read a data zone: option, zone, offset (2 bytes) and length (2 bytes). The option may
	 * change the access condition of Read (STSAFE_A120_EMULATOR_OPTION_*).
	 */
	STSAFE_A120_EMULATOR_COMMAND_READ = 0x05,
	/**
	 * Update a data zone: option, zone, offset (2 bytes) and data. The option may change the
	 * access condition of Update.
	 */
	STSAFE_A120_EMULATOR_COMMAND_UPDATE = 0x06,
	/**
	 * Generate a MAC with a symmetric key slot: sub-command 0x03, slot, length of the MAC and
	 * the message.
	 */
	STSAFE_A120_EMULATOR_COMMAND_GENERATE_MAC = 0x09,
	/**
	 * Verify a MAC with a symmetric key slot: sub-command 0x02, slot, length of the MAC, the
	 * MAC and the message. The response is the verification result (1 for a right MAC).
	 */
	STSAFE_A120_EMULATOR_COMMAND_VERIFY_MAC = 0x0a,
	/** Put attribute: subject tag, then the attribute (STSAFE_A120_EMULATOR_QUERY_*). */
	STSAFE_A120_EMULATOR_COMMAND_PUT_ATTRIBUTE = 0x10,
	/**
	 * Generate a key pair in a private key slot: subject tag 0x13, slot, usage limit (2 bytes),
	 * filler (2 bytes), curve identifier (length on 2 bytes, then the OID).
	 */
	STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY = 0x11,
	/** Query: subject tag. */
	STSAFE_A120_EMULATOR_COMMAND_QUERY = 0x14,
	/** Generate a signature with a private key slot: slot, length (2 bytes) and digest. */
	STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE = 0x16,
	/**
	 * Encrypt with a symmetric key slot: sub-command 0x02, slot, then the data of the mode of
	 * its key. ECB: the blocks. CCM: nonce (13 bytes), additional data and plaintext, each
	 * after its length (2 bytes). GCM: initial value, additional data and plaintext, each after
	 * its length. The response is the ciphertext, then for CCM and GCM the tag, then for CCM a
	 * counter presence byte (0).
	 */
	STSAFE_A120_EMULATOR_COMMAND_ENCRYPT = 0x1b,
	/**
	 * Decrypt with a symmetric key slot: as Encrypt, the ciphertext in place of the plaintext,
	 * followed for CCM and GCM by the tag; the length before the ciphertext of CCM counts the
	 * tag too. The response of CCM and GCM starts with the verification result (1 for a right
	 * tag).
	 */
	STSAFE_A120_EMULATOR_COMMAND_DECRYPT = 0x1c,
	/** Prefix of an extended command: the second byte of the frame is its code. */
	STSAFE_A120_EMULATOR_COMMAND_EXTENDED = 0x1f,
};

/** Codes of the extended commands modelled by the emulator. */
enum stsafe_a120_emulator_extended_command {
	/**
	 * Write host key V2 in plaintext: three bytes of padding, the key type, then the host MAC
	 * key and the host cipher key.
	 */
	STSAFE_A120_EMULATOR_EXTENDED_WRITE_HOST_KEY_PLAINTEXT = 0x07,
	/**
	 * Derive keys with HKDF: input key source (2: symmetric key slot) and slot, HKDF flags (3:
	 * extract and expand), hash algorithm identifier (SHA-256), salt source (0: command), salt
	 * length (2 bytes) and salt, information length (2 bytes) and information, then one output
	 * description: its length (2 bytes, 3), destination (1: response) and key length (2 bytes).
	 * The response is the derived key.
	 */
	STSAFE_A120_EMULATOR_EXTENDED_DERIVE_KEYS = 0x10,
	/**
	 * Write a key in a symmetric key slot in plaintext: lock indicator, slot, type, mode, usage
	 * (2 bytes), the parameters of the mode, then the key.
	 */
	STSAFE_A120_EMULATOR_EXTENDED_WRITE_SYMMETRIC_KEY_PLAINTEXT = 0x17,
	/** Erase the key of a symmetric key slot: slot. */
	STSAFE_A120_EMULATOR_EXTENDED_ERASE_SYMMETRIC_KEY = 0x19,
};

/* Bits of the option byte of Read and Update. */

/** Mask of the new access condition. */
#define STSAFE_A120_EMULATOR_OPTION_ACCESS_MASK  0x07U
/** New change right of the access condition. */
#define STSAFE_A120_EMULATOR_OPTION_CHANGE_RIGHT BIT(3)
/** The command changes the access condition of its operation. */
#define STSAFE_A120_EMULATOR_OPTION_CHANGE       BIT(4)

/* Bits of the first byte of a command frame: protection by the host session. */

/** The command carries a C-MAC (command MAC) after its data. */
#define STSAFE_A120_EMULATOR_PROTECTION_COMMAND_MAC  0x80U
/** The response must carry an R-MAC (response MAC) after its data. */
#define STSAFE_A120_EMULATOR_PROTECTION_RESPONSE_MAC 0x40U
/** The MACs are computed with the host keys (host session). */
#define STSAFE_A120_EMULATOR_PROTECTION_HOST         0x20U
/** Mask of the command code. */
#define STSAFE_A120_EMULATOR_COMMAND_MASK            0x1fU

/** Subject tags of the Query command modelled by the emulator. */
enum stsafe_a120_emulator_query_tag {
	/** Product data: a list of entries, the first one the mask identification. */
	STSAFE_A120_EMULATOR_QUERY_PRODUCT_DATA = 0x11,
	/** Data partition: number of zones, then one record per zone. */
	STSAFE_A120_EMULATOR_QUERY_DATA_PARTITION = 0x12,
	/**
	 * Private key table: number of slots, filler, global usage limit (2 bytes), then one record
	 * per slot.
	 */
	STSAFE_A120_EMULATOR_QUERY_PRIVATE_KEY_TABLE = 0x14,
	/**
	 * Symmetric key table: number of slots, then per slot a flags byte (bit 0 presence, bits 1
	 * and 2 lock indicator) and for a present key its type, mode, usage (2 bytes) and the
	 * parameters of its mode.
	 */
	STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_TABLE = 0x23,
	/** Command authorization: change rights, number of records, then one record per command. */
	STSAFE_A120_EMULATOR_QUERY_COMMAND_AUTHORIZATION = 0x24,
	/** Host key slot V2: presence flag, key type, MAC sequence counter (4 bytes). */
	STSAFE_A120_EMULATOR_QUERY_HOST_KEY_SLOT = 0x47,
	/** Provisioning control fields of the host key slot: flags, authentication key slot. */
	STSAFE_A120_EMULATOR_QUERY_HOST_KEY_PROVISIONING = 0x4a,
	/**
	 * Provisioning control fields of a symmetric key slot, after the slot number in the
	 * command: flags (bit 0 ECDHE, bit 1 wrapped, bit 2 put key, bit 3 change right, bit 4
	 * plaintext, bit 5 derived), then two authentication key bytes. Also an attribute of Put
	 * attribute: the slot, then the three bytes.
	 */
	STSAFE_A120_EMULATOR_QUERY_SYMMETRIC_KEY_PROVISIONING = 0x4b,
};

/* Flags of the provisioning control fields of a symmetric key slot. */

/** Establish symmetric keys (ECDHE) without host authentication allowed. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_ECDHE        BIT(0)
/** Write symmetric key wrapped without host authentication allowed. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_WRAPPED      BIT(1)
/** The control fields may still be changed, once. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_CHANGE_RIGHT BIT(3)
/** Write symmetric key plaintext allowed. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT    BIT(4)
/** Derived keys may be stored in the slot. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_DERIVED      BIT(5)

/** Access condition of a command in the command authorization records. */
enum stsafe_a120_emulator_command_access {
	/** The command is never executed. */
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_NEVER = 0,
	/** Free: no condition. */
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE = 1,
	/** Host: the command must carry a valid C-MAC. */
	STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST = 3,
};

/** Type of the host keys in the host key slot. */
enum stsafe_a120_emulator_host_key_type {
	/** Two AES-128 keys. */
	STSAFE_A120_EMULATOR_HOST_KEY_AES_128 = 0,
	/** Two AES-256 keys. */
	STSAFE_A120_EMULATOR_HOST_KEY_AES_256 = 1,
};

/** Length of the C-MAC and of the R-MAC. */
#define STSAFE_A120_EMULATOR_MAC_SIZE 4U

/** Largest host keys: two AES-256 keys. */
#define STSAFE_A120_EMULATOR_HOST_KEYS_SIZE_MAX 64U

/** Consecutive wrong C-MACs after which the host MAC key is blocked (DS14609 section 3). */
#define STSAFE_A120_EMULATOR_C_MAC_FAILURE_LIMIT 50U

/** Largest MAC sequence counter: 2^32 - 1 MAC operations (DS14609 section 3). */
#define STSAFE_A120_EMULATOR_MAC_COUNTER_MAX UINT32_MAX

/** Response status codes of the emulator: the first byte of a response frame. */
enum stsafe_a120_emulator_status {
	/** Success. */
	STSAFE_A120_EMULATOR_STATUS_OK = 0x00,
	/** The command frame is shorter than a command code and its CRC, or its CRC is wrong. */
	STSAFE_A120_EMULATOR_STATUS_COMMUNICATION_ERROR = 0x01,
	/** The command data has the wrong length or a wrong value. */
	STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA = 0x02,
	/** Command, subject, option or protection not modelled by the emulator. */
	STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED = 0x04,
	/** The emulator failed to compute a MAC or a cipher. */
	STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR = 0x05,
	/** The response would not fit in a frame. */
	STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED = 0x06,
	/** No such data zone or private key slot. */
	STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND = 0x10,
	/** The MAC sequence counter has reached its maximum. */
	STSAFE_A120_EMULATOR_STATUS_MAC_COUNTER_MAXIMUM_REACHED = 0x09,
	/** The host key slot is empty (C-MAC), or the private key slot holds no key (signature). */
	STSAFE_A120_EMULATOR_STATUS_KEY_NOT_FOUND = 0x0a,
	/** The host MAC key is blocked after too many wrong C-MACs. */
	STSAFE_A120_EMULATOR_STATUS_KEY_BLOCKED = 0x0b,
	/**
	 * The access condition of the zone or of the command is not satisfied, the host key slot
	 * cannot be written (provisioning method forbidden, or slot already provisioned), or the
	 * private key slot forbids key generation.
	 */
	STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED = 0x11,
	/** Update of a counter zone: its data change with Decrement only. */
	STSAFE_A120_EMULATOR_STATUS_WRONG_ZONE_TYPE = 0x12,
	/** The access goes beyond the end of the zone. */
	STSAFE_A120_EMULATOR_STATUS_BOUNDARY_EXCEEDED = 0x14,
	/** The C-MAC of the command is wrong. */
	STSAFE_A120_EMULATOR_STATUS_INVALID_C_MAC = 0x16,
	/** The encrypted command data is not made of whole blocks, or its padding is wrong. */
	STSAFE_A120_EMULATOR_STATUS_COMMAND_DECRYPTION_ERROR = 0x18,
	/** The private key slot forbids signature generation. */
	STSAFE_A120_EMULATOR_STATUS_WRONG_KEY_USAGE = 0x1b,
};

/**
 * Access condition of a data zone, for Read and for Update. The codes grow with the strictness:
 * a change of access condition goes to a code at least as high.
 */
enum stsafe_a120_emulator_zone_access {
	/** Always granted. */
	STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS = 0,
	/** Granted to a command with a valid C-MAC (host session). */
	STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST = 1,
	/** Granted after an entity authentication with a valid C-MAC: never, not modelled. */
	STSAFE_A120_EMULATOR_ZONE_ACCESS_AUTHENTICATION_AND_HOST = 6,
	/** Never granted. */
	STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER = 7,
};

/** Access conditions of a data zone and their change rights. */
struct stsafe_a120_emulator_zone_access_rights {
	/** Access condition of Read. */
	enum stsafe_a120_emulator_zone_access read;
	/** The access condition of Read may still be changed. */
	bool read_change_right;
	/** Access condition of Update. */
	enum stsafe_a120_emulator_zone_access update;
	/** The access condition of Update may still be changed. */
	bool update_change_right;
};

/**
 * Data partition of the SPL05 profile (AN6053 table 4): zone 0 holds the device certificate
 * (update never granted); zones 1 to 4, of 1000 bytes, are meant for the certificates of the
 * private key slots 1 to 4; zones 5 to 8, of 64 bytes, are counter zones; zones 9, 10 and 11
 * hold 5120, 3072 and 2944 bytes. Every other access condition is always granted on a new device.
 */
#define STSAFE_A120_EMULATOR_ZONE_COUNT 12U

/** Zone 0: device certificate, read always granted, update never granted. */
#define STSAFE_A120_EMULATOR_CERTIFICATE_ZONE 0U

/** Size of the certificate zone. */
#define STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE 1000U

/** Zone 1: data or the certificate of private key slot 1, read and update always granted. */
#define STSAFE_A120_EMULATOR_DATA_ZONE 1U

/** Size of zones 1 to 4. */
#define STSAFE_A120_EMULATOR_DATA_ZONE_SIZE 1000U

/** First counter zone. */
#define STSAFE_A120_EMULATOR_COUNTER_ZONE 5U

/** Size of the counter zones. */
#define STSAFE_A120_EMULATOR_COUNTER_ZONE_SIZE 64U

/** Size of zone 9 of the SPL05 partition (AN6053 table 4). */
#define STSAFE_A120_EMULATOR_ZONE_9_SIZE  5120U
/** Size of zone 10 of the SPL05 partition (AN6053 table 4). */
#define STSAFE_A120_EMULATOR_ZONE_10_SIZE 3072U
/** Size of zone 11 of the SPL05 partition (AN6053 table 4). */
#define STSAFE_A120_EMULATOR_ZONE_11_SIZE 2944U

/** Total size of the data zones. */
#define STSAFE_A120_EMULATOR_ZONES_SIZE                                                            \
	(STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE + (4U * STSAFE_A120_EMULATOR_DATA_ZONE_SIZE) + \
	 (4U * STSAFE_A120_EMULATOR_COUNTER_ZONE_SIZE) + STSAFE_A120_EMULATOR_ZONE_9_SIZE +        \
	 STSAFE_A120_EMULATOR_ZONE_10_SIZE + STSAFE_A120_EMULATOR_ZONE_11_SIZE)

/** Private key slot of the device key, P-256, generated by the emulator: no key generation. */
#define STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT 0U

/** Ephemeral private key slot: key generation allowed, signature forbidden. */
#define STSAFE_A120_EMULATOR_EPHEMERAL_KEY_SLOT 0xffU

/** Number of private key slots: 0 to 4, and the ephemeral slot. */
#define STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT 6U

/** Largest public key: an uncompressed P-521 point, 0x04 then X and Y of 66 bytes. */
#define STSAFE_A120_EMULATOR_PUBLIC_KEY_SIZE_MAX 133U

/** Largest private key: a P-521 scalar. */
#define STSAFE_A120_EMULATOR_PRIVATE_KEY_SIZE_MAX 66U

/** Curves of the key pairs that the emulator generates. */
enum stsafe_a120_emulator_curve {
	/** NIST P-256. */
	STSAFE_A120_EMULATOR_CURVE_NIST_P256,
	/** NIST P-384. */
	STSAFE_A120_EMULATOR_CURVE_NIST_P384,
	/** NIST P-521. */
	STSAFE_A120_EMULATOR_CURVE_NIST_P521,
};

/** Number of symmetric key slots. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT 16U

/** Largest key of a symmetric key slot. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SIZE_MAX 32U

/** Size of the provisioning control fields of a symmetric key slot: flags and two key bytes. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_SIZE 3U

/** Type of a symmetric key: the codes of the device. */
enum stsafe_a120_emulator_symmetric_key_type {
	/** AES-128. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128 = 0,
	/** AES-256. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_256 = 1,
	/** Generic secret of 16 to 32 bytes. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_GENERIC_SECRET = 2,
};

/** Mode of operation of a symmetric key: the codes of the device. */
enum stsafe_a120_emulator_symmetric_key_mode {
	/** AES-CCM. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM = 0,
	/** AES-CMAC. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC = 1,
	/** AES-ECB. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB = 2,
	/** AES-GCM. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_GCM = 3,
	/** HKDF with SHA-256. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF = 4,
	/** HMAC with SHA-256. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC = 5,
};

/** Lock indicator of a symmetric key: the codes of the device. */
enum stsafe_a120_emulator_symmetric_key_lock {
	/** Unlocked: erasable, not written over. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_UNLOCKED = 0,
	/** Locked: never erased. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_LOCKED = 1,
	/** Erasable. */
	STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE = 2,
};

/* Usages of a symmetric key: bits of the second usage byte. */

/** MAC verification. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION BIT(0)
/** MAC generation. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_MAC_GENERATION   BIT(1)
/** Decryption. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_DECRYPTION       BIT(2)
/** Encryption. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_ENCRYPTION       BIT(3)
/** Key derivation. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_DERIVATION       BIT(6)

/** Content of a symmetric key slot. */
struct stsafe_a120_emulator_symmetric_key_slot {
	/** The slot holds a key. */
	bool present;
	/** Lock indicator. */
	enum stsafe_a120_emulator_symmetric_key_lock lock;
	/** Type of the key. */
	enum stsafe_a120_emulator_symmetric_key_type type;
	/** Mode of operation. */
	enum stsafe_a120_emulator_symmetric_key_mode mode;
	/** Usages: STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_* bits. */
	uint8_t usage;
	/** CCM and GCM: tag length. CMAC and HMAC: shortest MAC that a verification accepts. */
	uint8_t tag_length;
	/** HKDF: the derived keys may be returned to the host. */
	bool derived_key_to_host;
	/** Key. */
	uint8_t key[STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SIZE_MAX];
	/** Length of the key in bytes. */
	size_t key_length;
};

/** Content of a private key slot. */
struct stsafe_a120_emulator_private_key_slot {
	/** The slot holds a key pair. */
	bool present;
	/** Curve of the key pair. */
	enum stsafe_a120_emulator_curve curve;
	/** Usage limit given when the key pair was generated. Not enforced. */
	uint16_t usage_limit;
};

/** Counters since the last reset: power-ups, I2C traffic, commands, power sequence violations. */
struct stsafe_a120_emulator_statistics {
	/** The supply was switched on. */
	unsigned int power_ups;
	/** Transfers acknowledged. */
	unsigned int accepted_transfers;
	/** Transfers not acknowledged: device not powered, in reset or before tI2C_READY. */
	unsigned int refused_transfers;
	/**
	 * Transfers not acknowledged because the device processes a command, or because a read
	 * has no response to return.
	 */
	unsigned int refused_while_processing;
	/** Transfers not acknowledged because the device wakes from standby. */
	unsigned int refused_in_standby;
	/** Transfers refused by stsafe_a120_emulator_refuse_next_transfers(). */
	unsigned int refused_by_injection;
	/** Command frames processed, valid or not. */
	unsigned int commands;
	/** Command frames too short or with a wrong CRC. */
	unsigned int invalid_frames;
	/** Commands with a valid C-MAC. */
	unsigned int valid_c_macs;
	/** Commands with a wrong C-MAC. */
	unsigned int invalid_c_macs;
	/** Bytes of the data zones returned by Read commands. */
	unsigned int read_bytes;
	/** The supply was switched on while RESET was high: RESET must be low before VCC. */
	unsigned int supply_on_with_reset_released;
	/** The supply was switched on before VCC fell to 0.3 V after the previous power-off. */
	unsigned int supply_on_before_discharge;
	/** The supply was switched off while RESET was high: RESET must be low while VCC falls. */
	unsigned int supply_off_with_reset_released;
	/** RESET was driven high while the supply was off: the line powers the device. */
	unsigned int reset_released_without_supply;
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
void stsafe_a120_emulator_reset(const struct emul *target);

/**
 * @brief Get the statistics since the last reset.
 *
 * @param target STSAFE-A120 emulator.
 * @param[out] statistics Counters.
 */
void stsafe_a120_emulator_get_statistics(const struct emul *target,
					 struct stsafe_a120_emulator_statistics *statistics);

/**
 * @brief Number of power sequence violations since the last reset.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @return Sum of the violation counters of the statistics.
 */
unsigned int stsafe_a120_emulator_violations(const struct emul *target);

/**
 * @brief Check whether the supply of the device is on.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @retval true  The supply switch is on.
 * @retval false The supply switch is off.
 */
bool stsafe_a120_emulator_is_powered(const struct emul *target);

/**
 * @brief Check whether RESET is low.
 *
 * @param target STSAFE-A120 emulator.
 *
 * @retval true  RESET is driven low, or not driven (board pull-down).
 * @retval false RESET is driven high.
 */
bool stsafe_a120_emulator_is_in_reset(const struct emul *target);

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
				   uint8_t *buffer, size_t length);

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
				    const uint8_t *content, size_t length);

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
					 enum stsafe_a120_emulator_zone_access update_access);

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
					 struct stsafe_a120_emulator_zone_access_rights *rights);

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
	struct stsafe_a120_emulator_symmetric_key_slot *content);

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
							uint8_t flags);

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
int stsafe_a120_emulator_get_private_key_slot(
	const struct emul *target, uint8_t slot,
	struct stsafe_a120_emulator_private_key_slot *content);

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
					uint8_t *public_key, size_t size, size_t *length);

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
				      uint32_t idle_time_ms);

/**
 * @brief Refuse the next transfers, as a bus fault would.
 *
 * @param target STSAFE-A120 emulator.
 * @param count Number of transfers to refuse.
 */
void stsafe_a120_emulator_refuse_next_transfers(const struct emul *target, unsigned int count);

/**
 * @brief Send the next response with a wrong CRC, as a corrupted transfer would.
 *
 * @param target STSAFE-A120 emulator.
 */
void stsafe_a120_emulator_corrupt_next_response(const struct emul *target);

/**
 * @brief Send the next R-MAC with a wrong bit, as a response forged on the bus would. The CRC of
 * the response stays correct.
 *
 * @param target STSAFE-A120 emulator.
 */
void stsafe_a120_emulator_corrupt_next_response_mac(const struct emul *target);

/** Mask number of a new device: an STSAFE-A120 (0x6000 and above in STSELib). */
#define STSAFE_A120_EMULATOR_DEFAULT_MASK_NUMBER 0x6010U

/**
 * @brief Change the mask number of the product data, to emulate another model.
 *
 * STSELib takes the model from it: STSAFE-A100 from 0x4000, STSAFE-A110 from 0x4600, STSAFE-A120
 * from 0x6000, and no known model below 0x4000.
 *
 * @param target STSAFE-A120 emulator.
 * @param mask_number Mask number.
 */
void stsafe_a120_emulator_set_mask_number(const struct emul *target, uint16_t mask_number);

/** Host key slot of the emulator. */
struct stsafe_a120_emulator_host_key_slot {
	/** The slot holds host keys. */
	bool provisioned;
	/** Type of the host keys. */
	enum stsafe_a120_emulator_host_key_type key_type;
	/** Host MAC key, then host cipher key: 32 bytes for AES-128 keys, 64 for AES-256 keys. */
	uint8_t keys[STSAFE_A120_EMULATOR_HOST_KEYS_SIZE_MAX];
	/** MAC sequence counter: valid C-MACs since the keys were written. */
	uint32_t counter;
	/** Wrong C-MACs since the last valid one (host MAC ratification counter). */
	unsigned int consecutive_invalid_c_macs;
	/** The host MAC key is blocked: no C-MAC is accepted any more. */
	bool blocked;
};

/**
 * @brief Get the host key slot.
 *
 * @param target STSAFE-A120 emulator.
 * @param[out] slot Content of the slot.
 */
void stsafe_a120_emulator_get_host_key_slot(const struct emul *target,
					    struct stsafe_a120_emulator_host_key_slot *slot);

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
					     const uint8_t *keys, size_t length, uint32_t counter);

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
						    bool reprovision_allowed);

/** Private key slot in the content of the device: its key pair and its private key. */
struct stsafe_a120_emulator_private_key_content {
	/** Content of the slot. */
	struct stsafe_a120_emulator_private_key_slot slot;
	/** Private key: a scalar of the size of the curve, then zeros. All zeros: empty slot. */
	uint8_t private_key[STSAFE_A120_EMULATOR_PRIVATE_KEY_SIZE_MAX];
};

/**
 * Non-volatile content of the device: what a power loss keeps.
 *
 * The state of the random byte generator is part of it, so that a restarted device does not give
 * the same random bytes again.
 */
struct stsafe_a120_emulator_content {
	/** Data zones, one after the other in zone order. */
	uint8_t zones[STSAFE_A120_EMULATOR_ZONES_SIZE];
	/** Access conditions of each zone and their change rights. */
	struct stsafe_a120_emulator_zone_access_rights zone_access[STSAFE_A120_EMULATOR_ZONE_COUNT];
	/** Host key slot. */
	struct stsafe_a120_emulator_host_key_slot host_key_slot;
	/** Host keys may be written in plaintext. */
	bool plaintext_provisioning_allowed;
	/** Host keys may be written over provisioned ones. */
	bool reprovisioning_allowed;
	/** Symmetric key slots. */
	struct stsafe_a120_emulator_symmetric_key_slot
		symmetric_keys[STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT];
	/** Provisioning control fields of each symmetric key slot. */
	uint8_t symmetric_provisioning[STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT]
				      [STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_SIZE];
	/** Private key slots: 0 to 4, then the ephemeral slot. */
	struct stsafe_a120_emulator_private_key_content
		private_keys[STSAFE_A120_EMULATOR_PRIVATE_KEY_SLOT_COUNT];
	/** State of the random byte generator. */
	uint32_t random_state;
};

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
				     struct stsafe_a120_emulator_content *content);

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
				     const struct stsafe_a120_emulator_content *content);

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
						   bool encrypt_command, bool encrypt_response);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_STSAFE_A120_EMULATOR_H_ */
