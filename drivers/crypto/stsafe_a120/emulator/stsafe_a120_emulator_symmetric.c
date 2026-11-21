/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120_emulator
 * @brief STSAFE-A120 emulator: the symmetric key slots.
 *
 * See "stsafe_a120_emulator_symmetric.h" and README.md.
 *
 * Sixteen slots, as the SPL05 profile delivers them: empty, every provisioning method forbidden,
 * the control fields changeable once. A key is written in plaintext into an empty slot and used
 * in its mode only: AES-ECB, AES-CCM (13-byte nonce, no counter), AES-GCM, CMAC, HMAC-SHA-256 and
 * HKDF-SHA-256 (extraction and expansion, one key returned in the response). The cryptography uses
 * PSA, with a volatile key imported for each command and destroyed after it.
 *
 * Frames, as STSELib encodes them; where the documentation gives no detail, the emulator decides
 * (README.md):
 * - Key description of Write symmetric key plaintext: lock indicator, slot, type, mode, usage (2
 *   bytes, the first unused), then the parameters of the mode: tag length and counter flags
 *   (CCM), tag length (GCM), shortest MAC (CMAC), shortest MAC and key length (HMAC), derivation
 *   flags and key length (HKDF). The key follows.
 * - Record of the symmetric key table: a flags byte (presence, lock indicator in bits 1-2), then
 *   for a present key the key description without its lock indicator and slot.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/drivers/stsafe_a120_emulator.h>

#include "stsafe_a120_emulator_symmetric.h"

/** Longest response data: the longest frame without its status. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_RESPONSE_SIZE_MAX 751U

/** AES block size. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_BLOCK_SIZE   16U
/** Key size of AES-128. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_AES_128_SIZE 16U
/** Key size of AES-256. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_AES_256_SIZE 32U

/** Shortest generic secret. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_GENERIC_SIZE_MIN 16U

/** Key description before the parameters: lock indicator, slot, type, mode and usage. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_DESCRIPTION_SIZE 6U

/** Flags of the HKDF parameters: the derived keys may be returned to the host. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_TO_HOST BIT(0)

/** Table record flags byte: the slot holds a key. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_PRESENCE   BIT(0)
/** Table record flags byte: position of the lock indicator. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_LOCK_SHIFT 1U

/** Sub-command of Encrypt, Decrypt and Verify MAC. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_SUBCOMMAND     0x02U
/** Sub-command of Generate MAC. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_MAC_SUBCOMMAND 0x03U

/** Nonce of CCM. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_CCM_NONCE_SIZE 13U

/** Longest MAC of CMAC. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_CMAC_SIZE     16U
/** Longest MAC of HMAC-SHA-256. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_HMAC_SIZE     32U
/** Shortest MAC of HMAC-SHA-256. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_HMAC_SIZE_MIN 16U

/** Verification result of Decrypt and Verify MAC: verified. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_VERIFIED     0x01U
/** Verification result of Decrypt and Verify MAC: not verified. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_NOT_VERIFIED 0x00U

/** Derive keys: the input key comes from a slot. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_SOURCE_SLOT      0x02U
/** Derive keys: extraction and expansion. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_EXTRACT_EXPAND   0x03U
/** Derive keys: the salt comes from the command. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_SOURCE_COMMAND   0x00U
/** Derive keys: the output goes to the response. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_TO_RESPONSE      0x01U
/** Derive keys: length of an output description to the response. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_OUTPUT_DESC_SIZE 3U

/** Hash algorithm identifier of SHA-256: its length (2 bytes), then its OID. */
static const uint8_t stsafe_a120_emulator_symmetric_sha256_identifier[] = {
	0x00, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
};

/** Reader of command data: the next byte to read and the bytes left. */
struct stsafe_a120_emulator_symmetric_reader {
	/** Next byte. */
	const uint8_t *next;
	/** Bytes left. */
	size_t left;
};

/**
 * @brief Take bytes from the command data.
 *
 * @param reader Reader.
 * @param length Number of bytes.
 * @param[out] bytes The bytes, inside the command data.
 *
 * @retval true  Taken.
 * @retval false Not enough bytes left.
 */
static bool
stsafe_a120_emulator_symmetric_take(struct stsafe_a120_emulator_symmetric_reader *reader,
				    size_t length, const uint8_t **bytes)
{
	if (reader->left < length) {
		return false;
	}
	*bytes = reader->next;
	reader->next += length;
	reader->left -= length;

	return true;
}

/**
 * @brief Take a field preceded by its length (2 bytes, most significant first).
 *
 * @param reader Reader.
 * @param[out] bytes The field.
 * @param[out] length Length of the field.
 *
 * @retval true  Taken.
 * @retval false Not enough bytes left.
 */
static bool
stsafe_a120_emulator_symmetric_take_field(struct stsafe_a120_emulator_symmetric_reader *reader,
					  const uint8_t **bytes, size_t *length)
{
	const uint8_t *length_bytes;

	if (!stsafe_a120_emulator_symmetric_take(reader, sizeof(uint16_t), &length_bytes)) {
		return false;
	}
	*length = sys_get_be16(length_bytes);

	return stsafe_a120_emulator_symmetric_take(reader, *length, bytes);
}

/**
 * @brief Reset the slots to those of a new device: empty, every provisioning method forbidden and
 * the change right held.
 *
 * @param table Symmetric key slots.
 */
void stsafe_a120_emulator_symmetric_reset(struct stsafe_a120_emulator_symmetric_key_table *table)
{
	memset(table, 0, sizeof(*table));
	for (size_t slot = 0; slot < STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT; slot++) {
		table->provisioning[slot][0] =
			STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_CHANGE_RIGHT;
	}
}

/**
 * @brief Number of parameter bytes of a mode, in the key description and in the table record.
 *
 * @param mode Mode code.
 *
 * @return Number of bytes, or -1 for an unknown mode.
 */
static int stsafe_a120_emulator_symmetric_parameter_size(uint8_t mode)
{
	switch (mode) {
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB:
		return 0;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC:
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_GCM:
		return 1;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM:
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF:
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC:
		return 2;
	default:
		return -1;
	}
}

/**
 * @brief Encode the parameters of the mode of a key.
 *
 * @param slot Present key.
 * @param[out] parameters Parameter bytes.
 *
 * @return Number of bytes.
 */
static size_t stsafe_a120_emulator_symmetric_encode_parameters(
	const struct stsafe_a120_emulator_symmetric_key_slot *slot, uint8_t *parameters)
{
	switch (slot->mode) {
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM:
		parameters[0] = slot->tag_length;
		/* No counter in the nonce. */
		parameters[1] = 0x00;
		return 2U;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC:
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_GCM:
		parameters[0] = slot->tag_length;
		return 1U;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF:
		parameters[0] =
			slot->derived_key_to_host ? STSAFE_A120_EMULATOR_SYMMETRIC_TO_HOST : 0x00U;
		parameters[1] = (uint8_t)slot->key_length;
		return 2U;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC:
		parameters[0] = slot->tag_length;
		parameters[1] = (uint8_t)slot->key_length;
		return 2U;
	default:
		return 0U;
	}
}

/**
 * @brief Query of the symmetric key table: the number of slots, then a record per slot.
 *
 * @param table Symmetric key slots.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_query_table(
	const struct stsafe_a120_emulator_symmetric_key_table *table, uint8_t *response_data,
	size_t *response_length)
{
	size_t length = 0;

	response_data[length++] = STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT;
	for (size_t index = 0; index < STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT; index++) {
		const struct stsafe_a120_emulator_symmetric_key_slot *slot = &table->slots[index];

		if (!slot->present) {
			response_data[length++] = 0x00;
			continue;
		}
		response_data[length++] =
			STSAFE_A120_EMULATOR_SYMMETRIC_PRESENCE |
			(uint8_t)(slot->lock << STSAFE_A120_EMULATOR_SYMMETRIC_LOCK_SHIFT);
		response_data[length++] = (uint8_t)slot->type;
		response_data[length++] = (uint8_t)slot->mode;
		response_data[length++] = 0x00;
		response_data[length++] = slot->usage;
		length += stsafe_a120_emulator_symmetric_encode_parameters(slot,
									   &response_data[length]);
	}
	*response_length = length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Query of the provisioning control fields of a slot.
 *
 * @param table Symmetric key slots.
 * @param command_data Slot number.
 * @param command_length Length of the data after the subject tag.
 * @param[out] response_data Control fields.
 * @param[out] response_length Length of the control fields.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_query_provisioning(
	const struct stsafe_a120_emulator_symmetric_key_table *table, const uint8_t *command_data,
	size_t command_length, uint8_t *response_data, size_t *response_length)
{
	if (command_length != 1U) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (command_data[0] >= STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}

	memcpy(response_data, table->provisioning[command_data[0]],
	       STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_SIZE);
	*response_length = STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_SIZE;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Put attribute of the provisioning control fields of a slot, once.
 *
 * Allowed while the change right is held; the change right is then given up whatever the new
 * fields say.
 *
 * @param table Symmetric key slots.
 * @param command_data Slot number, then the control fields.
 * @param command_length Length of the data after the subject tag.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_put_provisioning(
	struct stsafe_a120_emulator_symmetric_key_table *table, const uint8_t *command_data,
	size_t command_length)
{
	uint8_t *fields;

	if (command_length != (1U + STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_SIZE)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (command_data[0] >= STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}

	fields = table->provisioning[command_data[0]];
	if ((fields[0] & STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_CHANGE_RIGHT) == 0U) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}

	memcpy(fields, &command_data[1], STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_SIZE);
	/* Changed once: the change right is spent. */
	fields[0] &= (uint8_t)~STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_CHANGE_RIGHT;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Usages that a key of a mode may have.
 *
 * @param mode Mode code.
 *
 * @return Usage bits.
 */
static uint8_t stsafe_a120_emulator_symmetric_mode_usages(uint8_t mode)
{
	switch (mode) {
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM:
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB:
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_GCM:
		return STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_ENCRYPTION |
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_DECRYPTION;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC:
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC:
		return STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_MAC_GENERATION |
		       STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF:
		return STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_DERIVATION;
	default:
		return 0U;
	}
}

/**
 * @brief Check and decode the parameters of the mode of a key description.
 *
 * @param mode Mode code.
 * @param parameters Parameter bytes.
 * @param[in,out] slot Key: tag length, derivation flag and, for a generic secret, key length.
 *
 * @retval true  Valid parameters.
 * @retval false Invalid parameters.
 */
static bool stsafe_a120_emulator_symmetric_decode_parameters(
	uint8_t mode, const uint8_t *parameters,
	struct stsafe_a120_emulator_symmetric_key_slot *slot)
{
	switch (mode) {
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM:
		/* Tags of 4 to 16 bytes, even; no counter in the nonce. */
		slot->tag_length = parameters[0];
		return (parameters[0] >= 4U) && (parameters[0] <= 16U) &&
		       ((parameters[0] % 2U) == 0U) && (parameters[1] == 0x00U);
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_GCM:
		/* Tags of 4, 8, or 12 to 16 bytes. */
		slot->tag_length = parameters[0];
		return (parameters[0] == 4U) || (parameters[0] == 8U) ||
		       ((parameters[0] >= 12U) && (parameters[0] <= 16U));
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC:
		slot->tag_length = parameters[0];
		return (parameters[0] != 0U) &&
		       (parameters[0] <= STSAFE_A120_EMULATOR_SYMMETRIC_CMAC_SIZE);
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF:
		slot->derived_key_to_host =
			((parameters[0] & STSAFE_A120_EMULATOR_SYMMETRIC_TO_HOST) != 0U);
		slot->key_length = parameters[1];
		return (parameters[0] & (uint8_t)~STSAFE_A120_EMULATOR_SYMMETRIC_TO_HOST) == 0U;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC:
		slot->tag_length = parameters[0];
		slot->key_length = parameters[1];
		return (parameters[0] != 0U) &&
		       (parameters[0] <= STSAFE_A120_EMULATOR_SYMMETRIC_HMAC_SIZE);
	default:
		/* ECB: no parameter. */
		return true;
	}
}

/**
 * @brief Check that the type of a key suits its mode, and set the length of an AES key.
 *
 * @param[in,out] slot Key: type and mode set, length of a generic secret set.
 *
 * @retval true  An AES key for CCM, CMAC, ECB and GCM, a generic secret of 16 to 32 bytes for HKDF
 *               and HMAC.
 * @retval false Otherwise.
 */
static bool
stsafe_a120_emulator_symmetric_type_suits_mode(struct stsafe_a120_emulator_symmetric_key_slot *slot)
{
	const bool generic_mode = (slot->mode == STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF) ||
				  (slot->mode == STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC);

	switch (slot->type) {
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_128:
		slot->key_length = STSAFE_A120_EMULATOR_SYMMETRIC_AES_128_SIZE;
		return !generic_mode;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_256:
		slot->key_length = STSAFE_A120_EMULATOR_SYMMETRIC_AES_256_SIZE;
		return !generic_mode;
	case STSAFE_A120_EMULATOR_SYMMETRIC_KEY_GENERIC_SECRET:
		return generic_mode &&
		       (slot->key_length >= STSAFE_A120_EMULATOR_SYMMETRIC_GENERIC_SIZE_MIN) &&
		       (slot->key_length <= STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SIZE_MAX);
	default:
		return false;
	}
}

/**
 * @brief Write symmetric key plaintext: key description, then the key, into an empty slot that
 * allows the plaintext method.
 *
 * @param table Symmetric key slots.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_write(struct stsafe_a120_emulator_symmetric_key_table *table,
					     const uint8_t *command_data, size_t command_length)
{
	struct stsafe_a120_emulator_symmetric_key_slot key = {0};
	const size_t header = STSAFE_A120_EMULATOR_SYMMETRIC_DESCRIPTION_SIZE;
	int parameter_size;
	uint8_t slot;

	if (command_length < header) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	slot = command_data[1];
	if (slot >= STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}
	if (((table->provisioning[slot][0] &
	      STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT) == 0U) ||
	    table->slots[slot].present) {
		/* Plaintext forbidden, or a key already there: whether an unlocked key may be
		 * written over is not documented.
		 */
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}

	parameter_size = stsafe_a120_emulator_symmetric_parameter_size(command_data[3]);
	if ((command_data[0] > STSAFE_A120_EMULATOR_SYMMETRIC_KEY_ERASABLE) ||
	    (parameter_size < 0) || (command_length < (header + (size_t)parameter_size))) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	key.lock = (enum stsafe_a120_emulator_symmetric_key_lock)command_data[0];
	key.type = (enum stsafe_a120_emulator_symmetric_key_type)command_data[2];
	key.mode = (enum stsafe_a120_emulator_symmetric_key_mode)command_data[3];
	key.usage = command_data[5];
	if ((command_data[4] != 0x00U) || (key.usage == 0U) ||
	    ((key.usage & (uint8_t)~stsafe_a120_emulator_symmetric_mode_usages(key.mode)) != 0U) ||
	    !stsafe_a120_emulator_symmetric_decode_parameters(command_data[3],
							      &command_data[header], &key) ||
	    !stsafe_a120_emulator_symmetric_type_suits_mode(&key) ||
	    (command_length != (header + (size_t)parameter_size + key.key_length))) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	memcpy(key.key, &command_data[header + (size_t)parameter_size], key.key_length);
	key.present = true;
	table->slots[slot] = key;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Erase symmetric key slot: any key but a locked one; an empty slot stays empty.
 *
 * @param table Symmetric key slots.
 * @param command_data Slot number.
 * @param command_length Length of the data of the command.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_erase(struct stsafe_a120_emulator_symmetric_key_table *table,
					     const uint8_t *command_data, size_t command_length)
{
	struct stsafe_a120_emulator_symmetric_key_slot *slot;

	if (command_length != 1U) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (command_data[0] >= STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}

	slot = &table->slots[command_data[0]];
	if (slot->present && (slot->lock == STSAFE_A120_EMULATOR_SYMMETRIC_KEY_LOCKED)) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}
	memset(slot, 0, sizeof(*slot));

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Find the key of a command: a present key, in one of the modes of the command, with the
 * usage of the command.
 *
 * @param table Symmetric key slots.
 * @param slot_number Slot number of the command.
 * @param modes Bit of each mode the command takes (BIT(mode)).
 * @param usage Usage of the command.
 * @param[out] slot The key.
 *
 * @return STSAFE_A120_EMULATOR_STATUS_OK, or the status of the refusal: no such slot, no key, a
 *         key of another mode, or a key without the usage.
 */
static uint8_t
stsafe_a120_emulator_symmetric_find(const struct stsafe_a120_emulator_symmetric_key_table *table,
				    uint8_t slot_number, uint32_t modes, uint8_t usage,
				    const struct stsafe_a120_emulator_symmetric_key_slot **slot)
{
	if (slot_number >= STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT) {
		return STSAFE_A120_EMULATOR_STATUS_ENTRY_NOT_FOUND;
	}

	*slot = &table->slots[slot_number];
	if (!(*slot)->present) {
		return STSAFE_A120_EMULATOR_STATUS_KEY_NOT_FOUND;
	}
	if ((BIT((*slot)->mode) & modes) == 0U) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (((*slot)->usage & usage) == 0U) {
		return STSAFE_A120_EMULATOR_STATUS_WRONG_KEY_USAGE;
	}

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Import the key of a slot as a volatile PSA key.
 *
 * PSA is initialised first: the tests may send frames before the driver initialises it.
 *
 * @param slot Present key.
 * @param type PSA key type.
 * @param algorithm Algorithm of the key.
 * @param usage Usage of the key.
 * @param[out] key_identifier Identifier of the key, to destroy after use.
 *
 * @return Status of psa_crypto_init() or of psa_import_key().
 */
static psa_status_t
stsafe_a120_emulator_symmetric_import(const struct stsafe_a120_emulator_symmetric_key_slot *slot,
				      psa_key_type_t type, psa_algorithm_t algorithm,
				      psa_key_usage_t usage, psa_key_id_t *key_identifier)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t status;

	status = psa_crypto_init();
	if (status != PSA_SUCCESS) {
		return status;
	}

	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, PSA_BYTES_TO_BITS(slot->key_length));
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, algorithm);
	status = psa_import_key(&attributes, slot->key, slot->key_length, key_identifier);
	psa_reset_key_attributes(&attributes);

	return status;
}

/**
 * @brief ECB data of Encrypt or Decrypt: whole blocks.
 *
 * @param slot Key in ECB mode.
 * @param encrypt True to encrypt.
 * @param input Blocks.
 * @param length Length of the blocks.
 * @param[out] response_data The encrypted or decrypted blocks.
 * @param[out] response_length Their length.
 *
 * @return Response status.
 */
static uint8_t
stsafe_a120_emulator_symmetric_ecb(const struct stsafe_a120_emulator_symmetric_key_slot *slot,
				   bool encrypt, const uint8_t *input, size_t length,
				   uint8_t *response_data, size_t *response_length)
{
	psa_key_id_t key = PSA_KEY_ID_NULL;
	psa_status_t status;

	if ((length == 0U) || ((length % STSAFE_A120_EMULATOR_SYMMETRIC_BLOCK_SIZE) != 0U)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (length > STSAFE_A120_EMULATOR_SYMMETRIC_RESPONSE_SIZE_MAX) {
		return STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED;
	}

	status = stsafe_a120_emulator_symmetric_import(
		slot, PSA_KEY_TYPE_AES, PSA_ALG_ECB_NO_PADDING,
		encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT, &key);
	if (status == PSA_SUCCESS) {
		status =
			encrypt ? psa_cipher_encrypt(
					  key, PSA_ALG_ECB_NO_PADDING, input, length, response_data,
					  STSAFE_A120_EMULATOR_SYMMETRIC_RESPONSE_SIZE_MAX,
					  response_length)
				: psa_cipher_decrypt(
					  key, PSA_ALG_ECB_NO_PADDING, input, length, response_data,
					  STSAFE_A120_EMULATOR_SYMMETRIC_RESPONSE_SIZE_MAX,
					  response_length);
	}
	(void)psa_destroy_key(key);

	return (status == PSA_SUCCESS) ? STSAFE_A120_EMULATOR_STATUS_OK
				       : STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
}

/**
 * @brief CCM or GCM data of Encrypt or Decrypt: nonce (CCM: 13 bytes; GCM: after its length),
 * additional data and message after their lengths, then for Decrypt the tag. The length before
 * the ciphertext of CCM Decrypt counts the tag too, as STSELib encodes it.
 *
 * Encrypt answers the ciphertext and the tag, then for CCM a counter presence byte (0). Decrypt
 * answers the verification result, then the plaintext, zeros for a wrong tag.
 *
 * @param slot Key in CCM or GCM mode.
 * @param encrypt True to encrypt.
 * @param reader Data after the slot number.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
static uint8_t
stsafe_a120_emulator_symmetric_aead(const struct stsafe_a120_emulator_symmetric_key_slot *slot,
				    bool encrypt,
				    struct stsafe_a120_emulator_symmetric_reader *reader,
				    uint8_t *response_data, size_t *response_length)
{
	const bool ccm = (slot->mode == STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM);
	const psa_algorithm_t algorithm =
		PSA_ALG_AEAD_WITH_SHORTENED_TAG(ccm ? PSA_ALG_CCM : PSA_ALG_GCM, slot->tag_length);
	const uint8_t *nonce;
	const uint8_t *additional_data;
	const uint8_t *message;
	const uint8_t *tag = NULL;
	size_t nonce_length = STSAFE_A120_EMULATOR_SYMMETRIC_CCM_NONCE_SIZE;
	size_t additional_data_length;
	size_t message_length;
	size_t response_size;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	psa_status_t status;

	if (!(ccm ? stsafe_a120_emulator_symmetric_take(reader, nonce_length, &nonce)
		  : stsafe_a120_emulator_symmetric_take_field(reader, &nonce, &nonce_length)) ||
	    !stsafe_a120_emulator_symmetric_take_field(reader, &additional_data,
						       &additional_data_length) ||
	    !stsafe_a120_emulator_symmetric_take_field(reader, &message, &message_length) ||
	    (nonce_length == 0U)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	/* The length of CCM Decrypt counts the ciphertext and its tag; that of GCM Decrypt the
	 * ciphertext only, the tag follows; that of Encrypt the plaintext.
	 */
	if (!encrypt && ccm && (message_length < slot->tag_length)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (!encrypt && ccm) {
		message_length -= slot->tag_length;
	}
	if ((!encrypt && !ccm &&
	     !stsafe_a120_emulator_symmetric_take(reader, slot->tag_length, &tag)) ||
	    (reader->left != 0U)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	/* Encrypt: ciphertext, tag and for CCM the counter presence. Decrypt: result, plaintext. */
	response_size = encrypt ? (message_length + slot->tag_length + (ccm ? 1U : 0U))
				: (1U + message_length);
	if (response_size > STSAFE_A120_EMULATOR_SYMMETRIC_RESPONSE_SIZE_MAX) {
		return STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED;
	}

	status = stsafe_a120_emulator_symmetric_import(
		slot, PSA_KEY_TYPE_AES, algorithm,
		encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT, &key);
	if ((status == PSA_SUCCESS) && encrypt) {
		status = psa_aead_encrypt(
			key, algorithm, nonce, nonce_length, additional_data,
			additional_data_length, message, message_length, response_data,
			STSAFE_A120_EMULATOR_SYMMETRIC_RESPONSE_SIZE_MAX, response_length);
		if (status == PSA_SUCCESS) {
			if (ccm) {
				response_data[(*response_length)++] = 0x00;
			}
		}
	} else if (status == PSA_SUCCESS) {
		size_t plaintext_length = 0;

		/* The tag follows the ciphertext in the command, as PSA takes them. */
		status = psa_aead_decrypt(key, algorithm, nonce, nonce_length, additional_data,
					  additional_data_length, message,
					  message_length + slot->tag_length, &response_data[1],
					  STSAFE_A120_EMULATOR_SYMMETRIC_RESPONSE_SIZE_MAX - 1U,
					  &plaintext_length);
		response_data[0] = STSAFE_A120_EMULATOR_SYMMETRIC_VERIFIED;
		if (status == PSA_ERROR_INVALID_SIGNATURE) {
			response_data[0] = STSAFE_A120_EMULATOR_SYMMETRIC_NOT_VERIFIED;
			memset(&response_data[1], 0, message_length);
			status = PSA_SUCCESS;
		}
		*response_length = 1U + message_length;
	} else {
		/* The import failed. */
	}
	(void)psa_destroy_key(key);

	return (status == PSA_SUCCESS) ? STSAFE_A120_EMULATOR_STATUS_OK
				       : STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
}

/**
 * @brief Encrypt or Decrypt: sub-command, slot, then the data of the mode of the key.
 *
 * @param table Symmetric key slots.
 * @param encrypt True for Encrypt, false for Decrypt.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
uint8_t
stsafe_a120_emulator_symmetric_cipher(const struct stsafe_a120_emulator_symmetric_key_table *table,
				      bool encrypt, const uint8_t *command_data,
				      size_t command_length, uint8_t *response_data,
				      size_t *response_length)
{
	struct stsafe_a120_emulator_symmetric_reader reader = {command_data, command_length};
	const struct stsafe_a120_emulator_symmetric_key_slot *slot = NULL;
	const uint8_t *header;
	uint8_t status;

	if (!stsafe_a120_emulator_symmetric_take(&reader, 2U, &header)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (header[0] != STSAFE_A120_EMULATOR_SYMMETRIC_SUBCOMMAND) {
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	status = stsafe_a120_emulator_symmetric_find(
		table, header[1],
		BIT(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CCM) |
			BIT(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB) |
			BIT(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_GCM),
		encrypt ? STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_ENCRYPTION
			: STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_DECRYPTION,
		&slot);
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		return status;
	}

	if (slot->mode == STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_ECB) {
		return stsafe_a120_emulator_symmetric_ecb(slot, encrypt, reader.next, reader.left,
							  response_data, response_length);
	}

	return stsafe_a120_emulator_symmetric_aead(slot, encrypt, &reader, response_data,
						   response_length);
}

/**
 * @brief Check the length of a MAC: CMAC 2, 4, 8 or 16 bytes; HMAC-SHA-256 16 to 32 bytes.
 *
 * @param slot Key in CMAC or HMAC mode.
 * @param mac_length Length of the MAC.
 *
 * @retval true  A length of the mode.
 * @retval false Otherwise.
 */
static bool stsafe_a120_emulator_symmetric_mac_length_is_valid(
	const struct stsafe_a120_emulator_symmetric_key_slot *slot, size_t mac_length)
{
	if (slot->mode == STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC) {
		return (mac_length == 2U) || (mac_length == 4U) || (mac_length == 8U) ||
		       (mac_length == STSAFE_A120_EMULATOR_SYMMETRIC_CMAC_SIZE);
	}

	return (mac_length >= STSAFE_A120_EMULATOR_SYMMETRIC_HMAC_SIZE_MIN) &&
	       (mac_length <= STSAFE_A120_EMULATOR_SYMMETRIC_HMAC_SIZE);
}

/**
 * @brief Generate MAC or Verify MAC: sub-command, slot, length of the MAC, for Verify MAC the MAC,
 * then the message.
 *
 * @param table Symmetric key slots.
 * @param generate True for Generate MAC, false for Verify MAC.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data MAC, or the verification result.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
uint8_t
stsafe_a120_emulator_symmetric_mac(const struct stsafe_a120_emulator_symmetric_key_table *table,
				   bool generate, const uint8_t *command_data,
				   size_t command_length, uint8_t *response_data,
				   size_t *response_length)
{
	struct stsafe_a120_emulator_symmetric_reader reader = {command_data, command_length};
	const struct stsafe_a120_emulator_symmetric_key_slot *slot = NULL;
	uint8_t full_mac[STSAFE_A120_EMULATOR_SYMMETRIC_HMAC_SIZE];
	const uint8_t *header;
	const uint8_t *mac = NULL;
	size_t full_mac_length = 0;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	psa_algorithm_t algorithm;
	psa_key_type_t type;
	psa_status_t psa_status;
	uint8_t status;

	if (!stsafe_a120_emulator_symmetric_take(&reader, 3U, &header)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (header[0] != (generate ? STSAFE_A120_EMULATOR_SYMMETRIC_MAC_SUBCOMMAND
				   : STSAFE_A120_EMULATOR_SYMMETRIC_SUBCOMMAND)) {
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	status = stsafe_a120_emulator_symmetric_find(
		table, header[1],
		BIT(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC) |
			BIT(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HMAC),
		generate ? STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_MAC_GENERATION
			 : STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION,
		&slot);
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		return status;
	}
	if (!stsafe_a120_emulator_symmetric_mac_length_is_valid(slot, header[2]) ||
	    (!generate && ((header[2] < slot->tag_length) ||
			   !stsafe_a120_emulator_symmetric_take(&reader, header[2], &mac)))) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}

	if (slot->mode == STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_CMAC) {
		type = PSA_KEY_TYPE_AES;
		algorithm = PSA_ALG_CMAC;
	} else {
		type = PSA_KEY_TYPE_HMAC;
		algorithm = PSA_ALG_HMAC(PSA_ALG_SHA_256);
	}
	psa_status = stsafe_a120_emulator_symmetric_import(slot, type, algorithm,
							   PSA_KEY_USAGE_SIGN_MESSAGE, &key);
	if (psa_status == PSA_SUCCESS) {
		/* The MAC is the start of the full MAC; the rest of the command is the message. */
		psa_status = psa_mac_compute(key, algorithm, reader.next, reader.left, full_mac,
					     sizeof(full_mac), &full_mac_length);
	}
	(void)psa_destroy_key(key);
	if (psa_status != PSA_SUCCESS) {
		return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
	}

	if (generate) {
		memcpy(response_data, full_mac, header[2]);
		*response_length = header[2];
	} else {
		response_data[0] = (memcmp(mac, full_mac, header[2]) == 0)
					   ? STSAFE_A120_EMULATOR_SYMMETRIC_VERIFIED
					   : STSAFE_A120_EMULATOR_SYMMETRIC_NOT_VERIFIED;
		*response_length = 1U;
	}

	return STSAFE_A120_EMULATOR_STATUS_OK;
}

/**
 * @brief Run HKDF-SHA-256: extraction with the salt, expansion with the information.
 *
 * @param slot Generic secret.
 * @param salt Salt, empty for the zeros of HKDF.
 * @param salt_length Length of the salt.
 * @param info Information.
 * @param info_length Length of the information.
 * @param[out] output Derived key.
 * @param output_length Length of the derived key.
 *
 * @return Status of PSA.
 */
static psa_status_t
stsafe_a120_emulator_symmetric_hkdf(const struct stsafe_a120_emulator_symmetric_key_slot *slot,
				    const uint8_t *salt, size_t salt_length, const uint8_t *info,
				    size_t info_length, uint8_t *output, size_t output_length)
{
	psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
	const psa_algorithm_t algorithm = PSA_ALG_HKDF(PSA_ALG_SHA_256);
	psa_status_t status;

	status = psa_crypto_init();
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_setup(&operation, algorithm);
	}
	if ((status == PSA_SUCCESS) && (salt_length != 0U)) {
		status = psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SALT,
							salt, salt_length);
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SECRET,
							slot->key, slot->key_length);
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_INFO,
							info, info_length);
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_output_bytes(&operation, output, output_length);
	}
	(void)psa_key_derivation_abort(&operation);

	return status;
}

/**
 * @brief Derive keys: HKDF-SHA-256 from the generic secret of a slot, with the salt and the
 * information of the command, one derived key returned in the response.
 *
 * @param table Symmetric key slots.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Derived key.
 * @param[out] response_length Length of the derived key.
 *
 * @return Response status.
 */
uint8_t
stsafe_a120_emulator_symmetric_derive(const struct stsafe_a120_emulator_symmetric_key_table *table,
				      const uint8_t *command_data, size_t command_length,
				      uint8_t *response_data, size_t *response_length)
{
	struct stsafe_a120_emulator_symmetric_reader reader = {command_data, command_length};
	const struct stsafe_a120_emulator_symmetric_key_slot *slot = NULL;
	const uint8_t *input;
	const uint8_t *hash_identifier;
	const uint8_t *salt_source;
	const uint8_t *salt;
	const uint8_t *info;
	const uint8_t *output;
	size_t salt_length;
	size_t info_length;
	size_t output_length;
	uint8_t status;

	/* Input key source and slot, HKDF flags, hash algorithm, salt source. */
	if (!stsafe_a120_emulator_symmetric_take(&reader, 3U, &input) ||
	    !stsafe_a120_emulator_symmetric_take(
		    &reader, sizeof(stsafe_a120_emulator_symmetric_sha256_identifier),
		    &hash_identifier) ||
	    !stsafe_a120_emulator_symmetric_take(&reader, 1U, &salt_source)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if ((input[0] != STSAFE_A120_EMULATOR_SYMMETRIC_SOURCE_SLOT) ||
	    (input[2] != STSAFE_A120_EMULATOR_SYMMETRIC_EXTRACT_EXPAND) ||
	    (memcmp(hash_identifier, stsafe_a120_emulator_symmetric_sha256_identifier,
		    sizeof(stsafe_a120_emulator_symmetric_sha256_identifier)) != 0) ||
	    (salt_source[0] != STSAFE_A120_EMULATOR_SYMMETRIC_SOURCE_COMMAND)) {
		/* Input key in the command, salt in a slot, a single step, another hash. */
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}

	/* Salt, information, then a single output description to the response. */
	if (!stsafe_a120_emulator_symmetric_take_field(&reader, &salt, &salt_length) ||
	    !stsafe_a120_emulator_symmetric_take_field(&reader, &info, &info_length) ||
	    !stsafe_a120_emulator_symmetric_take(
		    &reader, sizeof(uint16_t) + STSAFE_A120_EMULATOR_SYMMETRIC_OUTPUT_DESC_SIZE,
		    &output)) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if ((sys_get_be16(output) != STSAFE_A120_EMULATOR_SYMMETRIC_OUTPUT_DESC_SIZE) ||
	    (output[2] != STSAFE_A120_EMULATOR_SYMMETRIC_TO_RESPONSE) || (reader.left != 0U)) {
		/* Output to a slot, or several outputs. */
		return STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED;
	}
	output_length = sys_get_be16(&output[3]);
	if (output_length == 0U) {
		return STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA;
	}
	if (output_length > STSAFE_A120_EMULATOR_SYMMETRIC_RESPONSE_SIZE_MAX) {
		return STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED;
	}

	status = stsafe_a120_emulator_symmetric_find(
		table, input[1], BIT(STSAFE_A120_EMULATOR_SYMMETRIC_KEY_MODE_HKDF),
		STSAFE_A120_EMULATOR_SYMMETRIC_KEY_USAGE_DERIVATION, &slot);
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		return status;
	}
	if (!slot->derived_key_to_host) {
		return STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED;
	}

	if (stsafe_a120_emulator_symmetric_hkdf(slot, salt, salt_length, info, info_length,
						response_data, output_length) != PSA_SUCCESS) {
		return STSAFE_A120_EMULATOR_STATUS_UNEXPECTED_ERROR;
	}
	*response_length = output_length;

	return STSAFE_A120_EMULATOR_STATUS_OK;
}
