/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief STSAFE-A120 driver: the symmetric key slots (<tessera/drivers/stsafe_a120.h>).
 *
 * Their keys are written in plaintext, erased, and used for AES-ECB, AES-CCM, AES-GCM, CMAC, HMAC
 * and HKDF. The device does not protect these commands with the host session (SPL05 profile): their
 * data cross the I2C bus in plaintext.
 *
 * The frames of Write symmetric key plaintext and of the Query of the symmetric key table are
 * built and decoded here, byte by byte: the STSELib structures of these frames hold enumerations,
 * whose size depends on the compiler (one byte on the badge, four on native_sim). The other
 * commands go through the services of STSELib.
 *
 * Symmetric key table record of a slot, as the device answers it: a flags byte (bit 0 the key is
 * present, bits 1 and 2 its lock indicator), then for a present key its type, its mode, its usage
 * (2 bytes) and the parameters of its mode: tag length and counter flags (CCM, plus a 4-byte
 * counter when bit 7 of the flags is set), tag length (GCM), shortest MAC (CMAC), shortest MAC and
 * key length (HMAC), derivation flags and key length (HKDF). The parameters of HMAC and HKDF are
 * those of the key description of Write symmetric key plaintext, which the documentation does not
 * give for the table.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/stsafe_a120.h>

#include "core/stse_frame.h"
#include "core/stse_generic_typedef.h"
#include "services/stsafea/stsafea_aes.h"
#include "services/stsafea/stsafea_commands.h"
#include "services/stsafea/stsafea_derive_keys.h"
#include "services/stsafea/stsafea_frame_transfer.h"
#include "services/stsafea/stsafea_mac.h"
#include "services/stsafea/stsafea_put_query.h"
#include "services/stsafea/stsafea_symmetric_key_slots.h"
#include "services/stsafea/stsafea_timings.h"

#include "stsafe_a120_device.h"
#include "stsafe_a120_symmetric.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(stsafe_a120, CONFIG_TESSERA_STSAFE_A120_LOG_LEVEL);

/** AES block size. */
#define STSAFE_A120_AES_BLOCK_SIZE 16U

/** Key size of AES-128. */
#define STSAFE_A120_AES_128_KEY_SIZE 16U
/** Key size of AES-256. */
#define STSAFE_A120_AES_256_KEY_SIZE 32U

/** Flags byte of a symmetric key table record: the slot holds a key. */
#define STSAFE_A120_TABLE_PRESENCE   BIT(0)
/** Flags byte of a symmetric key table record: position of the lock indicator, bits 1-2. */
#define STSAFE_A120_TABLE_LOCK_SHIFT 1U
/** Flags byte of a symmetric key table record: mask of the lock indicator, once shifted. */
#define STSAFE_A120_TABLE_LOCK_MASK  0x03U

/** Record of a present key before the parameters of its mode: flags, type, mode, usage. */
#define STSAFE_A120_TABLE_RECORD_HEADER_SIZE 5U

/** CCM parameters of a record: bit 7 of the counter flags, a counter follows. */
#define STSAFE_A120_TABLE_CCM_COUNTER_PRESENT BIT(7)
/** CCM parameters of a record: size of the counter. */
#define STSAFE_A120_TABLE_CCM_COUNTER_SIZE    4U

/** Longest record: header, CCM parameters and counter. */
#define STSAFE_A120_TABLE_RECORD_SIZE_MAX                                                          \
	(STSAFE_A120_TABLE_RECORD_HEADER_SIZE + 2U + STSAFE_A120_TABLE_CCM_COUNTER_SIZE)

/** Longest symmetric key table: the number of slots, then a record per slot. */
#define STSAFE_A120_TABLE_SIZE_MAX                                                                 \
	(1U + (STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT * STSAFE_A120_TABLE_RECORD_SIZE_MAX))

/** Longest key description of Write symmetric key plaintext: lock, slot, type, mode, usage and two
 * parameter bytes.
 */
#define STSAFE_A120_KEY_DESCRIPTION_SIZE_MAX 8U

/** HKDF parameters of a key description: the derived keys may be returned to the host. */
#define STSAFE_A120_DERIVED_KEY_TO_HOST BIT(0)

/** Usages that a key of the cipher modes may have. */
#define STSAFE_A120_CIPHER_USAGES                                                                  \
	(STSAFE_A120_SYMMETRIC_KEY_USAGE_ENCRYPTION | STSAFE_A120_SYMMETRIC_KEY_USAGE_DECRYPTION)
/** Usages that a key of the MAC modes may have. */
#define STSAFE_A120_MAC_USAGES                                                                     \
	(STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_GENERATION |                                          \
	 STSAFE_A120_SYMMETRIC_KEY_USAGE_MAC_VERIFICATION)

/** Verification result of a response: the tag or the MAC is right. */
#define STSAFE_A120_VERIFICATION_SUCCESS 0x01U

/**
 * @brief Convert the status of a command on a symmetric key slot: an empty slot is reported as
 * -ENOENT.
 *
 * The commands of the symmetric key slots do not use the host session, so a missing key is the
 * key of the slot, not a host key.
 *
 * @param data Device data.
 * @param status Status returned by STSELib.
 * @param operation Name of the operation, for the log.
 *
 * @return 0, -ENOENT for an empty slot, or the error of stsafe_a120_complete().
 */
static int stsafe_a120_complete_slot(struct stsafe_a120_data *data, stse_ReturnCode_t status,
				     const char *operation)
{
	const int result = stsafe_a120_complete(data, status, operation);

	if ((status == STSE_KEY_NOT_FOUND) || (status == STSE_ENTRY_NOT_FOUND)) {
		return -ENOENT;
	}

	return result;
}

/**
 * @brief Check that a key description is consistent: an AES key for CCM, CMAC, ECB and GCM, a
 * generic secret for HKDF and HMAC, and the usages of the mode.
 *
 * @param key Key description.
 *
 * @retval true  Consistent.
 * @retval false Not consistent.
 */
static bool stsafe_a120_symmetric_key_is_consistent(const struct stsafe_a120_symmetric_key *key)
{
	const bool aes_key = ((key->type == STSAFE_A120_SYMMETRIC_KEY_AES_128) &&
			      (key->key_length == STSAFE_A120_AES_128_KEY_SIZE)) ||
			     ((key->type == STSAFE_A120_SYMMETRIC_KEY_AES_256) &&
			      (key->key_length == STSAFE_A120_AES_256_KEY_SIZE));
	const bool generic_secret = (key->type == STSAFE_A120_SYMMETRIC_KEY_GENERIC_SECRET) &&
				    (key->key_length >= STSAFE_A120_GENERIC_SECRET_SIZE_MIN) &&
				    (key->key_length <= STSAFE_A120_SYMMETRIC_KEY_SIZE_MAX);
	bool type_suits_mode;
	uint8_t usages;

	if ((key->slot >= STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT) ||
	    (key->lock > STSAFE_A120_SYMMETRIC_KEY_ERASABLE) || (key->usage == 0U)) {
		return false;
	}

	switch (key->mode) {
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CCM:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_ECB:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_GCM:
		type_suits_mode = aes_key;
		usages = STSAFE_A120_CIPHER_USAGES;
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC:
		type_suits_mode = aes_key;
		usages = STSAFE_A120_MAC_USAGES;
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF:
		type_suits_mode = generic_secret;
		usages = STSAFE_A120_SYMMETRIC_KEY_USAGE_DERIVATION;
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC:
		type_suits_mode = generic_secret;
		usages = STSAFE_A120_MAC_USAGES;
		break;
	default:
		return false;
	}

	return type_suits_mode && ((key->usage & (uint8_t)~usages) == 0U);
}

/**
 * @brief Encode the key description of Write symmetric key plaintext: lock indicator, slot, type,
 * mode, usage (2 bytes), then the parameters of the mode.
 *
 * @param key Key description, consistent.
 * @param[out] description Encoded description, STSAFE_A120_KEY_DESCRIPTION_SIZE_MAX bytes.
 *
 * @return Length of the description.
 */
static size_t stsafe_a120_encode_key_description(const struct stsafe_a120_symmetric_key *key,
						 uint8_t *description)
{
	size_t length = 0;

	description[length++] = (uint8_t)key->lock;
	description[length++] = key->slot;
	description[length++] = (uint8_t)key->type;
	description[length++] = (uint8_t)key->mode;
	/* Usage: the first byte is unused. */
	description[length++] = 0x00;
	description[length++] = key->usage;

	switch (key->mode) {
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CCM:
		/* Tag length, then no counter in the nonce. */
		description[length++] = key->tag_length;
		description[length++] = 0x00;
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_GCM:
		description[length++] = key->tag_length;
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF:
		description[length++] =
			key->derived_key_to_host ? STSAFE_A120_DERIVED_KEY_TO_HOST : 0x00U;
		description[length++] = key->key_length;
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC:
		description[length++] = key->tag_length;
		description[length++] = key->key_length;
		break;
	default:
		/* ECB: no parameter. */
		break;
	}

	return length;
}

/**
 * @brief Number of parameter bytes of a mode in a symmetric key table record, before the counter
 * of CCM.
 *
 * @param mode Mode code of the record.
 *
 * @return Number of bytes, or -1 for an unknown mode.
 */
static int stsafe_a120_table_parameter_size(uint8_t mode)
{
	switch (mode) {
	case STSAFE_A120_SYMMETRIC_KEY_MODE_ECB:
		return 0;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_GCM:
		return 1;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CCM:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC:
		return 2;
	default:
		return -1;
	}
}

/**
 * @brief Decode the record of a present key of the symmetric key table, after its flags byte.
 *
 * @param record Type, mode, usage and parameters.
 * @param length Number of bytes left in the table.
 * @param[in,out] key Description of the key: slot, presence and lock already set.
 *
 * @return Number of bytes of the record after the flags byte, or -EBADMSG when the record is
 *         truncated or its mode is unknown.
 */
static int stsafe_a120_decode_table_record(const uint8_t *record, size_t length,
					   struct stsafe_a120_symmetric_key *key)
{
	const size_t header = STSAFE_A120_TABLE_RECORD_HEADER_SIZE - 1U;
	int parameter_size;
	size_t size;

	if (length < header) {
		return -EBADMSG;
	}
	parameter_size = stsafe_a120_table_parameter_size(record[1]);
	if ((parameter_size < 0) || ((length - header) < (size_t)parameter_size)) {
		return -EBADMSG;
	}

	key->type = (enum stsafe_a120_symmetric_key_type)record[0];
	key->mode = (enum stsafe_a120_symmetric_key_mode)record[1];
	/* Usage: the first byte is unused. */
	key->usage = record[3];
	size = header + (size_t)parameter_size;

	switch (key->mode) {
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CCM:
		key->tag_length = record[header];
		if ((record[header + 1U] & STSAFE_A120_TABLE_CCM_COUNTER_PRESENT) != 0U) {
			size += STSAFE_A120_TABLE_CCM_COUNTER_SIZE;
		}
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CMAC:
	case STSAFE_A120_SYMMETRIC_KEY_MODE_GCM:
		key->tag_length = record[header];
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HKDF:
		key->derived_key_to_host =
			((record[header] & STSAFE_A120_DERIVED_KEY_TO_HOST) != 0U);
		key->key_length = record[header + 1U];
		break;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_HMAC:
		key->tag_length = record[header];
		key->key_length = record[header + 1U];
		break;
	default:
		/* ECB: no parameter. */
		break;
	}
	if (size > length) {
		return -EBADMSG;
	}

	if (key->type == STSAFE_A120_SYMMETRIC_KEY_AES_128) {
		key->key_length = STSAFE_A120_AES_128_KEY_SIZE;
	} else if (key->type == STSAFE_A120_SYMMETRIC_KEY_AES_256) {
		key->key_length = STSAFE_A120_AES_256_KEY_SIZE;
	} else {
		/* A generic secret: its length is a parameter of its mode. */
	}

	return (int)size;
}

/**
 * @brief Decode the symmetric key table: the number of slots, then a record per slot in slot
 * order.
 *
 * @param table Response data of the Query.
 * @param length Length of the response data.
 * @param[out] keys Slots.
 * @param size Number of entries of the array.
 * @param[out] count Number of slots.
 *
 * @retval 0        Success.
 * @retval -ENOBUFS More slots than the array holds.
 * @retval -EBADMSG Truncated table or unknown mode.
 */
static int stsafe_a120_decode_symmetric_key_table(const uint8_t *table, size_t length,
						  struct stsafe_a120_symmetric_key *keys,
						  size_t size, size_t *count)
{
	size_t offset = 1U;
	size_t slot_count;

	if (length == 0U) {
		return -EBADMSG;
	}
	slot_count = table[0];
	if (slot_count > size) {
		return -ENOBUFS;
	}

	for (size_t slot = 0; slot < slot_count; slot++) {
		struct stsafe_a120_symmetric_key *key = &keys[slot];
		uint8_t flags;
		int record_size;

		if (offset >= length) {
			return -EBADMSG;
		}
		flags = table[offset++];

		memset(key, 0, sizeof(*key));
		key->slot = (uint8_t)slot;
		key->present = ((flags & STSAFE_A120_TABLE_PRESENCE) != 0U);
		key->lock = (enum stsafe_a120_symmetric_key_lock)(
			(flags >> STSAFE_A120_TABLE_LOCK_SHIFT) & STSAFE_A120_TABLE_LOCK_MASK);
		if (!key->present) {
			continue;
		}

		record_size = stsafe_a120_decode_table_record(&table[offset], length - offset, key);
		if (record_size < 0) {
			return record_size;
		}
		offset += (size_t)record_size;
	}
	*count = slot_count;

	return 0;
}

/**
 * @brief Driver API: read the provisioning control fields of a symmetric key slot.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param[out] provisioning Control fields.
 *
 * @return See stsafe_a120_read_symmetric_key_provisioning().
 */
int stsafe_a120_api_read_symmetric_key_provisioning(
	const struct device *dev, uint8_t slot,
	struct stsafe_a120_symmetric_key_provisioning *provisioning)
{
	struct stsafe_a120_data *data = dev->data;
	stsafea_symmetric_key_slot_provisioning_ctrl_fields_t fields = {0};
	int result;

	if (slot >= STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete(data,
				      stsafea_query_symmetric_key_slot_provisioning_ctrl_fields(
					      &data->handler, slot, &fields),
				      "Symmetric key provisioning query");

	stsafe_a120_release(dev);

	if (result == 0) {
		provisioning->change_right = (fields.change_right != 0U);
		provisioning->plaintext = (fields.plaintext != 0U);
		provisioning->derived = (fields.derived != 0U);
		provisioning->wrapped = (fields.wrapped_anonymous != 0U);
		provisioning->key_establishment = (fields.ECDHE_anonymous != 0U);
	}

	return result;
}

/**
 * @brief Driver API: allow Write symmetric key in plaintext in a symmetric key slot, for good.
 *
 * Reads the control fields, then writes them back with the plaintext method allowed and the change
 * right given up, the other fields unchanged.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 *
 * @return See stsafe_a120_allow_symmetric_key_plaintext().
 */
int stsafe_a120_api_allow_symmetric_key_plaintext(const struct device *dev, uint8_t slot)
{
	struct stsafe_a120_data *data = dev->data;
	stsafea_symmetric_key_slot_provisioning_ctrl_fields_t fields = {0};
	int result;

	if (slot >= STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete(data,
				      stsafea_query_symmetric_key_slot_provisioning_ctrl_fields(
					      &data->handler, slot, &fields),
				      "Symmetric key provisioning query");
	if ((result == 0) && (fields.plaintext == 0U)) {
		if (fields.change_right == 0U) {
			LOG_ERR("Symmetric key slot %u: plaintext forbidden for good", slot);
			result = -EACCES;
		} else {
			fields.plaintext = 1U;
			fields.change_right = 0U;
			result = stsafe_a120_complete(
				data,
				stsafea_put_symmetric_key_slot_provisioning_ctrl_fields(
					&data->handler, slot, &fields),
				"Symmetric key provisioning");
		}
	}

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: read the symmetric key table, with a Query built here.
 *
 * @param dev STSAFE-A120 device.
 * @param[out] keys Slots.
 * @param size Number of entries of the array.
 * @param[out] count Number of slots of the device.
 *
 * @return See stsafe_a120_read_symmetric_key_table().
 */
int stsafe_a120_api_read_symmetric_key_table(const struct device *dev,
					     struct stsafe_a120_symmetric_key *keys, size_t size,
					     size_t *count)
{
	struct stsafe_a120_data *data = dev->data;
	uint8_t command_header = STSAFEA_CMD_QUERY;
	uint8_t subject = STSAFEA_SUBJECT_TAG_SYMMETRIC_KEY_TABLE;
	uint8_t response_header = 0;
	uint8_t table[STSAFE_A120_TABLE_SIZE_MAX] = {0};
	stse_frame_t command_frame = {0};
	stse_frame_t response_frame = {0};
	stse_frame_element_t command_elements[] = {
		{.length = STSAFEA_HEADER_SIZE, .pData = &command_header},
		{.length = sizeof(subject), .pData = &subject},
	};
	stse_frame_element_t response_elements[] = {
		{.length = STSAFEA_HEADER_SIZE, .pData = &response_header},
		{.length = sizeof(table), .pData = table},
	};
	int result;

	for (size_t index = 0; index < ARRAY_SIZE(command_elements); index++) {
		stse_frame_push_element(&command_frame, &command_elements[index]);
		stse_frame_push_element(&response_frame, &response_elements[index]);
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete(
		data,
		stsafea_frame_raw_transfer(
			&data->handler, &command_frame, &response_frame,
			stsafea_cmd_timings[data->handler.device_type][STSAFEA_CMD_QUERY]),
		"Symmetric key table");

	stsafe_a120_release(dev);

	if (result < 0) {
		return result;
	}

	/* A shorter response shortens its last element. */
	result = stsafe_a120_decode_symmetric_key_table(table, response_elements[1].length, keys,
							size, count);
	if (result < 0) {
		LOG_ERR("Symmetric key table not decoded (%d)", result);
	}

	return result;
}

/**
 * @brief Driver API: write a key in an empty symmetric key slot, with a Write symmetric key
 * plaintext built here.
 *
 * @param dev STSAFE-A120 device.
 * @param key Slot and description of the key.
 * @param value Key.
 *
 * @return See stsafe_a120_write_symmetric_key().
 */
int stsafe_a120_api_write_symmetric_key(const struct device *dev,
					const struct stsafe_a120_symmetric_key *key,
					const uint8_t *value)
{
	struct stsafe_a120_data *data = dev->data;
	uint8_t command_header[STSAFEA_EXT_HEADER_SIZE] = {
		STSAFEA_EXTENDED_COMMAND_PREFIX,
		STSAFEA_EXTENDED_CMD_WRITE_SYMMETRIC_KEY_PLAINTEXT};
	uint8_t description[STSAFE_A120_KEY_DESCRIPTION_SIZE_MAX] = {0};
	uint8_t response_header = 0;
	stse_frame_t command_frame = {0};
	stse_frame_t response_frame = {0};
	stse_frame_element_t command_elements[3] = {0};
	stse_frame_element_t response_element = {.length = STSAFEA_HEADER_SIZE,
						 .pData = &response_header};
	int result;

	if (!stsafe_a120_symmetric_key_is_consistent(key)) {
		return -EINVAL;
	}

	command_elements[0].length = sizeof(command_header);
	command_elements[0].pData = command_header;
	command_elements[1].length =
		(PLAT_UI16)stsafe_a120_encode_key_description(key, description);
	command_elements[1].pData = description;
	/* STSELib does not write the key: its element is not const only. */
	command_elements[2].length = key->key_length;
	command_elements[2].pData = (uint8_t *)value;
	for (size_t index = 0; index < ARRAY_SIZE(command_elements); index++) {
		stse_frame_push_element(&command_frame, &command_elements[index]);
	}
	stse_frame_push_element(&response_frame, &response_element);

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete(
		data, stsafea_frame_transfer(&data->handler, &command_frame, &response_frame),
		"Write symmetric key");

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: erase the key of a symmetric key slot.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 *
 * @return See stsafe_a120_erase_symmetric_key().
 */
int stsafe_a120_api_erase_symmetric_key(const struct device *dev, uint8_t slot)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	if (slot >= STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete(data, stsafea_erase_symmetric_key_slot(&data->handler, slot),
				      "Erase symmetric key");

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: encrypt or decrypt blocks in ECB mode.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param encrypt True to encrypt, false to decrypt.
 * @param input Blocks.
 * @param[out] output Encrypted or decrypted blocks.
 * @param length Length in bytes.
 *
 * @return See stsafe_a120_encrypt_ecb().
 */
int stsafe_a120_api_ecb(const struct device *dev, uint8_t slot, bool encrypt, const uint8_t *input,
			uint8_t *output, size_t length)
{
	struct stsafe_a120_data *data = dev->data;
	stse_ReturnCode_t status;
	int result;

	if ((length == 0U) || (length > STSAFE_A120_ECB_SIZE_MAX) ||
	    ((length % STSAFE_A120_AES_BLOCK_SIZE) != 0U)) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	/* STSELib does not write the input: its parameter is not const only. */
	if (encrypt) {
		status = stsafea_aes_ecb_encrypt(&data->handler, slot, (uint16_t)length,
						 (uint8_t *)input, output);
	} else {
		status = stsafea_aes_ecb_decrypt(&data->handler, slot, (uint16_t)length,
						 (uint8_t *)input, output);
	}
	result = stsafe_a120_complete_slot(data, status, encrypt ? "ECB encrypt" : "ECB decrypt");

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Check the parameters of an authenticated encryption or decryption.
 *
 * @param aead Parameters.
 * @param length Length of the data.
 *
 * @retval true  CCM with a nonce of 13 bytes, or GCM with a nonce of 1 to 16 bytes and something
 *               to authenticate; a tag of 4 to 16 bytes; data and additional data that fit.
 * @retval false Otherwise.
 */
static bool stsafe_a120_aead_is_valid(const struct stsafe_a120_aead *aead, size_t length)
{
	if ((aead->nonce == NULL) || (aead->tag_length < 4U) ||
	    (aead->tag_length > STSAFE_A120_TAG_SIZE_MAX) ||
	    (aead->additional_data_length > STSAFE_A120_AEAD_SIZE_MAX) ||
	    (length > (STSAFE_A120_AEAD_SIZE_MAX - aead->additional_data_length)) ||
	    ((aead->additional_data == NULL) && (aead->additional_data_length != 0U))) {
		return false;
	}

	switch (aead->mode) {
	case STSAFE_A120_SYMMETRIC_KEY_MODE_CCM:
		return aead->nonce_length == STSAFE_A120_CCM_NONCE_SIZE;
	case STSAFE_A120_SYMMETRIC_KEY_MODE_GCM:
		return (aead->nonce_length != 0U) &&
		       (aead->nonce_length <= STSAFE_A120_GCM_NONCE_SIZE_MAX) &&
		       ((aead->additional_data_length != 0U) || (length != 0U));
	default:
		return false;
	}
}

/**
 * @brief Driver API: encrypt and authenticate in CCM or GCM mode.
 *
 * STSELib takes a pointer only with a length that is not 0: an empty additional data or data
 * goes as NULL.
 *
 * @param dev STSAFE-A120 device.
 * @param aead Parameters.
 * @param plaintext Data to encrypt.
 * @param length Length of the data.
 * @param[out] ciphertext Encrypted data.
 * @param[out] tag Authentication tag.
 *
 * @return See stsafe_a120_encrypt_aead().
 */
int stsafe_a120_api_encrypt_aead(const struct device *dev, const struct stsafe_a120_aead *aead,
				 const uint8_t *plaintext, size_t length, uint8_t *ciphertext,
				 uint8_t *tag)
{
	struct stsafe_a120_data *data = dev->data;
	/* STSELib does not write the inputs: its parameters are not const only. */
	uint8_t *additional_data =
		(aead->additional_data_length != 0U) ? (uint8_t *)aead->additional_data : NULL;
	uint8_t *input = (length != 0U) ? (uint8_t *)plaintext : NULL;
	uint8_t *output = (length != 0U) ? ciphertext : NULL;
	stse_ReturnCode_t status;
	int result;

	if (!stsafe_a120_aead_is_valid(aead, length) || ((length != 0U) && (plaintext == NULL))) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	if (aead->mode == STSAFE_A120_SYMMETRIC_KEY_MODE_CCM) {
		status = stsafea_aes_ccm_encrypt(
			&data->handler, aead->slot, (uint8_t)aead->tag_length,
			(uint8_t *)aead->nonce, (uint16_t)aead->additional_data_length,
			additional_data, (uint16_t)length, input, output, tag, 0U, NULL);
	} else {
		status = stsafea_aes_gcm_encrypt(
			&data->handler, aead->slot, (uint8_t)aead->tag_length,
			(uint16_t)aead->nonce_length, (uint8_t *)aead->nonce,
			(uint16_t)aead->additional_data_length, additional_data, (uint16_t)length,
			input, output, tag);
	}
	result = stsafe_a120_complete_slot(data, status, "AEAD encrypt");

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: check and decrypt in CCM or GCM mode.
 *
 * @param dev STSAFE-A120 device.
 * @param aead Parameters.
 * @param ciphertext Encrypted data.
 * @param length Length of the data.
 * @param tag Authentication tag.
 * @param[out] plaintext Decrypted data, zeros when the tag is wrong.
 * @param[out] authentic The tag is right.
 *
 * @return See stsafe_a120_decrypt_aead().
 */
int stsafe_a120_api_decrypt_aead(const struct device *dev, const struct stsafe_a120_aead *aead,
				 const uint8_t *ciphertext, size_t length, const uint8_t *tag,
				 uint8_t *plaintext, bool *authentic)
{
	struct stsafe_a120_data *data = dev->data;
	/* STSELib does not write the inputs: its parameters are not const only. */
	uint8_t *additional_data =
		(aead->additional_data_length != 0U) ? (uint8_t *)aead->additional_data : NULL;
	uint8_t *input = (length != 0U) ? (uint8_t *)ciphertext : NULL;
	uint8_t *output = (length != 0U) ? plaintext : NULL;
	uint8_t verification = 0;
	stse_ReturnCode_t status;
	int result;

	if (!stsafe_a120_aead_is_valid(aead, length) || ((length != 0U) && (ciphertext == NULL))) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	if (aead->mode == STSAFE_A120_SYMMETRIC_KEY_MODE_CCM) {
		status = stsafea_aes_ccm_decrypt(&data->handler, aead->slot,
						 (uint8_t)aead->tag_length, (uint8_t *)aead->nonce,
						 (uint16_t)aead->additional_data_length,
						 additional_data, (uint16_t)length, input,
						 (uint8_t *)tag, &verification, output);
	} else {
		status = stsafea_aes_gcm_decrypt(
			&data->handler, aead->slot, (uint8_t)aead->tag_length,
			(uint16_t)aead->nonce_length, (uint8_t *)aead->nonce,
			(uint16_t)aead->additional_data_length, additional_data, (uint16_t)length,
			input, (uint8_t *)tag, &verification, output);
	}
	result = stsafe_a120_complete_slot(data, status, "AEAD decrypt");

	stsafe_a120_release(dev);

	*authentic = (result == 0) && (verification == STSAFE_A120_VERIFICATION_SUCCESS);
	if (!*authentic && (output != NULL)) {
		/* No plaintext leaves the call without a right tag. */
		memset(output, 0, length);
	}

	return result;
}

/**
 * @brief Check the length of a MAC and of its message.
 *
 * @param length Length of the message.
 * @param mac_length Length of the MAC.
 *
 * @retval true  A message of 1 to STSAFE_A120_MAC_MESSAGE_SIZE_MAX bytes, a MAC of 1 to
 *               STSAFE_A120_MAC_SIZE_MAX bytes.
 * @retval false Otherwise.
 */
static bool stsafe_a120_mac_lengths_are_valid(size_t length, size_t mac_length)
{
	return (length != 0U) && (length <= STSAFE_A120_MAC_MESSAGE_SIZE_MAX) &&
	       (mac_length != 0U) && (mac_length <= STSAFE_A120_MAC_SIZE_MAX);
}

/**
 * @brief Driver API: compute the MAC of a message.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param message Message.
 * @param length Length of the message.
 * @param[out] mac MAC.
 * @param mac_length Length of the MAC.
 *
 * @return See stsafe_a120_compute_mac().
 */
int stsafe_a120_api_compute_mac(const struct device *dev, uint8_t slot, const uint8_t *message,
				size_t length, uint8_t *mac, size_t mac_length)
{
	struct stsafe_a120_data *data = dev->data;
	int result;

	if (!stsafe_a120_mac_lengths_are_valid(length, mac_length)) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	/* STSELib does not write the message: its parameter is not const only. */
	result = stsafe_a120_complete_slot(
		data,
		stsafea_cmac_hmac_compute(&data->handler, slot, (uint8_t *)message, (uint8_t)length,
					  mac, (uint8_t)mac_length),
		"Generate MAC");

	stsafe_a120_release(dev);

	return result;
}

/**
 * @brief Driver API: verify the MAC of a message.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param message Message.
 * @param length Length of the message.
 * @param mac MAC to verify.
 * @param mac_length Length of the MAC.
 * @param[out] authentic The MAC is right.
 *
 * @return See stsafe_a120_verify_mac().
 */
int stsafe_a120_api_verify_mac(const struct device *dev, uint8_t slot, const uint8_t *message,
			       size_t length, const uint8_t *mac, size_t mac_length,
			       bool *authentic)
{
	struct stsafe_a120_data *data = dev->data;
	uint8_t verification = 0;
	int result;

	if (!stsafe_a120_mac_lengths_are_valid(length, mac_length)) {
		return -EINVAL;
	}

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	/* STSELib does not write the message and the MAC: its parameters are not const only. */
	result = stsafe_a120_complete_slot(
		data,
		stsafea_cmac_hmac_verify(&data->handler, slot, (uint8_t *)mac, (uint8_t)mac_length,
					 (uint8_t *)message, (uint8_t)length, &verification),
		"Verify MAC");

	stsafe_a120_release(dev);

	*authentic = (result == 0) && (verification == STSAFE_A120_VERIFICATION_SUCCESS);

	return result;
}

/**
 * @brief Driver API: derive a key with HKDF-SHA-256 from the generic secret of a slot.
 *
 * One Derive Keys command: input key from the slot, extraction with the salt of the command,
 * expansion with the information, one output key in the response.
 *
 * @param dev STSAFE-A120 device.
 * @param slot Slot number.
 * @param salt Salt, or NULL.
 * @param salt_length Length of the salt.
 * @param info Information, or NULL.
 * @param info_length Length of the information.
 * @param[out] output Derived key.
 * @param output_length Length of the derived key.
 *
 * @return See stsafe_a120_derive_key().
 */
int stsafe_a120_api_derive_key(const struct device *dev, uint8_t slot, const uint8_t *salt,
			       size_t salt_length, const uint8_t *info, size_t info_length,
			       uint8_t *output, size_t output_length)
{
	struct stsafe_a120_data *data = dev->data;
	stsafea_hkdf_input_key_t input_key = {.source = STSAFEA_KEY_SOURCE_SYMMKEY};
	stsafea_hkdf_salt_t salt_description = {.source = STSAFEA_KEY_SOURCE_COMMAND};
	stsafea_hkdf_info_t info_description = {0};
	stsafea_hkdf_okm_description_t output_description = {.destination =
								     STSAFEA_KEY_SOURCE_RESPONSE};
	stsafea_hkdf_derived_key_output_t derived_key = {0};
	stsafea_hkdf_output_t derivation_output = {0};
	int result;

	if ((output_length == 0U) || (output_length > STSAFE_A120_DERIVED_KEY_SIZE_MAX) ||
	    (salt_length > STSAFE_A120_DERIVATION_INPUT_SIZE_MAX) ||
	    (info_length > (STSAFE_A120_DERIVATION_INPUT_SIZE_MAX - salt_length)) ||
	    ((salt == NULL) && (salt_length != 0U)) || ((info == NULL) && (info_length != 0U))) {
		return -EINVAL;
	}

	input_key.symmkey.slot_number = slot;
	/* STSELib does not write the salt and the information: its fields are not const only. */
	salt_description.command.length = (uint16_t)salt_length;
	salt_description.command.data = (uint8_t *)salt;
	info_description.length = (uint16_t)info_length;
	info_description.data = (uint8_t *)info;
	output_description.response.key_length = (uint16_t)output_length;
	derived_key.response.length = (uint16_t)output_length;
	derived_key.response.data = output;
	derivation_output.derived_keys = &derived_key;

	result = stsafe_a120_acquire(dev);
	if (result < 0) {
		return result;
	}

	result = stsafe_a120_complete_slot(
		data,
		stsafea_derive_keys(&data->handler, &input_key, 1U, 1U, &salt_description,
				    &info_description, &output_description, 1U, &derivation_output),
		"Derive keys");

	stsafe_a120_release(dev);

	return result;
}
