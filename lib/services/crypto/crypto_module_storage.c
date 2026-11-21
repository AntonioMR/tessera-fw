/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: trusted public keys and data zones in the secure element.
 *
 * See crypto_module.h, crypto_module_internal.h and <tessera/crypto_interface.h>.
 *
 * Trusted public keys: the public keys of other devices, whose signatures the unit verifies. Each
 * one is a record (crypto_key_record.h) in its entry of zone 10,
 * CRYPTO_MODULE_TRUSTED_KEY_ENTRY_SIZE bytes from the start of the entry: the record makes the key
 * exist. The verification itself is done by the caller, with the local PSA engine.
 *
 * Data zones of the interface: zones 9 and 11 of the secure element.
 *
 * Every access goes through the host session (C-MAC and R-MAC): only the paired unit writes these
 * zones once the secure element is configured, and the unit checks that what it reads comes from
 * the secure element.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>

#include "crypto_key_record.h"
#include "crypto_module.h"
#include "crypto_module_internal.h"
#include "crypto_status.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(crypto, CONFIG_TESSERA_CRYPTO_LOG_LEVEL);

/** Zone of the trusted public keys. */
#define CRYPTO_MODULE_TRUSTED_KEY_ZONE       10U
/** Size of each entry in the zone of the trusted public keys. */
#define CRYPTO_MODULE_TRUSTED_KEY_ENTRY_SIZE 192U

/** Size of the zone of the trusted public keys (SPL05 profile). */
#define CRYPTO_MODULE_TRUSTED_KEY_ZONE_SIZE 3072U

/** Number of trusted public keys. */
#define CRYPTO_MODULE_TRUSTED_KEY_COUNT (TESSERA_CRYPTO_TRUSTED_KEY_LAST + 1U)

/** Key type of the trusted public keys. */
#define CRYPTO_MODULE_TRUSTED_KEY_TYPE PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)

BUILD_ASSERT((CRYPTO_MODULE_TRUSTED_KEY_COUNT * CRYPTO_MODULE_TRUSTED_KEY_ENTRY_SIZE) <=
		     CRYPTO_MODULE_TRUSTED_KEY_ZONE_SIZE,
	     "the trusted public keys fit in their zone");
BUILD_ASSERT(CRYPTO_KEY_RECORD_SIZE_MAX <= CRYPTO_MODULE_TRUSTED_KEY_ENTRY_SIZE,
	     "a record fits in an entry");

/** A data zone of the interface: its zone in the secure element, and its size. */
struct crypto_module_data_zone {
	/** Zone of the secure element. */
	uint8_t zone;
	/** Size in bytes. */
	size_t size;
};

/** Data zones of the interface, in their order. */
static const struct crypto_module_data_zone crypto_module_data_zones[] = {
	{9U, TESSERA_CRYPTO_DATA_ZONE_0_SIZE},
	{11U, TESSERA_CRYPTO_DATA_ZONE_1_SIZE},
};

BUILD_ASSERT(ARRAY_SIZE(crypto_module_data_zones) == TESSERA_CRYPTO_DATA_ZONE_COUNT,
	     "one zone of the secure element per data zone of the interface");
BUILD_ASSERT(TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX <= CRYPTO_MODULE_DATA_SIZE_MAX,
	     "one access fits in the request");

/** Record of the trusted public key of the operation in progress. Module queue only. */
static struct crypto_key_record crypto_module_trusted_key;

/** Encoded record of the trusted public key of the operation in progress. Module queue only. */
static uint8_t crypto_module_trusted_key_buffer[CRYPTO_KEY_RECORD_SIZE_MAX];

/**
 * @brief Offset of the entry of a trusted public key in its zone.
 *
 * @param entry Number of the entry.
 *
 * @return Offset.
 */
static uint16_t crypto_module_trusted_key_offset(uint8_t entry)
{
	return (uint16_t)(entry * CRYPTO_MODULE_TRUSTED_KEY_ENTRY_SIZE);
}

/**
 * @brief Read the record of a trusted public key into crypto_module_trusted_key.
 *
 * @param entry Number of the entry.
 *
 * @retval PSA_SUCCESS              A consistent record.
 * @retval PSA_ERROR_INVALID_HANDLE No record: the entry holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT   A record that is not consistent.
 * @return Otherwise the status of the read.
 */
static psa_status_t crypto_module_read_trusted_key(uint8_t entry)
{
	int result;

	result = crypto_module_device_result(stsafe_a120_read_zone(
		crypto_module_device, CRYPTO_MODULE_TRUSTED_KEY_ZONE,
		crypto_module_trusted_key_offset(entry), crypto_module_trusted_key_buffer,
		sizeof(crypto_module_trusted_key_buffer), STSAFE_A120_PROTECTION_HOST_MAC));
	if (result < 0) {
		return crypto_status_from_error(result);
	}

	switch (crypto_key_record_parse(
		crypto_module_trusted_key_buffer, sizeof(crypto_module_trusted_key_buffer), entry,
		CRYPTO_MODULE_TRUSTED_KEY_TYPE, &crypto_module_trusted_key)) {
	case 0:
		return PSA_SUCCESS;
	case -ENOENT:
		return PSA_ERROR_INVALID_HANDLE;
	default:
		LOG_ERR("Record of trusted key %u not consistent", entry);
		return PSA_ERROR_DATA_CORRUPT;
	}
}

/**
 * @brief Write the record of the trusted public key of the request in its entry, if the entry is
 * free.
 *
 * @param request Request: entry, size of the key, public key in the data.
 *
 * @return Status, see crypto_module_import_trusted_key().
 */
static psa_status_t crypto_module_run_import_trusted_key(struct crypto_module_request *request)
{
	struct crypto_key_record *record = &crypto_module_trusted_key;
	psa_status_t status;
	size_t length;

	status = crypto_module_read_trusted_key(request->slot);
	if ((status == PSA_SUCCESS) || (status == PSA_ERROR_DATA_CORRUPT)) {
		return PSA_ERROR_ALREADY_EXISTS;
	}
	if (status != PSA_ERROR_INVALID_HANDLE) {
		return status;
	}

	record->slot = request->slot;
	record->type = CRYPTO_MODULE_TRUSTED_KEY_TYPE;
	record->bits = request->bits;
	record->public_key_length = request->length;
	memcpy(record->public_key, request->data, request->length);
	length = crypto_key_record_encode(record, crypto_module_trusted_key_buffer);

	status = crypto_status_from_error(crypto_module_device_result(stsafe_a120_update_zone(
		crypto_module_device, CRYPTO_MODULE_TRUSTED_KEY_ZONE,
		crypto_module_trusted_key_offset(request->slot), crypto_module_trusted_key_buffer,
		length, STSAFE_A120_PROTECTION_HOST_MAC)));
	if (status == PSA_SUCCESS) {
		LOG_INF("Trusted public key %u of %zu bits imported", request->slot, request->bits);
	}

	return status;
}

/**
 * @brief Read the trusted public key of the entry of the request into its data.
 *
 * @param request Request: entry. Output: size of the key, public key and its length.
 *
 * @return Status, see crypto_module_get_trusted_key().
 */
static psa_status_t crypto_module_run_get_trusted_key(struct crypto_module_request *request)
{
	psa_status_t status;

	status = crypto_module_read_trusted_key(request->slot);
	if (status == PSA_SUCCESS) {
		request->bits = crypto_module_trusted_key.bits;
		memcpy(request->data, crypto_module_trusted_key.public_key,
		       crypto_module_trusted_key.public_key_length);
		request->length = crypto_module_trusted_key.public_key_length;
	}

	return status;
}

/**
 * @brief Erase the record of the trusted public key of the entry of the request.
 *
 * @param request Request: entry.
 *
 * @return Status, see crypto_module_destroy_trusted_key().
 */
static psa_status_t crypto_module_run_destroy_trusted_key(struct crypto_module_request *request)
{
	const uint8_t erased = 0x00;
	psa_status_t status;

	status = crypto_module_read_trusted_key(request->slot);
	if ((status != PSA_SUCCESS) && (status != PSA_ERROR_DATA_CORRUPT)) {
		return status;
	}

	status = crypto_status_from_error(crypto_module_device_result(
		stsafe_a120_update_zone(crypto_module_device, CRYPTO_MODULE_TRUSTED_KEY_ZONE,
					crypto_module_trusted_key_offset(request->slot), &erased,
					sizeof(erased), STSAFE_A120_PROTECTION_HOST_MAC)));
	if (status == PSA_SUCCESS) {
		LOG_INF("Trusted public key %u destroyed", request->slot);
	}

	return status;
}

/**
 * @brief Read or write a data zone of the interface, with the host session.
 *
 * @param request Request: data zone, offset, data and its length.
 * @param update True to write the data, false to read into it.
 *
 * @return Status, see tessera_crypto_read_data_zone() and tessera_crypto_update_data_zone().
 */
static psa_status_t crypto_module_run_data_zone(struct crypto_module_request *request, bool update)
{
	const uint8_t zone = crypto_module_data_zones[request->slot].zone;

	return crypto_status_from_error(crypto_module_device_result(
		update ? stsafe_a120_update_zone(crypto_module_device, zone,
						 (uint16_t)request->offset, request->data,
						 request->length, STSAFE_A120_PROTECTION_HOST_MAC)
		       : stsafe_a120_read_zone(crypto_module_device, zone,
					       (uint16_t)request->offset, request->data,
					       request->length, STSAFE_A120_PROTECTION_HOST_MAC)));
}

/**
 * @brief Execute an operation of the trusted public keys or of the data zones, the secure element
 * powered.
 *
 * Module queue only.
 *
 * @param request Request.
 *
 * @return Status of the operation.
 */
psa_status_t crypto_module_execute_storage(struct crypto_module_request *request)
{
	switch (request->operation) {
	case CRYPTO_MODULE_OPERATION_IMPORT_TRUSTED_KEY:
		return crypto_module_run_import_trusted_key(request);
	case CRYPTO_MODULE_OPERATION_GET_TRUSTED_KEY:
		return crypto_module_run_get_trusted_key(request);
	case CRYPTO_MODULE_OPERATION_DESTROY_TRUSTED_KEY:
		return crypto_module_run_destroy_trusted_key(request);
	case CRYPTO_MODULE_OPERATION_READ_DATA_ZONE:
		return crypto_module_run_data_zone(request, false);
	case CRYPTO_MODULE_OPERATION_UPDATE_DATA_ZONE:
		return crypto_module_run_data_zone(request, true);
	default:
		return PSA_ERROR_INVALID_ARGUMENT;
	}
}

/**
 * @brief Write a trusted public key in a free entry.
 *
 * @param entry Number of the entry, 0 to TESSERA_CRYPTO_TRUSTED_KEY_LAST.
 * @param bits Size of the NIST key: 256, 384 or 521.
 * @param public_key Uncompressed point.
 * @param length Length of the public key: that of the size.
 *
 * @retval PSA_SUCCESS              Written.
 * @retval PSA_ERROR_ALREADY_EXISTS The entry holds a key, consistent or not.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_import_trusted_key(uint8_t entry, size_t bits, const uint8_t *public_key,
					      size_t length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((entry >= CRYPTO_MODULE_TRUSTED_KEY_COUNT) ||
	    (crypto_key_record_public_key_length(bits) != length)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = entry;
	crypto_module_request.bits = bits;
	memcpy(crypto_module_request.data, public_key, length);
	crypto_module_request.length = length;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_IMPORT_TRUSTED_KEY, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	return crypto_module_finish();
}

/**
 * @brief Read a trusted public key.
 *
 * @param entry Number of the entry.
 * @param[out] bits Size of the key.
 * @param[out] public_key Uncompressed point.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @retval PSA_SUCCESS                Read.
 * @retval PSA_ERROR_INVALID_HANDLE   The entry holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT     The record of the entry is not consistent.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The buffer is too small.
 * @retval other                      Status common to every function.
 */
psa_status_t crypto_module_get_trusted_key(uint8_t entry, size_t *bits, uint8_t *public_key,
					   size_t size, size_t *length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if (entry >= CRYPTO_MODULE_TRUSTED_KEY_COUNT) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = entry;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_GET_TRUSTED_KEY, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if ((psa_status_t)crypto_module_request.request.result == PSA_SUCCESS) {
		if (crypto_module_request.length > size) {
			crypto_module_request.request.result = PSA_ERROR_BUFFER_TOO_SMALL;
		} else {
			*bits = crypto_module_request.bits;
			memcpy(public_key, crypto_module_request.data,
			       crypto_module_request.length);
			*length = crypto_module_request.length;
		}
	}

	return crypto_module_finish();
}

/**
 * @brief Erase a trusted public key.
 *
 * @param entry Number of the entry.
 *
 * @retval PSA_SUCCESS              Erased.
 * @retval PSA_ERROR_INVALID_HANDLE The entry holds no key.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_destroy_trusted_key(uint8_t entry)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if (entry >= CRYPTO_MODULE_TRUSTED_KEY_COUNT) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = entry;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_DESTROY_TRUSTED_KEY, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	return crypto_module_finish();
}

/**
 * @brief Check an access to a data zone of the interface.
 *
 * @param zone Data zone.
 * @param offset Offset of the first byte.
 * @param length Number of bytes.
 *
 * @retval true  1 to TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX bytes inside an existing zone.
 * @retval false Otherwise.
 */
static bool crypto_module_data_zone_access_is_valid(uint8_t zone, size_t offset, size_t length)
{
	return (zone < ARRAY_SIZE(crypto_module_data_zones)) && (length != 0U) &&
	       (length <= TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX) &&
	       (offset <= crypto_module_data_zones[zone].size) &&
	       (length <= (crypto_module_data_zones[zone].size - offset));
}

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
					   size_t length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((buffer == NULL) || !crypto_module_data_zone_access_is_valid(zone, offset, length)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = zone;
	crypto_module_request.offset = offset;
	crypto_module_request.length = length;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_READ_DATA_ZONE, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if ((psa_status_t)crypto_module_request.request.result == PSA_SUCCESS) {
		memcpy(buffer, crypto_module_request.data, length);
	}

	return crypto_module_finish();
}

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
					     size_t length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((data == NULL) || !crypto_module_data_zone_access_is_valid(zone, offset, length)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = zone;
	crypto_module_request.offset = offset;
	memcpy(crypto_module_request.data, data, length);
	crypto_module_request.length = length;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_UPDATE_DATA_ZONE, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	return crypto_module_finish();
}
