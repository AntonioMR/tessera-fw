/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: erase of the user data, its marker and the zones of the keys.
 *
 * See crypto_module_internal.h and <tessera/user_data_erase.h>.
 *
 * The marker takes the last bytes of zone 11, after data zone 1 of the interface, which ends before
 * them. It is written in one command, so that it is there or not: any other content is no marker.
 *
 * The destruction of a key erases the first byte of its record, which is enough to make the key
 * unknown to the service, but leaves its public key and its certificate in the zone. The erase of
 * the user data writes zeros over the whole zone.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>

#include "crypto_module_internal.h"
#include "crypto_status.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(crypto, CONFIG_TESSERA_CRYPTO_LOG_LEVEL);

/** Zone of the marker: that of data zone 1 of the interface. */
#define CRYPTO_MODULE_ERASE_MARKER_ZONE 11U

/** Offset of the marker in its zone: the end of data zone 1 of the interface. */
#define CRYPTO_MODULE_ERASE_MARKER_OFFSET TESSERA_CRYPTO_DATA_ZONE_1_SIZE

/** Size of the marker. */
#define CRYPTO_MODULE_ERASE_MARKER_SIZE 16U

/** Size of zone 11 (SPL05 profile). */
#define CRYPTO_MODULE_ERASE_MARKER_ZONE_SIZE 2944U

/** Bytes of zeros written by one call of the driver: half a zone of a private key slot. */
#define CRYPTO_MODULE_ERASE_CHUNK_SIZE 500U

BUILD_ASSERT((CRYPTO_MODULE_ERASE_MARKER_OFFSET + CRYPTO_MODULE_ERASE_MARKER_SIZE) ==
		     CRYPTO_MODULE_ERASE_MARKER_ZONE_SIZE,
	     "the marker takes the end of its zone, after the data zone of the interface");
BUILD_ASSERT(CRYPTO_MODULE_ERASE_MARKER_SIZE <= CRYPTO_MODULE_ERASE_CHUNK_SIZE,
	     "one write of zeros removes the marker");

/** Content of the marker: a fixed text, which no other content of the zone matches by chance. */
static const uint8_t crypto_module_erase_marker[CRYPTO_MODULE_ERASE_MARKER_SIZE] = {
	'U', 'S', 'E', 'R', ' ', 'D', 'A', 'T', 'A', ' ', 'E', 'R', 'A', 'S', 'E', '1'};

/** Zeros written over the zones. */
static const uint8_t crypto_module_erase_zeros[CRYPTO_MODULE_ERASE_CHUNK_SIZE];

/**
 * @brief Read whether the marker of an erase in progress is in the secure element, powered.
 *
 * Leaves the health of the service as it is: the start-up goes on without an answer. Module queue
 * only.
 *
 * @param[out] marked The marker is there.
 *
 * @retval 0  Read.
 * @retval <0 Error of the driver: marked is false.
 */
int crypto_module_erase_read_marker(bool *marked)
{
	uint8_t content[CRYPTO_MODULE_ERASE_MARKER_SIZE] = {0};
	const int result =
		stsafe_a120_read_zone(crypto_module_device, CRYPTO_MODULE_ERASE_MARKER_ZONE,
				      CRYPTO_MODULE_ERASE_MARKER_OFFSET, content, sizeof(content),
				      STSAFE_A120_PROTECTION_HOST_MAC);

	*marked = (result == 0) &&
		  (memcmp(content, crypto_module_erase_marker, sizeof(content)) == 0);

	return result;
}

/**
 * @brief Write the marker of an erase in progress, or zeros in its place, the secure element
 * powered.
 *
 * Module queue only.
 *
 * @param marked True to write the marker, false to remove it.
 *
 * @retval PSA_SUCCESS Written.
 * @return Otherwise the status of the write.
 */
psa_status_t crypto_module_erase_write_marker(bool marked)
{
	return crypto_status_from_error(crypto_module_device_result(stsafe_a120_update_zone(
		crypto_module_device, CRYPTO_MODULE_ERASE_MARKER_ZONE,
		CRYPTO_MODULE_ERASE_MARKER_OFFSET,
		marked ? crypto_module_erase_marker : crypto_module_erase_zeros,
		CRYPTO_MODULE_ERASE_MARKER_SIZE, STSAFE_A120_PROTECTION_HOST_MAC)));
}

/**
 * @brief Write zeros over a whole zone, the secure element powered.
 *
 * Module queue only.
 *
 * @param zone Zone of the secure element.
 * @param size Size of the zone.
 *
 * @retval PSA_SUCCESS Erased.
 * @return Otherwise the status of the write that failed: the rest of the zone stays.
 */
psa_status_t crypto_module_erase_zone(uint8_t zone, size_t size)
{
	int result = 0;

	for (size_t offset = 0U; (result == 0) && (offset < size);
	     offset += CRYPTO_MODULE_ERASE_CHUNK_SIZE) {
		result = crypto_module_device_result(stsafe_a120_update_zone(
			crypto_module_device, zone, (uint16_t)offset, crypto_module_erase_zeros,
			MIN(CRYPTO_MODULE_ERASE_CHUNK_SIZE, size - offset),
			STSAFE_A120_PROTECTION_HOST_MAC));
	}

	if (result < 0) {
		LOG_ERR("Zone %u not erased (%d)", zone, result);
	}

	return crypto_status_from_error(result);
}
