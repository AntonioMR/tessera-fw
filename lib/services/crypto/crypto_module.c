/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: module, requests, power, state, and the operations of the secure element.
 *
 * See <tessera/crypto.h>, <tessera/crypto_interface.h> and crypto_module.h.
 *
 * The service owns the STSAFE-A120: its operations run on the module queue, one at a time, as
 * requests of the module runtime. The service holds a power reference on the device from the
 * start of an operation, and releases it after CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS without
 * an operation, so that close operations share one power-up. In the Error state and in the
 * transient application states it switches the device off and refuses new operations.
 *
 * Self-test of an image in test mode: in Init, when the application reports an image in test mode,
 * the service powers the secure element and sends it an Echo, once. The result is its health,
 * reported with self_test_done: the application reverts the image if the secure element does not
 * answer.
 *
 * Erase of the user data (<tessera/user_data_erase.h>). Once per start-up, when the application
 * reports a confirmed image, the service looks for the marker of an erase that did not end. It
 * does not change its health: without an answer the start-up goes on, and the first operation
 * finds the fault. In the first step of an erase the service writes the marker, then erases the
 * zones of private key slots 1 to 4 and of the trusted public keys (crypto_module_erase.c), before
 * the services that use those slots destroy their keys; in the last step it removes the marker.
 * Each zone is a work item of its own.
 *
 * Keys of the private key slots. The record in the zone of a slot (crypto_key_record.h) makes its
 * key exist: generation writes it after the key pair, destruction erases its version byte. The
 * zones are read and written with the C-MAC and R-MAC of the host session. The service keeps what
 * it has learnt of each slot (a key or none, and its curve) until it stops, so that a signature
 * costs one command; the device key of slot 0, which has no record, is found in the private key
 * table of the device. The certificate of a key of slots 1 to 4, imported by the host, follows the
 * record in the zone of the slot, at CRYPTO_KEY_RECORD_CERTIFICATE_OFFSET; that of the device key
 * is the device certificate of zone 0. Destruction erases the first byte of the certificate, then
 * the record.
 *
 * The operations of the symmetric key slots are in crypto_module_symmetric.c, those of the trusted
 * public keys and of the data zones in crypto_module_storage.c.
 *
 * Configuration of the secure element, once, after its pairing: the plaintext method allowed in
 * every symmetric key slot, and the access condition of Update of the zones that the service writes
 * (the zones of private key slots 1 to 4, and zones 9 to 11) restricted to the host session. Both
 * changes are final.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>
#include <tessera/module_runtime.h>
#include <tessera/user_data_erase.h>

#include "crypto_key_record.h"
#include "crypto_module.h"
#include "crypto_module_internal.h"
#include "crypto_status.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(crypto, CONFIG_TESSERA_CRYPTO_LOG_LEVEL);

/** Start order of the crypto module: a domain service, before Token, which calls it. */
#define CRYPTO_MODULE_ORDER 210

/** Notification priority of the module listener on each channel. */
#define CRYPTO_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define CRYPTO_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Number of private key slots that the service knows: 0 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST. */
#define CRYPTO_MODULE_KEY_COUNT (TESSERA_CRYPTO_PRIVATE_SLOT_LAST + 1U)

/** Largest digest: SHA-512. */
#define CRYPTO_MODULE_DIGEST_SIZE_MAX 64U

/** Longest start of a DER certificate: the SEQUENCE tag, then its length on up to three bytes. */
#define CRYPTO_MODULE_CERTIFICATE_HEADER_SIZE 4U

/** DER tag of a SEQUENCE: the first byte of a certificate. */
#define CRYPTO_MODULE_DER_SEQUENCE 0x30U

/** Flag of the first byte of a DER length in long form. */
#define CRYPTO_MODULE_DER_LENGTH_LONG_FORM 0x80U
/** First byte of a DER length in long form, the length on one byte. */
#define CRYPTO_MODULE_DER_LENGTH_ONE_BYTE  0x81U
/** First byte of a DER length in long form, the length on two bytes. */
#define CRYPTO_MODULE_DER_LENGTH_TWO_BYTES 0x82U

/** Size of the message of the Echo of the self-test. */
#define CRYPTO_MODULE_SELF_TEST_MESSAGE_SIZE 4U

/** Size of the data zones of private key slots 1 to 4 (SPL05 profile). */
#define CRYPTO_MODULE_KEY_ZONE_SIZE 1000U

BUILD_ASSERT(TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX ==
		     (CRYPTO_MODULE_KEY_ZONE_SIZE - CRYPTO_KEY_RECORD_CERTIFICATE_OFFSET),
	     "the certificate of a key fills its zone after the record");

/**
 * Longest wait for the configuration of the secure element: a few commands for each of its 16
 * symmetric key slots and 7 zones, longer than one operation.
 */
#define CRYPTO_MODULE_CONFIGURATION_TIMEOUT_MS 10000

/**
 * Job time limit of the configuration of the secure element: it runs as one work item, up to the
 * wait of its caller, with a margin.
 */
#define CRYPTO_MODULE_CONFIGURATION_JOB_TIME_LIMIT_MS                                              \
	(CRYPTO_MODULE_CONFIGURATION_TIMEOUT_MS + 2000)

/** Zones whose access condition of Update the configuration restricts to the host session: those
 * of private key slots 1 to 4, and zones 9 to 11.
 */
static const uint8_t crypto_module_restricted_zones[] = {1U, 2U, 3U, 4U, 9U, 10U, 11U};

/**
 * Work items of the first step of an erase: the marker, the zones of private key slots 1 to 4, and
 * the zone of the trusted public keys.
 */
enum crypto_module_erase_job {
	/** Write the marker. */
	CRYPTO_MODULE_ERASE_JOB_MARKER = 0,
	/** Erase the zone of private key slot 1, then those of the next slots. */
	CRYPTO_MODULE_ERASE_JOB_FIRST_SLOT = 1,
	/** Erase the zone of the trusted public keys, after the last private key slot. */
	CRYPTO_MODULE_ERASE_JOB_TRUSTED_KEYS = TESSERA_CRYPTO_PRIVATE_SLOT_LAST + 1,
	/**
	 * Remove the marker: the only work item of the last step. In the first step it follows a
	 * marker whose write failed.
	 */
	CRYPTO_MODULE_ERASE_JOB_REMOVE_MARKER,
};

/** What the service knows of a private key slot. */
enum crypto_module_key_state {
	/** Not learnt yet. */
	CRYPTO_MODULE_KEY_UNKNOWN,
	/** No key. */
	CRYPTO_MODULE_KEY_ABSENT,
	/** A key, of known curve. */
	CRYPTO_MODULE_KEY_PRESENT,
	/** A record that is not consistent. */
	CRYPTO_MODULE_KEY_CORRUPT,
};

/** A private key slot, as the service knows it. */
struct crypto_module_key {
	/** What the service knows. */
	enum crypto_module_key_state state;
	/** Curve of the key, when present. */
	enum stsafe_a120_curve curve;
};

/** Effect of an operation on the health of the service. */
enum crypto_module_health {
	/** No call of the driver succeeded or failed: the health stays as it is. */
	CRYPTO_MODULE_HEALTH_UNCHANGED,
	/** The secure element answered a call. */
	CRYPTO_MODULE_HEALTH_ANSWERED,
	/** A call of the driver failed with a fault. */
	CRYPTO_MODULE_HEALTH_FAULT,
};

static int crypto_module_init(void);

/** The crypto service module: not essential. */
MODULE_RUNTIME_DEFINE(crypto, CRYPTO_MODULE_ORDER, CONFIG_TESSERA_CRYPTO_QUEUE_PRIORITY,
		      CONFIG_TESSERA_CRYPTO_QUEUE_STACK_SIZE, false, crypto_module_init,
		      CONFIG_TESSERA_CRYPTO_JOB_TIME_LIMIT_MS);

/** The secure element. */
const struct device *const crypto_module_device = DEVICE_DT_GET_ONE(st_stsafe_a120);

/** The request of the module queue: one at a time. */
struct crypto_module_request crypto_module_request;

/** Switches the secure element off after the idle time. */
static struct module_runtime_delayable_work crypto_module_power_off_work;

/** The service holds a power reference on the secure element. Module queue only. */
static bool crypto_module_powered;

/**
 * The application is in the Error state or a transient state: no new operation. Module queue
 * only.
 */
static bool crypto_module_stopped;

/** The marker of an erase is still to be looked for in this start-up. Module queue only. */
static bool crypto_module_erase_check_pending;

/** The application is in Init. Module queue only. */
static bool crypto_module_in_init;

/** Runs the work items of a step of the erase, one after another. */
static struct module_runtime_work crypto_module_erase_work;

/** Work item of the erase to run next. Module queue only. */
static enum crypto_module_erase_job crypto_module_erase_job;

/** A work item of the step in progress failed. Module queue only. */
static bool crypto_module_erase_failed;

/** Private key slots 0 to 4, as the service knows them. Module queue only. */
static struct crypto_module_key crypto_module_keys[CRYPTO_MODULE_KEY_COUNT];

/** Effect of the operation in progress on the health. Module queue only. */
static enum crypto_module_health crypto_module_operation_health;

/** Key record of the operation in progress. Module queue only. */
static struct crypto_key_record crypto_module_record;
/** Encoded key record of the operation in progress. Module queue only. */
static uint8_t crypto_module_record_buffer[CRYPTO_KEY_RECORD_SIZE_MAX];

/** State published on crypto_state_channel. Changed on the module queue only. */
static struct crypto_state_message crypto_module_state = {
	.activity = CRYPTO_ACTIVITY_IDLE,
	.healthy = true,
	.quiesced = false,
	.self_test_done = false,
	.erase_marker_checked = false,
	.erase_marked = false,
	.erase_step = USER_DATA_ERASE_STEP_NONE,
	.erase_result = USER_DATA_ERASE_RESULT_NONE,
};

/** Message of the Echo of the self-test: any bytes, which the secure element returns unchanged. */
static const uint8_t crypto_module_self_test_message[CRYPTO_MODULE_SELF_TEST_MESSAGE_SIZE] = {
	0x54, 0x45, 0x53, 0x54};

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 */
static void crypto_module_set_state(const struct crypto_state_message *state)
{
	int result;

	if ((state->activity == crypto_module_state.activity) &&
	    (state->healthy == crypto_module_state.healthy) &&
	    (state->quiesced == crypto_module_state.quiesced) &&
	    (state->self_test_done == crypto_module_state.self_test_done) &&
	    (state->erase_marker_checked == crypto_module_state.erase_marker_checked) &&
	    (state->erase_marked == crypto_module_state.erase_marked) &&
	    (state->erase_step == crypto_module_state.erase_step) &&
	    (state->erase_result == crypto_module_state.erase_result)) {
		return;
	}

	crypto_module_state = *state;

	result = zbus_chan_pub(&crypto_state_channel, &crypto_module_state,
			       CRYPTO_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the state (%d)", result);
	}
}

/**
 * @brief Tell whether the result of a call of the driver shows a fault of the secure element.
 *
 * @param result Result of the call.
 *
 * @retval true  No answer, not an STSAFE-A120, or a power or bus error.
 * @retval false Success, or an answer of the secure element: a refusal, a missing key or slot,
 *               an invalid argument, a buffer too small, or a corrupted response (the next one
 *               may be right).
 */
static bool crypto_module_is_fault(int result)
{
	switch (result) {
	case 0:
	case -EACCES:
	case -ENOENT:
	case -ENOTCONN:
	case -EALREADY:
	case -EINVAL:
	case -ENOTSUP:
	case -ENOBUFS:
	case -EBADMSG:
		return false;
	default:
		return true;
	}
}

/**
 * @brief Note the result of a call of the driver for the health of the service, and pass it on.
 *
 * A fault in any call of an operation makes the service unhealthy; otherwise a success makes it
 * healthy again. Module queue only.
 *
 * @param result Result of the call.
 *
 * @return The result.
 */
int crypto_module_device_result(int result)
{
	if (crypto_module_is_fault(result)) {
		LOG_ERR("Secure element fault (%d)", result);
		crypto_module_operation_health = CRYPTO_MODULE_HEALTH_FAULT;
	} else if ((result == 0) &&
		   (crypto_module_operation_health == CRYPTO_MODULE_HEALTH_UNCHANGED)) {
		crypto_module_operation_health = CRYPTO_MODULE_HEALTH_ANSWERED;
	} else {
		/* An answer of the secure element that is not a success: no change. */
	}

	return result;
}

/**
 * @brief Curve of a NIST key pair.
 *
 * @param bits Size of the key pair in bits.
 *
 * @return Curve, STSAFE_A120_CURVE_OTHER for a size other than 256, 384 or 521 bits.
 */
static enum stsafe_a120_curve crypto_module_curve(size_t bits)
{
	switch (bits) {
	case 256U:
		return STSAFE_A120_CURVE_NIST_P256;
	case 384U:
		return STSAFE_A120_CURVE_NIST_P384;
	case 521U:
		return STSAFE_A120_CURVE_NIST_P521;
	default:
		return STSAFE_A120_CURVE_OTHER;
	}
}

/**
 * @brief Size of a NIST key pair of a curve.
 *
 * @param curve Curve.
 *
 * @return Size in bits, 0 for another curve.
 */
static size_t crypto_module_bits(enum stsafe_a120_curve curve)
{
	switch (curve) {
	case STSAFE_A120_CURVE_NIST_P256:
		return 256U;
	case STSAFE_A120_CURVE_NIST_P384:
		return 384U;
	case STSAFE_A120_CURVE_NIST_P521:
		return 521U;
	default:
		return 0;
	}
}

/**
 * @brief Read the record of a slot from its zone, and learn the slot from it.
 *
 * @param slot Slot number, 1 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 *
 * @retval PSA_SUCCESS              A consistent record, in crypto_module_record.
 * @retval PSA_ERROR_INVALID_HANDLE No record: the slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT   A record that is not consistent.
 * @return Otherwise the status of the read.
 */
static psa_status_t crypto_module_read_record(uint8_t slot)
{
	struct crypto_module_key *key = &crypto_module_keys[slot];
	int result;

	result = crypto_module_device_result(stsafe_a120_read_zone(
		crypto_module_device, slot, 0, crypto_module_record_buffer,
		sizeof(crypto_module_record_buffer), STSAFE_A120_PROTECTION_HOST_MAC));
	if (result < 0) {
		return crypto_status_from_error(result);
	}

	switch (crypto_key_record_parse(
		crypto_module_record_buffer, sizeof(crypto_module_record_buffer), slot,
		PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), &crypto_module_record)) {
	case 0:
		key->state = CRYPTO_MODULE_KEY_PRESENT;
		key->curve = crypto_module_curve(crypto_module_record.bits);
		return PSA_SUCCESS;
	case -ENOENT:
		key->state = CRYPTO_MODULE_KEY_ABSENT;
		return PSA_ERROR_INVALID_HANDLE;
	default:
		LOG_ERR("Record of private key slot %u not consistent", slot);
		key->state = CRYPTO_MODULE_KEY_CORRUPT;
		return PSA_ERROR_DATA_CORRUPT;
	}
}

/**
 * @brief Learn the device key of slot 0 from the private key table of the device.
 *
 * @return PSA_SUCCESS, or the status of the read of the table.
 */
static psa_status_t crypto_module_read_device_key(void)
{
	struct stsafe_a120_private_key_slot slots[STSAFE_A120_PRIVATE_KEY_SLOT_COUNT];
	struct crypto_module_key *key = &crypto_module_keys[STSAFE_A120_DEVICE_KEY_SLOT];
	size_t count = 0;
	int result;

	result = crypto_module_device_result(stsafe_a120_read_private_key_table(
		crypto_module_device, slots, ARRAY_SIZE(slots), &count));
	if (result < 0) {
		return crypto_status_from_error(result);
	}

	key->state = CRYPTO_MODULE_KEY_ABSENT;
	for (size_t index = 0; index < count; index++) {
		if ((slots[index].slot == STSAFE_A120_DEVICE_KEY_SLOT) && slots[index].present &&
		    (slots[index].curve != STSAFE_A120_CURVE_OTHER)) {
			key->state = CRYPTO_MODULE_KEY_PRESENT;
			key->curve = slots[index].curve;
		}
	}

	return PSA_SUCCESS;
}

/**
 * @brief Find the key of a slot: from what the service knows, else from the device.
 *
 * @param slot Slot number, 0 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 *
 * @retval PSA_SUCCESS              The slot holds a key: its curve is in crypto_module_keys.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT   The record of the slot is not consistent.
 * @return Otherwise the status of the reading.
 */
static psa_status_t crypto_module_find_key(uint8_t slot)
{
	const struct crypto_module_key *key = &crypto_module_keys[slot];
	psa_status_t status;

	if (key->state == CRYPTO_MODULE_KEY_UNKNOWN) {
		status = (slot == STSAFE_A120_DEVICE_KEY_SLOT) ? crypto_module_read_device_key()
							       : crypto_module_read_record(slot);
		if ((status != PSA_SUCCESS) && (key->state == CRYPTO_MODULE_KEY_UNKNOWN)) {
			return status;
		}
	}

	switch (key->state) {
	case CRYPTO_MODULE_KEY_PRESENT:
		return PSA_SUCCESS;
	case CRYPTO_MODULE_KEY_CORRUPT:
		return PSA_ERROR_DATA_CORRUPT;
	default:
		return PSA_ERROR_INVALID_HANDLE;
	}
}

/**
 * @brief Generate a key pair in a free slot, then write its record.
 *
 * @param request Request: slot and size of the key pair.
 *
 * @return Status, see crypto_module_generate_key().
 */
static psa_status_t crypto_module_run_generate_key(struct crypto_module_request *request)
{
	struct crypto_module_key *key = &crypto_module_keys[request->slot];
	struct crypto_key_record *record = &crypto_module_record;
	const enum stsafe_a120_curve curve = crypto_module_curve(request->bits);
	size_t record_length;
	psa_status_t status;
	int result;

	status = crypto_module_find_key(request->slot);
	if ((status == PSA_SUCCESS) || (status == PSA_ERROR_DATA_CORRUPT)) {
		return PSA_ERROR_ALREADY_EXISTS;
	}
	if (status != PSA_ERROR_INVALID_HANDLE) {
		return status;
	}

	record->slot = request->slot;
	record->type = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1);
	record->bits = request->bits;
	result = crypto_module_device_result(stsafe_a120_generate_key_pair(
		crypto_module_device, request->slot, curve, record->public_key,
		sizeof(record->public_key), &record->public_key_length));
	if (result < 0) {
		return crypto_status_from_error(result);
	}

	record_length = crypto_key_record_encode(record, crypto_module_record_buffer);
	result = crypto_module_device_result(stsafe_a120_update_zone(
		crypto_module_device, request->slot, 0, crypto_module_record_buffer, record_length,
		STSAFE_A120_PROTECTION_HOST_MAC));
	if (result < 0) {
		/* The response may be lost after the write: read the record again next time. */
		LOG_WRN("Key of private key slot %u not recorded (%d)", request->slot, result);
		key->state = CRYPTO_MODULE_KEY_UNKNOWN;
		return crypto_status_from_error(result);
	}

	key->state = CRYPTO_MODULE_KEY_PRESENT;
	key->curve = curve;
	LOG_INF("Key pair of %zu bits generated in private key slot %u", request->bits,
		request->slot);

	return PSA_SUCCESS;
}

/**
 * @brief Read the public key of a slot from its record, into the data of the request.
 *
 * @param request Request: slot. Output: public key and its length.
 *
 * @return Status, see crypto_module_export_public_key().
 */
static psa_status_t crypto_module_run_export_public_key(struct crypto_module_request *request)
{
	psa_status_t status;

	status = crypto_module_read_record(request->slot);
	if (status == PSA_SUCCESS) {
		memcpy(request->data, crypto_module_record.public_key,
		       crypto_module_record.public_key_length);
		request->length = crypto_module_record.public_key_length;
	}

	return status;
}

/**
 * @brief Sign the digest of the request with the key of a slot.
 *
 * @param request Request: slot, digest, size of the buffer of the caller. Output: signature and
 *                its length.
 *
 * @return Status, see crypto_module_sign_digest().
 */
static psa_status_t crypto_module_run_sign_digest(struct crypto_module_request *request)
{
	struct crypto_module_key *key = &crypto_module_keys[request->slot];
	uint8_t signature[STSAFE_A120_SIGNATURE_SIZE_MAX];
	size_t signature_length = 0;
	psa_status_t status;
	int result;

	status = crypto_module_find_key(request->slot);
	if (status != PSA_SUCCESS) {
		return status;
	}
	if (request->size < (2U * PSA_BITS_TO_BYTES(crypto_module_bits(key->curve)))) {
		return PSA_ERROR_BUFFER_TOO_SMALL;
	}

	/* Separate buffers: the R-MAC of a protected command covers the digest after the
	 * response.
	 */
	result = crypto_module_device_result(stsafe_a120_sign_digest(
		crypto_module_device, request->slot, key->curve, request->data, request->length,
		signature, sizeof(signature), &signature_length));
	if (result == -ENOENT) {
		LOG_ERR("Private key slot %u has a record but no key pair", request->slot);
		key->state = CRYPTO_MODULE_KEY_UNKNOWN;
		return PSA_ERROR_DATA_CORRUPT;
	}
	if (result < 0) {
		return crypto_status_from_error(result);
	}

	memcpy(request->data, signature, signature_length);
	request->length = signature_length;

	return PSA_SUCCESS;
}

/**
 * @brief Erase the certificate, then the record, of a slot.
 *
 * The certificate goes first: a certificate never outlives the record of its key, so it is never
 * taken for that of the next key of the slot.
 *
 * @param request Request: slot.
 *
 * @return Status, see crypto_module_destroy_key().
 */
static psa_status_t crypto_module_run_destroy_key(struct crypto_module_request *request)
{
	struct crypto_module_key *key = &crypto_module_keys[request->slot];
	const uint8_t erased = 0x00;
	psa_status_t status;
	int result;

	status = crypto_module_find_key(request->slot);
	if ((status != PSA_SUCCESS) && (status != PSA_ERROR_DATA_CORRUPT)) {
		return status;
	}

	result = crypto_module_device_result(stsafe_a120_update_zone(
		crypto_module_device, request->slot, CRYPTO_KEY_RECORD_CERTIFICATE_OFFSET, &erased,
		sizeof(erased), STSAFE_A120_PROTECTION_HOST_MAC));
	if (result == 0) {
		result = crypto_module_device_result(
			stsafe_a120_update_zone(crypto_module_device, request->slot, 0, &erased,
						sizeof(erased), STSAFE_A120_PROTECTION_HOST_MAC));
	}
	if (result < 0) {
		key->state = CRYPTO_MODULE_KEY_UNKNOWN;
		return crypto_status_from_error(result);
	}

	key->state = CRYPTO_MODULE_KEY_ABSENT;
	LOG_INF("Key of private key slot %u destroyed", request->slot);

	return PSA_SUCCESS;
}

/**
 * @brief Length of a DER certificate, from its start: a SEQUENCE whose length takes one byte (up
 * to 127), or follows on one or two bytes.
 *
 * @param header First CRYPTO_MODULE_CERTIFICATE_HEADER_SIZE bytes.
 *
 * @return Length of the certificate, header included, or 0 if the bytes do not start one.
 */
static size_t crypto_module_certificate_length(const uint8_t *header)
{
	if (header[0] != CRYPTO_MODULE_DER_SEQUENCE) {
		return 0;
	}

	switch (header[1]) {
	case CRYPTO_MODULE_DER_LENGTH_ONE_BYTE:
		return 3U + header[2];
	case CRYPTO_MODULE_DER_LENGTH_TWO_BYTES:
		return 4U + sys_get_be16(&header[2]);
	default:
		return (header[1] < CRYPTO_MODULE_DER_LENGTH_LONG_FORM) ? (2U + header[1]) : 0U;
	}
}

/**
 * @brief Read the certificate of a key into the data of the request: its DER header gives its
 * length. The device certificate is read from zone 0 without the host session; the certificate of
 * a key of slots 1 to 4, after its record, with the host session.
 *
 * @param request Request: slot. Output: certificate and its length.
 *
 * @return Status, see tessera_crypto_read_certificate().
 */
static psa_status_t crypto_module_run_read_certificate(struct crypto_module_request *request)
{
	const bool device = (request->slot == STSAFE_A120_DEVICE_KEY_SLOT);
	const uint16_t offset = device ? 0U : CRYPTO_KEY_RECORD_CERTIFICATE_OFFSET;
	const enum stsafe_a120_protection protection =
		device ? STSAFE_A120_PROTECTION_NONE : STSAFE_A120_PROTECTION_HOST_MAC;
	const size_t room = device ? TESSERA_CRYPTO_DEVICE_CERTIFICATE_SIZE_MAX
				   : TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX;
	psa_status_t status;
	size_t length;
	int result;

	if (!device) {
		status = crypto_module_find_key(request->slot);
		if (status != PSA_SUCCESS) {
			return status;
		}
	}

	result = crypto_module_device_result(
		stsafe_a120_read_zone(crypto_module_device, request->slot, offset, request->data,
				      CRYPTO_MODULE_CERTIFICATE_HEADER_SIZE, protection));
	if (result < 0) {
		return crypto_status_from_error(result);
	}

	length = crypto_module_certificate_length(request->data);
	if ((length <= CRYPTO_MODULE_CERTIFICATE_HEADER_SIZE) || (length > room)) {
		if (device) {
			LOG_ERR("No certificate in the certificate zone");
			return PSA_ERROR_DATA_CORRUPT;
		}
		return PSA_ERROR_DOES_NOT_EXIST;
	}

	result = crypto_module_device_result(stsafe_a120_read_zone(
		crypto_module_device, request->slot, offset + CRYPTO_MODULE_CERTIFICATE_HEADER_SIZE,
		&request->data[CRYPTO_MODULE_CERTIFICATE_HEADER_SIZE],
		length - CRYPTO_MODULE_CERTIFICATE_HEADER_SIZE, protection));
	if (result < 0) {
		return crypto_status_from_error(result);
	}

	request->length = length;

	return PSA_SUCCESS;
}

/**
 * @brief Write the certificate of the request after the record of the key of its slot.
 *
 * @param request Request: slot, certificate and its length.
 *
 * @return Status, see tessera_crypto_import_certificate().
 */
static psa_status_t crypto_module_run_import_certificate(struct crypto_module_request *request)
{
	psa_status_t status;

	status = crypto_module_find_key(request->slot);
	if (status != PSA_SUCCESS) {
		return status;
	}

	status = crypto_status_from_error(crypto_module_device_result(stsafe_a120_update_zone(
		crypto_module_device, request->slot, CRYPTO_KEY_RECORD_CERTIFICATE_OFFSET,
		request->data, request->length, STSAFE_A120_PROTECTION_HOST_MAC)));
	if (status == PSA_SUCCESS) {
		LOG_INF("Certificate of private key slot %u imported", request->slot);
	}

	return status;
}

/**
 * @brief Configure the secure element, once paired: allow the plaintext method in every symmetric
 * key slot, then restrict the access condition of Update of the zones that the service writes to
 * the host session. Each step leaves alone what is already done.
 *
 * @retval PSA_SUCCESS             Configured.
 * @retval PSA_ERROR_NOT_PERMITTED A slot or a zone that can no longer take the configuration.
 * @return Otherwise the status of the check of the pairing, or of a step.
 */
static psa_status_t crypto_module_run_configure(void)
{
	int result;

	result = crypto_module_device_result(stsafe_a120_check_pairing(crypto_module_device));
	if (result < 0) {
		LOG_ERR("Secure element not configured: not paired (%d)", result);
		return crypto_status_from_error(result);
	}

	for (uint8_t slot = 0; slot < STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT; slot++) {
		result = crypto_module_device_result(
			stsafe_a120_allow_symmetric_key_plaintext(crypto_module_device, slot));
		if (result < 0) {
			LOG_ERR("Symmetric key slot %u not configured (%d)", slot, result);
			return crypto_status_from_error(result);
		}
	}

	for (size_t index = 0; index < ARRAY_SIZE(crypto_module_restricted_zones); index++) {
		const uint8_t zone = crypto_module_restricted_zones[index];

		result = crypto_module_device_result(stsafe_a120_restrict_zone_update(
			crypto_module_device, zone, STSAFE_A120_ACCESS_HOST));
		if (result < 0) {
			LOG_ERR("Zone %u not configured (%d)", zone, result);
			/* A zone already given a stricter access condition. */
			return (result == -EINVAL) ? PSA_ERROR_NOT_PERMITTED
						   : crypto_status_from_error(result);
		}
	}

	LOG_INF("Secure element configured");

	return PSA_SUCCESS;
}

/**
 * @brief Execute the operation of a request, the secure element powered.
 *
 * @param request Request.
 *
 * @return Status of the operation.
 */
static psa_status_t crypto_module_execute(struct crypto_module_request *request)
{
	psa_status_t status;
	int result;

	switch (request->operation) {
	case CRYPTO_MODULE_OPERATION_PAIR:
		result = crypto_module_device_result(stsafe_a120_pair(crypto_module_device));
		if (result == 0) {
			LOG_INF("Secure element paired");
		}
		return crypto_status_from_error(result);
	case CRYPTO_MODULE_OPERATION_CHECK_PAIRING:
		return crypto_status_from_error(crypto_module_device_result(
			stsafe_a120_check_pairing(crypto_module_device)));
	case CRYPTO_MODULE_OPERATION_CONFIGURE:
		return crypto_module_run_configure();
	case CRYPTO_MODULE_OPERATION_GENERATE_RANDOM:
		return crypto_status_from_error(
			crypto_module_device_result(stsafe_a120_generate_random(
				crypto_module_device, request->data, request->length)));
	case CRYPTO_MODULE_OPERATION_GENERATE_KEY:
		return crypto_module_run_generate_key(request);
	case CRYPTO_MODULE_OPERATION_GET_KEY:
		status = crypto_module_find_key(request->slot);
		if (status == PSA_SUCCESS) {
			request->bits = crypto_module_bits(crypto_module_keys[request->slot].curve);
		}
		return status;
	case CRYPTO_MODULE_OPERATION_EXPORT_PUBLIC_KEY:
		return crypto_module_run_export_public_key(request);
	case CRYPTO_MODULE_OPERATION_SIGN_DIGEST:
		return crypto_module_run_sign_digest(request);
	case CRYPTO_MODULE_OPERATION_DESTROY_KEY:
		return crypto_module_run_destroy_key(request);
	case CRYPTO_MODULE_OPERATION_READ_CERTIFICATE:
		return crypto_module_run_read_certificate(request);
	case CRYPTO_MODULE_OPERATION_IMPORT_CERTIFICATE:
		return crypto_module_run_import_certificate(request);
	case CRYPTO_MODULE_OPERATION_IMPORT_TRUSTED_KEY:
	case CRYPTO_MODULE_OPERATION_GET_TRUSTED_KEY:
	case CRYPTO_MODULE_OPERATION_DESTROY_TRUSTED_KEY:
	case CRYPTO_MODULE_OPERATION_READ_DATA_ZONE:
	case CRYPTO_MODULE_OPERATION_UPDATE_DATA_ZONE:
		return crypto_module_execute_storage(request);
	default:
		return crypto_module_execute_symmetric(request);
	}
}

/**
 * @brief Take a power reference on the secure element, unless the service holds one.
 *
 * @retval 0  The secure element is powered.
 * @retval <0 Error from pm_device_runtime_get().
 */
static int crypto_module_power_on(void)
{
	int result;

	if (crypto_module_powered) {
		return 0;
	}

	result = pm_device_runtime_get(crypto_module_device);
	if (result < 0) {
		LOG_ERR("Cannot power the secure element (%d)", result);
		return result;
	}

	crypto_module_powered = true;

	return 0;
}

/**
 * @brief Release the power reference of the service on the secure element.
 *
 * @retval 0  The service holds no power reference.
 * @retval <0 Error from pm_device_runtime_put(): the device did not switch off, and the service
 *            still holds the reference.
 */
static int crypto_module_power_off(void)
{
	int result;

	(void)module_runtime_delayable_work_cancel(&crypto_module_power_off_work);

	if (!crypto_module_powered) {
		return 0;
	}

	result = pm_device_runtime_put(crypto_module_device);
	if (result < 0) {
		LOG_ERR("Cannot switch the secure element off (%d)", result);
		return result;
	}

	crypto_module_powered = false;

	return 0;
}

/**
 * @brief Switch the secure element off after the idle time. Handler of the power-off work item.
 *
 * @param work Unused.
 */
static void crypto_module_switch_off(struct module_runtime_delayable_work *work)
{
	struct crypto_state_message state = crypto_module_state;

	ARG_UNUSED(work);

	if (crypto_module_power_off() < 0) {
		state.healthy = false;
		crypto_module_set_state(&state);
	}
}

/**
 * @brief Start an operation of the secure element: publish the service as busy, and power it.
 *
 * Ended by crypto_module_end_operation().
 *
 * @retval PSA_SUCCESS The secure element is powered.
 * @return Otherwise the status of the power-up.
 */
static psa_status_t crypto_module_begin_operation(void)
{
	struct crypto_state_message state = crypto_module_state;
	int result;

	state.activity = CRYPTO_ACTIVITY_BUSY;
	crypto_module_set_state(&state);
	crypto_module_operation_health = CRYPTO_MODULE_HEALTH_UNCHANGED;

	result = crypto_module_power_on();
	if (result == 0) {
		return PSA_SUCCESS;
	}

	/* A power-up that fails is a fault; one that succeeds proves nothing. */
	return crypto_status_from_error(crypto_module_device_result(result));
}

/**
 * @brief End an operation of the secure element, which stays powered until the idle time after it,
 * and publish the health of the service.
 *
 * @param[in,out] state State to publish, with the results of the operation: the activity and the
 *                      health are set here.
 */
static void crypto_module_end_operation(struct crypto_state_message *state)
{
	if (crypto_module_powered) {
		(void)module_runtime_delayable_work_reschedule(
			&crypto_module_power_off_work,
			K_MSEC(CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS));
	}

	state->activity = CRYPTO_ACTIVITY_IDLE;
	if (crypto_module_operation_health == CRYPTO_MODULE_HEALTH_FAULT) {
		state->healthy = false;
	} else if (crypto_module_operation_health == CRYPTO_MODULE_HEALTH_ANSWERED) {
		state->healthy = true;
	} else {
		/* No call of the driver: the health stays as it is. */
	}
	crypto_module_set_state(state);
}

/**
 * @brief Run an operation of the secure element, which stays powered until the idle time after it.
 *
 * Publishes the service as busy for the time of the operation, then its health.
 *
 * @param request Request.
 *
 * @retval PSA_ERROR_BAD_STATE The application is in the Error state or a transient state.
 * @return Otherwise the status of the operation, or of the power-up.
 */
static psa_status_t crypto_module_run_operation(struct crypto_module_request *request)
{
	struct crypto_state_message state;
	psa_status_t status;

	if (crypto_module_stopped) {
		return PSA_ERROR_BAD_STATE;
	}

	status = crypto_module_begin_operation();
	if (status == PSA_SUCCESS) {
		status = crypto_module_execute(request);
	}

	state = crypto_module_state;
	crypto_module_end_operation(&state);

	return status;
}

/**
 * @brief Run the request of the slot. Handler of the request slot.
 *
 * @param request Request slot.
 *
 * @return PSA status of the operation.
 */
static int crypto_module_handle_request(struct module_runtime_request *request)
{
	struct crypto_module_request *crypto_request =
		CONTAINER_OF(request, struct crypto_module_request, request);

	return crypto_module_run_operation(crypto_request);
}

/**
 * @brief Take the request slot, within the time the caller waits.
 *
 * @param end End of the time the caller waits.
 *
 * @retval PSA_SUCCESS                     The caller holds the slot.
 * @retval PSA_ERROR_BAD_STATE             The module is not initialised.
 * @retval PSA_ERROR_COMMUNICATION_FAILURE The slot did not become free in time.
 */
psa_status_t crypto_module_take(k_timepoint_t end)
{
	switch (module_runtime_request_take(&crypto_module_request.request, end)) {
	case 0:
		return PSA_SUCCESS;
	case -ENODEV:
		return PSA_ERROR_BAD_STATE;
	default:
		return PSA_ERROR_COMMUNICATION_FAILURE;
	}
}

/**
 * @brief Run the request of the held slot and wait for its end.
 *
 * @param operation Operation, its data filled in.
 * @param end End of the time the caller waits.
 *
 * @retval PSA_SUCCESS                     The request ended: the caller reads its status and
 *                                         outputs, then calls crypto_module_finish().
 * @retval PSA_ERROR_COMMUNICATION_FAILURE The caller gave up: the request runs later and
 *                                         releases the slot.
 *
 * @internal
 * An operation runs with the job time limit of the module, CONFIG_TESSERA_CRYPTO_JOB_TIME_LIMIT_MS,
 * and the configuration of the secure element with a longer limit of its own.
 * @endinternal
 */
psa_status_t crypto_module_run(enum crypto_module_operation operation, k_timepoint_t end)
{
	const k_timeout_t job_time_limit =
		(operation == CRYPTO_MODULE_OPERATION_CONFIGURE)
			? K_MSEC(CRYPTO_MODULE_CONFIGURATION_JOB_TIME_LIMIT_MS)
			: MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT;

	crypto_module_request.operation = operation;

	return (module_runtime_request_run(&crypto_module_request.request, end, job_time_limit) ==
		0)
		       ? PSA_SUCCESS
		       : PSA_ERROR_COMMUNICATION_FAILURE;
}

/**
 * @brief Read the status of the ended request, then release the slot.
 *
 * @return Status of the operation.
 */
psa_status_t crypto_module_finish(void)
{
	const psa_status_t status = (psa_status_t)crypto_module_request.request.result;

	module_runtime_request_release(&crypto_module_request.request);

	return status;
}

/**
 * @brief End of the time a caller waits for an operation, from now.
 *
 * @return Time point.
 */
k_timepoint_t crypto_module_deadline(void)
{
	return sys_timepoint_calc(K_MSEC(CONFIG_TESSERA_CRYPTO_REQUEST_TIMEOUT_MS));
}

/**
 * @brief Run an operation without data on a slot as a request, and wait for its end.
 *
 * @param operation Operation.
 * @param slot Private key slot, or 0.
 * @param end End of the time the caller waits.
 *
 * @return Status of the operation, or of the request.
 */
static psa_status_t crypto_module_call(enum crypto_module_operation operation, uint8_t slot,
				       k_timepoint_t end)
{
	psa_status_t status;

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;
	status = crypto_module_run(operation, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	return crypto_module_finish();
}

/**
 * @brief Run an operation with output data as a request, wait for its end and copy its output.
 *
 * @param operation Operation, whose inputs the caller has filled after taking the slot.
 * @param end End of the time the caller waits.
 * @param[out] output Buffer of the caller.
 * @param size Size of the buffer.
 * @param[out] length Length of the output.
 *
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The output does not fit in the buffer.
 * @return Otherwise the status of the operation, or of the request.
 */
static psa_status_t crypto_module_call_with_output(enum crypto_module_operation operation,
						   k_timepoint_t end, uint8_t *output, size_t size,
						   size_t *length)
{
	psa_status_t status;

	status = crypto_module_run(operation, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	status = (psa_status_t)crypto_module_request.request.result;
	if (status == PSA_SUCCESS) {
		if (crypto_module_request.length > size) {
			status = PSA_ERROR_BUFFER_TOO_SMALL;
		} else {
			memcpy(output, crypto_module_request.data, crypto_module_request.length);
			*length = crypto_module_request.length;
		}
	}
	module_runtime_request_release(&crypto_module_request.request);

	return status;
}

/**
 * @brief Generate a key pair in a private key slot and record its public key.
 *
 * @param slot Slot number, 1 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 * @param bits Size of the NIST key pair: 256, 384 or 521.
 *
 * @retval PSA_SUCCESS              Generated and recorded.
 * @retval PSA_ERROR_ALREADY_EXISTS The slot holds a key: destroy it first.
 * @retval other                    Status common to every function. If the record is not written,
 *                                  the slot holds no key.
 */
psa_status_t crypto_module_generate_key(uint8_t slot, size_t bits)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((slot == STSAFE_A120_DEVICE_KEY_SLOT) || (slot >= CRYPTO_MODULE_KEY_COUNT) ||
	    (crypto_module_curve(bits) == STSAFE_A120_CURVE_OTHER)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;
	crypto_module_request.bits = bits;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_GENERATE_KEY, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	return crypto_module_finish();
}

/**
 * @brief Find the key of a private key slot.
 *
 * @param slot Slot number, 0 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 * @param[out] bits Size of the NIST key pair.
 *
 * @retval PSA_SUCCESS              The slot holds a key.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT   The record of the slot is not consistent.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_get_key(uint8_t slot, size_t *bits)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if (slot >= CRYPTO_MODULE_KEY_COUNT) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_GET_KEY, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	status = (psa_status_t)crypto_module_request.request.result;
	if (status == PSA_SUCCESS) {
		*bits = crypto_module_request.bits;
	}
	module_runtime_request_release(&crypto_module_request.request);

	return status;
}

/**
 * @brief Read the public key of the key of a private key slot from its record.
 *
 * @param slot Slot number, 1 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 * @param[out] public_key Uncompressed point.
 * @param size Size of the buffer.
 * @param[out] length Length of the public key.
 *
 * @retval PSA_SUCCESS                Read.
 * @retval PSA_ERROR_INVALID_HANDLE   The slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT     The record of the slot is not consistent.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The buffer is too small.
 * @retval other                      Status common to every function.
 */
psa_status_t crypto_module_export_public_key(uint8_t slot, uint8_t *public_key, size_t size,
					     size_t *length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((slot == STSAFE_A120_DEVICE_KEY_SLOT) || (slot >= CRYPTO_MODULE_KEY_COUNT)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;

	return crypto_module_call_with_output(CRYPTO_MODULE_OPERATION_EXPORT_PUBLIC_KEY, end,
					      public_key, size, length);
}

/**
 * @brief Sign a digest with the key of a private key slot: ECDSA, in the secure element.
 *
 * @param slot Slot number, 0 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 * @param digest Digest.
 * @param digest_length Length of the digest, 1 to 64.
 * @param[out] signature R, then S.
 * @param size Size of the buffer.
 * @param[out] length Length of the signature.
 *
 * @retval PSA_SUCCESS                Signed.
 * @retval PSA_ERROR_INVALID_HANDLE   The slot holds no key.
 * @retval PSA_ERROR_DATA_CORRUPT     The record of the slot is not consistent, or the secure
 *                                    element holds no key pair in a slot that has a record.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL The buffer is too small for the curve of the key.
 * @retval other                      Status common to every function.
 */
psa_status_t crypto_module_sign_digest(uint8_t slot, const uint8_t *digest, size_t digest_length,
				       uint8_t *signature, size_t size, size_t *length)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((slot >= CRYPTO_MODULE_KEY_COUNT) || (digest_length == 0U) ||
	    (digest_length > CRYPTO_MODULE_DIGEST_SIZE_MAX)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;
	memcpy(crypto_module_request.data, digest, digest_length);
	crypto_module_request.length = digest_length;
	crypto_module_request.size = size;

	return crypto_module_call_with_output(CRYPTO_MODULE_OPERATION_SIGN_DIGEST, end, signature,
					      size, length);
}

/**
 * @brief Destroy the key of a private key slot: erase its record. The key pair stays in the
 * secure element until the next generation in the slot, but the service no longer uses it.
 *
 * @param slot Slot number, 1 to TESSERA_CRYPTO_PRIVATE_SLOT_LAST.
 *
 * @retval PSA_SUCCESS              Destroyed.
 * @retval PSA_ERROR_INVALID_HANDLE The slot holds no key.
 * @retval other                    Status common to every function.
 */
psa_status_t crypto_module_destroy_key(uint8_t slot)
{
	if ((slot == STSAFE_A120_DEVICE_KEY_SLOT) || (slot >= CRYPTO_MODULE_KEY_COUNT)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	return crypto_module_call(CRYPTO_MODULE_OPERATION_DESTROY_KEY, slot,
				  crypto_module_deadline());
}

/**
 * @brief Slot of a key of a private key slot.
 *
 * @param key Identifier of the key.
 * @param[out] slot Slot number.
 *
 * @retval true  A key of a private key slot.
 * @retval false Another key.
 */
static bool crypto_module_private_slot_of(psa_key_id_t key, uint8_t *slot)
{
	if ((key < TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U)) ||
	    (key > TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TESSERA_CRYPTO_PRIVATE_SLOT_LAST))) {
		return false;
	}
	*slot = (uint8_t)(key - TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(0U));

	return true;
}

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
					     size_t *length)
{
	const k_timepoint_t end = crypto_module_deadline();
	uint8_t slot = 0;
	psa_status_t status;

	if (!crypto_module_private_slot_of(key, &slot)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if ((certificate == NULL) || (length == NULL)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;

	return crypto_module_call_with_output(CRYPTO_MODULE_OPERATION_READ_CERTIFICATE, end,
					      certificate, size, length);
}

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
					       size_t length)
{
	const k_timepoint_t end = crypto_module_deadline();
	uint8_t slot = 0;
	psa_status_t status;

	if (key == TESSERA_CRYPTO_KEY_ID_DEVICE) {
		/* Its certificate is written by STMicroelectronics, for good. */
		return PSA_ERROR_NOT_PERMITTED;
	}
	if (!crypto_module_private_slot_of(key, &slot)) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if ((certificate == NULL) || (length <= CRYPTO_MODULE_CERTIFICATE_HEADER_SIZE) ||
	    (length > TESSERA_CRYPTO_KEY_CERTIFICATE_SIZE_MAX) ||
	    (crypto_module_certificate_length(certificate) != length)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.slot = slot;
	memcpy(crypto_module_request.data, certificate, length);
	crypto_module_request.length = length;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_IMPORT_CERTIFICATE, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	return crypto_module_finish();
}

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
psa_status_t tessera_crypto_pair_secure_element(void)
{
	return crypto_module_call(CRYPTO_MODULE_OPERATION_PAIR, 0, crypto_module_deadline());
}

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
psa_status_t tessera_crypto_check_secure_element_pairing(void)
{
	return crypto_module_call(CRYPTO_MODULE_OPERATION_CHECK_PAIRING, 0,
				  crypto_module_deadline());
}

BUILD_ASSERT(TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX == STSAFE_A120_RANDOM_SIZE_MAX,
	     "One Generate Random command of the driver");
BUILD_ASSERT(TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX <= CRYPTO_MODULE_DATA_SIZE_MAX,
	     "The random bytes fit in the request");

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
 *
 * @internal
 * The bytes are erased from the request once copied: they may become part of a secret. A caller
 * that gives up before the end leaves them in the request until the next one overwrites it.
 * @endinternal
 */
psa_status_t tessera_crypto_generate_secure_element_random(uint8_t *output, size_t output_size)
{
	const k_timepoint_t end = crypto_module_deadline();
	psa_status_t status;

	if ((output == NULL) || (output_size == 0U) ||
	    (output_size > TESSERA_CRYPTO_SECURE_ELEMENT_RANDOM_SIZE_MAX)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	status = crypto_module_take(end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	crypto_module_request.length = output_size;
	status = crypto_module_run(CRYPTO_MODULE_OPERATION_GENERATE_RANDOM, end);
	if (status != PSA_SUCCESS) {
		return status;
	}

	if ((psa_status_t)crypto_module_request.request.result == PSA_SUCCESS) {
		memcpy(output, crypto_module_request.data, output_size);
	}
	memset(crypto_module_request.data, 0, output_size);

	return crypto_module_finish();
}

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
psa_status_t tessera_crypto_configure_secure_element(void)
{
	return crypto_module_call(
		CRYPTO_MODULE_OPERATION_CONFIGURE, 0,
		sys_timepoint_calc(K_MSEC(CRYPTO_MODULE_CONFIGURATION_TIMEOUT_MS)));
}

/**
 * @brief Self-test of an image in test mode: check that the secure element answers an Echo.
 *
 * The secure element stays powered for CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS, like after an
 * operation.
 *
 * @param[in,out] state State to publish: its health becomes the result, and self_test_done is set.
 */
static void crypto_module_self_test(struct crypto_state_message *state)
{
	uint8_t echoed_message[CRYPTO_MODULE_SELF_TEST_MESSAGE_SIZE] = {0};
	int result = crypto_module_power_on();

	if (result == 0) {
		result = stsafe_a120_echo(crypto_module_device, crypto_module_self_test_message,
					  echoed_message, sizeof(echoed_message));
		if ((result == 0) && (memcmp(echoed_message, crypto_module_self_test_message,
					     sizeof(echoed_message)) != 0)) {
			result = -EBADMSG;
		}
		(void)module_runtime_delayable_work_reschedule(
			&crypto_module_power_off_work,
			K_MSEC(CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS));
	}

	if (result < 0) {
		LOG_ERR("Secure element did not answer the self-test (%d)", result);
	}

	state->healthy = (result == 0);
	state->self_test_done = true;
}

/**
 * @brief Look for the marker of an erase of the user data that did not end, once per start-up.
 *
 * A unit that is not paired holds no marker. The health of the service stays as it is.
 *
 * @param[in,out] state State to publish: erase_marker_checked and erase_marked are set.
 */
static void crypto_module_check_erase_marker(struct crypto_state_message *state)
{
	bool marked = false;
	int result = crypto_module_power_on();

	crypto_module_erase_check_pending = false;

	if (result == 0) {
		result = crypto_module_erase_read_marker(&marked);
		(void)module_runtime_delayable_work_reschedule(
			&crypto_module_power_off_work,
			K_MSEC(CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS));
	}

	if (crypto_module_is_fault(result)) {
		LOG_WRN("Cannot tell whether an erase of the user data is to be completed (%d)",
			result);
	} else if (marked) {
		LOG_WRN("Erase of the user data to be completed");
	} else {
		/* No marker, or a unit that is not paired. */
	}

	state->erase_marker_checked = true;
	state->erase_marked = marked;
}

/**
 * @brief Run the current work item of the erase, the secure element powered.
 *
 * @param[in,out] state State to publish: erase_marked follows the marker.
 *
 * @return Status of the work item.
 */
static psa_status_t crypto_module_run_erase_job(struct crypto_state_message *state)
{
	const enum crypto_module_erase_job job = crypto_module_erase_job;
	psa_status_t status;
	uint8_t slot;

	switch (job) {
	case CRYPTO_MODULE_ERASE_JOB_MARKER:
		/* The marker of an erase that did not end is there: it is not written again. */
		if (state->erase_marked) {
			return PSA_SUCCESS;
		}
		status = crypto_module_erase_write_marker(true);
		state->erase_marked = (status == PSA_SUCCESS);
		return status;
	case CRYPTO_MODULE_ERASE_JOB_TRUSTED_KEYS:
		return crypto_module_erase_zone(CRYPTO_MODULE_TRUSTED_KEY_ZONE,
						CRYPTO_MODULE_TRUSTED_KEY_ZONE_SIZE);
	case CRYPTO_MODULE_ERASE_JOB_REMOVE_MARKER:
		status = crypto_module_erase_write_marker(false);
		state->erase_marked =
			(status != PSA_SUCCESS) && (state->erase_step == USER_DATA_ERASE_STEP_END);
		return status;
	default:
		/* The zone of a private key slot has the number of the slot. */
		slot = (uint8_t)job;
		status = crypto_module_erase_zone(slot, CRYPTO_MODULE_KEY_ZONE_SIZE);
		crypto_module_keys[slot].state = (status == PSA_SUCCESS)
							 ? CRYPTO_MODULE_KEY_ABSENT
							 : CRYPTO_MODULE_KEY_UNKNOWN;
		return status;
	}
}

/**
 * @brief Run a work item of the erase, then submit the next one or publish the result of the step.
 * Handler of the erase work item.
 *
 * A zone that cannot be erased does not stop the next ones. Without the marker nothing is erased.
 * The marker of an erase that did not end stays, also when the secure element does not answer: that
 * erase has started, and goes on.
 *
 * @param work Unused.
 */
static void crypto_module_erase_next(struct module_runtime_work *work)
{
	struct crypto_state_message state;
	psa_status_t status;
	bool last;

	ARG_UNUSED(work);

	/* The application left the Erase state. */
	if (crypto_module_state.erase_step == USER_DATA_ERASE_STEP_NONE) {
		return;
	}

	status = crypto_module_begin_operation();
	state = crypto_module_state;
	if (status == PSA_SUCCESS) {
		status = crypto_module_run_erase_job(&state);
	}
	if (status != PSA_SUCCESS) {
		crypto_module_erase_failed = true;
	}

	last = (crypto_module_erase_job >= CRYPTO_MODULE_ERASE_JOB_TRUSTED_KEYS);
	if (last) {
		state.erase_result = crypto_module_erase_failed ? USER_DATA_ERASE_RESULT_FAILED
								: USER_DATA_ERASE_RESULT_DONE;
	}
	crypto_module_end_operation(&state);

	if (last) {
		return;
	}

	if ((crypto_module_erase_job == CRYPTO_MODULE_ERASE_JOB_MARKER) &&
	    (status != PSA_SUCCESS) && !state.erase_marked) {
		/* The response may be lost after the write: nothing is erased, so no later start-up
		 * may find a marker.
		 */
		crypto_module_erase_job = CRYPTO_MODULE_ERASE_JOB_REMOVE_MARKER;
	} else {
		crypto_module_erase_job =
			(enum crypto_module_erase_job)((unsigned int)crypto_module_erase_job + 1U);
	}
	(void)module_runtime_work_submit(&crypto_module_erase_work);
}

/**
 * @brief React to a step of the erase of the user data: start its work items.
 *
 * @param step Step of the application, USER_DATA_ERASE_STEP_NONE outside the Erase state.
 * @param[in,out] state State to publish: the step of the service and no result yet.
 */
static void crypto_module_on_erase_step(enum user_data_erase_step step,
					struct crypto_state_message *state)
{
	if (step == USER_DATA_ERASE_STEP_NONE) {
		state->erase_step = USER_DATA_ERASE_STEP_NONE;
		state->erase_result = USER_DATA_ERASE_RESULT_NONE;
		return;
	}

	if (((step != USER_DATA_ERASE_STEP_BEGIN) && (step != USER_DATA_ERASE_STEP_END)) ||
	    (step == state->erase_step)) {
		return;
	}

	state->erase_step = step;
	state->erase_result = USER_DATA_ERASE_RESULT_NONE;
	crypto_module_erase_failed = false;
	crypto_module_erase_job = (step == USER_DATA_ERASE_STEP_BEGIN)
					  ? CRYPTO_MODULE_ERASE_JOB_MARKER
					  : CRYPTO_MODULE_ERASE_JOB_REMOVE_MARKER;
	(void)module_runtime_work_submit(&crypto_module_erase_work);
}

/**
 * @brief React to the application state: self-test of an image in test mode in Init, search for the
 * marker of an erase, steps of an erase, stop in the Error state and quiesce in the transient
 * states.
 *
 * The operation in progress has ended: the reaction runs on the module queue after it. The
 * service is quiesced once the secure element is switched off. A stopped service forgets what it
 * knows of the private and symmetric key slots: the secure element may change before it starts
 * again.
 *
 * @param message Application state.
 * @param published The application published the state: false for the state read at the start of
 *                  the module, which may be the initial value of the channel, and does not tell
 *                  whether the image is confirmed.
 */
static void crypto_module_on_application_state(const struct application_state_message *message,
					       bool published)
{
	struct crypto_state_message state = crypto_module_state;

	if (message->lifecycle_state != APPLICATION_LIFECYCLE_STATE_INIT) {
		state.self_test_done = false;
	}

	/* Each entry into Init is a start-up. */
	if ((message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_INIT) &&
	    !crypto_module_in_init) {
		crypto_module_erase_check_pending = true;
		state.erase_marker_checked = false;
		state.erase_marked = false;
	}
	crypto_module_in_init = (message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_INIT);

	crypto_module_on_erase_step(
		(message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERASE)
			? (enum user_data_erase_step)message->user_data_erase_step
			: USER_DATA_ERASE_STEP_NONE,
		&state);

	switch (message->lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_INIT:
		crypto_module_stopped = false;
		state.quiesced = false;
		if (message->image_in_test_mode) {
			if (!state.self_test_done) {
				crypto_module_self_test(&state);
			}
		} else if (published && crypto_module_erase_check_pending) {
			crypto_module_check_erase_marker(&state);
		} else {
			/* Nothing to do before the application publishes its state. */
		}
		break;
	case APPLICATION_LIFECYCLE_STATE_RUN:
		crypto_module_stopped = false;
		state.quiesced = false;
		/* An image in test mode until now: confirmed at the entry into Run. */
		if (crypto_module_erase_check_pending) {
			crypto_module_check_erase_marker(&state);
		}
		break;
	case APPLICATION_LIFECYCLE_STATE_ERROR:
	case APPLICATION_LIFECYCLE_STATE_REVERT:
	case APPLICATION_LIFECYCLE_STATE_REBOOT:
	case APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER:
	case APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF:
		crypto_module_stopped = true;
		crypto_module_erase_check_pending = false;
		memset(crypto_module_keys, 0, sizeof(crypto_module_keys));
		crypto_module_forget_symmetric_keys();
		if (crypto_module_power_off() < 0) {
			state.healthy = false;
		}
		state.quiesced = !crypto_module_powered;
		break;
	default:
		crypto_module_stopped = false;
		state.quiesced = false;
		break;
	}

	crypto_module_set_state(&state);
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void crypto_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &application_state_channel) {
		crypto_module_on_application_state(message, true);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the application state, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(crypto, crypto_listener, crypto_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, crypto_listener, CRYPTO_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Init of the crypto module.
 *
 * Does no I2C transfer: the first operation powers and identifies the secure element.
 *
 * @retval 0       Success.
 * @retval -ENODEV The STSAFE-A120 device did not initialise.
 */
static int crypto_module_init(void)
{
	struct application_state_message application_state;

	if (!device_is_ready(crypto_module_device)) {
		LOG_ERR("STSAFE-A120 not ready");
		return -ENODEV;
	}

	module_runtime_request_init(&crypto_module_request.request, MODULE_RUNTIME_GET(crypto),
				    crypto_module_handle_request);
	module_runtime_delayable_work_init(&crypto_module_power_off_work,
					   MODULE_RUNTIME_GET(crypto), crypto_module_switch_off);
	module_runtime_work_init(&crypto_module_erase_work, MODULE_RUNTIME_GET(crypto),
				 crypto_module_erase_next);

	if (zbus_chan_read(&application_state_channel, &application_state,
			   CRYPTO_MODULE_CHANNEL_TIMEOUT) == 0) {
		crypto_module_on_application_state(&application_state, false);
	}

	return 0;
}
