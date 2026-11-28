/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the CTAP 2 commands.
 *
 * See security_key_ctap.h.
 *
 * - **authenticatorMakeCredential.** The parameters are checked first: ES256 among the
 *   algorithms, no discoverable credential, no "up" set to false, no built-in user verification,
 *   no enterprise attestation. A credential of the exclude list that is on the badge still waits
 *   for the user presence before CREDENTIAL_EXCLUDED, so that a relying party cannot probe the
 *   badge without the user. Otherwise the user presence comes first, then the new credential, its
 *   authenticator data and its packed self attestation.
 * - **authenticatorGetAssertion.** The first credential of the allow list that is on the badge
 *   signs; without one, NO_CREDENTIALS at once. With "up" set to false the assertion comes at
 *   once, without the UP flag; otherwise after the user presence.
 * - **User verification.** A pinUvAuthParam is verified with the pinUvAuthToken
 *   (security_key_client_pin.h): the UV flag follows. Without one, the request goes on without
 *   the UV flag, unless alwaysUv is set: PUAT_REQUIRED. An empty pinUvAuthParam asks for the user
 *   presence, then answers PIN_NOT_SET or PIN_INVALID: the platform selects an authenticator. A
 *   user presence of a registration or an authentication spends the token.
 * - **authenticatorClientPIN and authenticatorConfig.** Answered by security_key_client_pin.h, at
 *   once.
 * - The relying party is opened (seed and MAC key derived) for each step and closed after it, so
 *   that no secret stays in RAM while the badge waits for the user. The signature counter is
 *   always 0.
 *
 * Reference: CTAP 2.1, sections 6.1 (authenticatorMakeCredential), 6.2
 * (authenticatorGetAssertion), 6.4 (authenticatorGetInfo), 6.5 (authenticatorClientPIN), 6.9
 * (authenticatorSelection), 6.11 (authenticatorConfig) and 8 (message encoding and status codes).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "security_key_cbor.h"
#include "security_key_client_pin.h"
#include "security_key_credential.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"

/** Keys of the result of GetInfo (CTAP 2.1, section 6.4). */
enum security_key_ctap_info_key {
	/** Versions of CTAP supported. */
	SECURITY_KEY_CTAP_INFO_VERSIONS = 0x01,
	/** AAGUID. */
	SECURITY_KEY_CTAP_INFO_AAGUID = 0x03,
	/** Options. */
	SECURITY_KEY_CTAP_INFO_OPTIONS = 0x04,
	/** Longest message. */
	SECURITY_KEY_CTAP_INFO_MAX_MESSAGE_SIZE = 0x05,
	/** PIN/UV auth protocols, the preferred one first. */
	SECURITY_KEY_CTAP_INFO_PIN_UV_AUTH_PROTOCOLS = 0x06,
	/** Most credential descriptors of a list. */
	SECURITY_KEY_CTAP_INFO_MAX_CREDENTIAL_COUNT_IN_LIST = 0x07,
	/** Transports. */
	SECURITY_KEY_CTAP_INFO_TRANSPORTS = 0x09,
	/** Algorithms of the credentials. */
	SECURITY_KEY_CTAP_INFO_ALGORITHMS = 0x0A,
	/** Fewest code points of a PIN. */
	SECURITY_KEY_CTAP_INFO_MIN_PIN_LENGTH = 0x0D,
};

/** Signature counter of every credential: the badge keeps none. */
#define SECURITY_KEY_CTAP_SIGNATURE_COUNTER 0U

/** Flags of a new credential, kept in its ID. */
#define SECURITY_KEY_CTAP_CREDENTIAL_FLAGS 0U

BUILD_ASSERT(SECURITY_KEY_CTAP_AUTHENTICATOR_DATA_SIZE_MIN + SECURITY_KEY_CTAP_AAGUID_SIZE + 2U +
			     SECURITY_KEY_CREDENTIAL_ID_SIZE + 77U +
			     SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE <=
		     SECURITY_KEY_CTAP_SIGNED_DATA_SIZE_MAX,
	     "Authenticator data of a new credential, a COSE key of 77 bytes, and the hash");

/**
 * AAGUID of the Tessera badge, a random version 4 UUID drawn once for the model:
 * 3449f60f-17e0-4d2c-81f0-f5beff1b221f. It names the model, the same on every badge, never a unit.
 */
static const uint8_t security_key_ctap_aaguid_bytes[SECURITY_KEY_CTAP_AAGUID_SIZE] = {
	0x34, 0x49, 0xf6, 0x0f, 0x17, 0xe0, 0x4d, 0x2c,
	0x81, 0xf0, 0xf5, 0xbe, 0xff, 0x1b, 0x22, 0x1f,
};

/**
 * @brief Write a response that holds a status byte only.
 *
 * @param status Status.
 * @param[out] response Response, at least 1 byte.
 * @param[out] response_length Length of the response.
 */
static void security_key_ctap_status_only(enum security_key_ctap_status status, uint8_t *response,
					  size_t *response_length)
{
	response[0] = (uint8_t)status;
	*response_length = 1U;
}

/**
 * @brief Write the result of GetInfo: a CBOR map, without the status byte.
 *
 * The keys of each map are in the canonical order of CTAP 2.1: the integers in increasing order,
 * the texts shorter first, then by their bytes ("rk", "up", "plat", "alwaysUv", "authnrCfg",
 * "clientPin", "pinUvAuthToken", "makeCredUvNotRqd"; "alg", "type").
 *
 * @param message_size_max Longest request and response.
 * @param settings Settings of the authenticator.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_info(size_t message_size_max,
				 const struct security_key_ctap_settings *settings, uint8_t *buffer,
				 size_t size, size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, 9U);

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_VERSIONS);
	security_key_cbor_start_array(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "FIDO_2_0");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "FIDO_2_1");

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_AAGUID);
	security_key_cbor_put_bytes(&writer, security_key_ctap_aaguid_bytes,
				    sizeof(security_key_ctap_aaguid_bytes));

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_OPTIONS);
	security_key_cbor_start_map(&writer, 8U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "rk");
	security_key_cbor_put_bool(&writer, false);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "up");
	security_key_cbor_put_bool(&writer, true);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "plat");
	security_key_cbor_put_bool(&writer, false);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "alwaysUv");
	security_key_cbor_put_bool(&writer, settings->always_uv);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "authnrCfg");
	security_key_cbor_put_bool(&writer, true);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "clientPin");
	security_key_cbor_put_bool(&writer, settings->pin_set);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "pinUvAuthToken");
	security_key_cbor_put_bool(&writer, true);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "makeCredUvNotRqd");
	security_key_cbor_put_bool(&writer, !settings->always_uv);

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_MAX_MESSAGE_SIZE);
	security_key_cbor_put_unsigned(&writer, message_size_max);

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_PIN_UV_AUTH_PROTOCOLS);
	security_key_cbor_start_array(&writer, 2U);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_PIN_PROTOCOL_TWO);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_PIN_PROTOCOL_ONE);

	security_key_cbor_put_unsigned(&writer,
				       SECURITY_KEY_CTAP_INFO_MAX_CREDENTIAL_COUNT_IN_LIST);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_CREDENTIAL_LIST_MAX);

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_TRANSPORTS);
	security_key_cbor_start_array(&writer, 1U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "usb");

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_ALGORITHMS);
	security_key_cbor_start_array(&writer, 1U);
	security_key_cbor_start_map(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "alg");
	security_key_cbor_put_integer(&writer, SECURITY_KEY_CTAP_ALGORITHM_ES256);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "type");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "public-key");

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_MIN_PIN_LENGTH);
	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CLIENT_PIN_LENGTH_MIN);

	return security_key_cbor_finish(&writer, length);
}

/**
 * @brief Answer GetInfo.
 *
 * Settings that cannot be read are announced as no PIN and no flag: the unit cannot hold
 * credentials either.
 *
 * @param context Context.
 * @param parameters_length Length of the parameters: GetInfo has none.
 * @param[out] response Response.
 * @param response_size Size of the response buffer.
 * @param[out] response_length Length of the response.
 */
static void security_key_ctap_get_info(struct security_key_ctap_context *context,
				       size_t parameters_length, uint8_t *response,
				       size_t response_size, size_t *response_length)
{
	struct security_key_ctap_settings settings = {0};
	size_t length = 0U;

	if (parameters_length != 0U) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH, response,
					      response_length);
		return;
	}

	(void)security_key_client_pin_read_settings(&settings, &context->health);
	if (security_key_ctap_write_info(context->message_size_max, &settings, &response[1],
					 response_size - 1U, &length) != 0) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_OTHER, response,
					      response_length);
		return;
	}

	response[0] = (uint8_t)SECURITY_KEY_CTAP_STATUS_OK;
	*response_length = 1U + length;
}

/**
 * @brief Open the relying party of the request, and note the health of the secure element.
 *
 * @param context Context.
 * @param identifier Relying party identifier.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or SECURITY_KEY_CTAP_STATUS_OTHER when the unit cannot hold
 *         credentials or the secure element fails.
 */
static enum security_key_ctap_status
security_key_ctap_open(struct security_key_ctap_context *context,
		       const struct security_key_ctap_bytes *identifier)
{
	const int result = security_key_credential_open(identifier->data, identifier->size,
							&context->relying_party);

	if (result == 0) {
		context->health = SECURITY_KEY_CTAP_HEALTH_HEALTHY;
		return SECURITY_KEY_CTAP_STATUS_OK;
	}
	if (result == -EIO) {
		context->health = SECURITY_KEY_CTAP_HEALTH_FAULTY;
	}

	return SECURITY_KEY_CTAP_STATUS_OTHER;
}

/**
 * @brief Tell whether a request holds an empty pinUvAuthParam: the probe of a platform that
 * selects an authenticator.
 *
 * @param pin_auth PIN/UV auth parameters.
 *
 * @retval true  pinUvAuthParam is present and empty.
 * @retval false It is absent or holds a tag.
 */
static bool security_key_ctap_is_pin_probe(const struct security_key_ctap_pin_auth *pin_auth)
{
	return pin_auth->parameter_present && (pin_auth->parameter.size == 0U);
}

/**
 * @brief Prepare the answer of the probe, given after the user presence.
 *
 * @param context Context.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK when the user presence is to be asked, or OTHER when the
 *         settings cannot be read.
 */
static enum security_key_ctap_status
security_key_ctap_start_pin_probe(struct security_key_ctap_context *context)
{
	struct security_key_ctap_settings settings = {0};
	const enum security_key_ctap_status status =
		security_key_client_pin_read_settings(&settings, &context->health);

	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		context->pin_set = settings.pin_set;
		context->pending = SECURITY_KEY_CTAP_PENDING_PIN_PROBE;
	}

	return status;
}

/**
 * @brief Check the user verification of a request: its pinUvAuthParam, or alwaysUv without one.
 *
 * @param context Context: user_verified is set.
 * @param pin_auth PIN/UV auth parameters, without an empty pinUvAuthParam.
 * @param permission Permission of the command for the token.
 * @param client_data_hash Client data hash of the request.
 * @param relying_party_id Relying party identifier of the request.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, PUAT_REQUIRED, or the status of
 *         security_key_client_pin_verify().
 */
static enum security_key_ctap_status
security_key_ctap_check_user_verification(struct security_key_ctap_context *context,
					  const struct security_key_ctap_pin_auth *pin_auth,
					  uint32_t permission, const uint8_t *client_data_hash,
					  const struct security_key_ctap_bytes *relying_party_id)
{
	struct security_key_ctap_settings settings = {0};
	enum security_key_ctap_status status;

	context->user_verified = false;
	status = security_key_client_pin_read_settings(&settings, &context->health);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	if (pin_auth->parameter_present) {
		status = security_key_client_pin_verify(pin_auth, settings.pin_set, permission,
							client_data_hash, relying_party_id,
							&context->health);
		context->user_verified = (status == SECURITY_KEY_CTAP_STATUS_OK);
		return status;
	}

	return settings.always_uv ? SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED
				  : SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Flags of the authenticator data: the user presence and the user verification.
 *
 * @param context Context.
 * @param user_present The user presence was confirmed.
 *
 * @return SECURITY_KEY_CTAP_FLAG_USER_PRESENT and SECURITY_KEY_CTAP_FLAG_USER_VERIFIED, or none.
 */
static uint8_t security_key_ctap_flags(const struct security_key_ctap_context *context,
				       bool user_present)
{
	return (uint8_t)((user_present ? SECURITY_KEY_CTAP_FLAG_USER_PRESENT : 0U) |
			 (context->user_verified ? SECURITY_KEY_CTAP_FLAG_USER_VERIFIED : 0U));
}

/**
 * @brief Check the parameters of authenticatorMakeCredential that the badge does not support.
 *
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or the status of the refusal.
 */
static enum security_key_ctap_status
security_key_ctap_check_make_credential(const struct security_key_ctap_make_credential *request)
{
	if (!request->es256) {
		return SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_ALGORITHM;
	}
	if (request->options.resident_key.value) {
		return SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_OPTION;
	}
	if ((request->options.user_presence.present && !request->options.user_presence.value) ||
	    request->options.user_verification.value) {
		return SECURITY_KEY_CTAP_STATUS_INVALID_OPTION;
	}
	if (request->enterprise_attestation) {
		return SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Start authenticatorMakeCredential.
 *
 * @param context Context.
 * @param parameters CBOR parameters.
 * @param size Size of the parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK when the user presence is to be asked, or the status of the
 *         refusal.
 */
static enum security_key_ctap_status
security_key_ctap_start_make_credential(struct security_key_ctap_context *context,
					const uint8_t *parameters, size_t size)
{
	struct security_key_ctap_make_credential *const request =
		&context->parameters.make_credential;
	enum security_key_ctap_status status;
	bool excluded = false;

	status = security_key_ctap_decode_make_credential(parameters, size, request);
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    security_key_ctap_is_pin_probe(&request->pin_auth)) {
		return security_key_ctap_start_pin_probe(context);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_ctap_check_make_credential(request);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_ctap_check_user_verification(
			context, &request->pin_auth, SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL,
			request->client_data_hash, &request->relying_party_id);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_ctap_open(context, &request->relying_party_id);
	}
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	for (size_t index = 0U; (index < request->exclude_list.count) && !excluded; index++) {
		excluded = security_key_credential_is_known(&context->relying_party,
							    request->exclude_list.ids[index].data,
							    request->exclude_list.ids[index].size);
	}
	security_key_credential_close(&context->relying_party);

	context->pending = excluded ? SECURITY_KEY_CTAP_PENDING_CREDENTIAL_EXCLUDED
				    : SECURITY_KEY_CTAP_PENDING_MAKE_CREDENTIAL;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Make the new credential of authenticatorMakeCredential, after the user presence.
 *
 * @param context Context.
 * @param[out] response Response.
 * @param response_size Size of the response buffer.
 * @param[out] response_length Length of the response.
 */
static void security_key_ctap_make_credential(struct security_key_ctap_context *context,
					      uint8_t *response, size_t response_size,
					      size_t *response_length)
{
	const struct security_key_ctap_make_credential *const request =
		&context->parameters.make_credential;
	uint8_t id[SECURITY_KEY_CREDENTIAL_ID_SIZE];
	uint8_t public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	uint8_t signature[SECURITY_KEY_CTAP_SIGNATURE_DER_SIZE_MAX];
	const struct security_key_ctap_attested_credential credential = {
		.id = id,
		.id_size = sizeof(id),
		.public_key = public_key,
	};
	size_t data_length = 0U;
	size_t signature_length = 0U;
	size_t result_length = 0U;
	enum security_key_ctap_status status;
	int result;

	status = security_key_ctap_open(context, &request->relying_party_id);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		security_key_ctap_status_only(status, response, response_length);
		return;
	}

	result = security_key_credential_create(&context->relying_party,
						SECURITY_KEY_CTAP_CREDENTIAL_FLAGS, id, public_key);
	if (result == 0) {
		result = security_key_ctap_write_authenticator_data(
			context->relying_party.id_hash, security_key_ctap_flags(context, true),
			SECURITY_KEY_CTAP_SIGNATURE_COUNTER, &credential, NULL, 0U,
			context->signed_data,
			sizeof(context->signed_data) - SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE,
			&data_length);
	}
	if (result == 0) {
		(void)memcpy(&context->signed_data[data_length], request->client_data_hash,
			     SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE);
		result = security_key_credential_sign(
			&context->relying_party, id, context->signed_data,
			data_length + SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE, signature,
			sizeof(signature), &signature_length);
	}
	if (result == 0) {
		result = security_key_ctap_write_make_credential_result(
			context->signed_data, data_length, signature, signature_length,
			&response[1], response_size - 1U, &result_length);
	}
	security_key_credential_close(&context->relying_party);

	if (result != 0) {
		if (result == -EIO) {
			context->health = SECURITY_KEY_CTAP_HEALTH_FAULTY;
		}
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_OTHER, response,
					      response_length);
		return;
	}

	response[0] = (uint8_t)SECURITY_KEY_CTAP_STATUS_OK;
	*response_length = 1U + result_length;
}

/**
 * @brief Write the assertion of the chosen credential.
 *
 * @param context Context.
 * @param flags Flags of the authenticator data, from security_key_ctap_flags().
 * @param[out] response Response.
 * @param response_size Size of the response buffer.
 * @param[out] response_length Length of the response.
 */
static void security_key_ctap_assert(struct security_key_ctap_context *context, uint8_t flags,
				     uint8_t *response, size_t response_size,
				     size_t *response_length)
{
	const struct security_key_ctap_get_assertion *const request =
		&context->parameters.get_assertion;
	const struct security_key_ctap_bytes *const id =
		&request->allow_list.ids[context->credential];
	uint8_t signature[SECURITY_KEY_CTAP_SIGNATURE_DER_SIZE_MAX];
	size_t data_length = 0U;
	size_t signature_length = 0U;
	size_t result_length = 0U;
	enum security_key_ctap_status status;
	int result;

	status = security_key_ctap_open(context, &request->relying_party_id);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		security_key_ctap_status_only(status, response, response_length);
		return;
	}

	result = security_key_ctap_write_authenticator_data(
		context->relying_party.id_hash, flags, SECURITY_KEY_CTAP_SIGNATURE_COUNTER, NULL,
		NULL, 0U, context->signed_data,
		sizeof(context->signed_data) - SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE,
		&data_length);
	if (result == 0) {
		(void)memcpy(&context->signed_data[data_length], request->client_data_hash,
			     SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE);
		result = security_key_credential_sign(
			&context->relying_party, id->data, context->signed_data,
			data_length + SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE, signature,
			sizeof(signature), &signature_length);
	}
	if (result == 0) {
		result = security_key_ctap_write_get_assertion_result(
			id->data, id->size, context->signed_data, data_length, signature,
			signature_length, &response[1], response_size - 1U, &result_length);
	}
	security_key_credential_close(&context->relying_party);

	if (result != 0) {
		if (result == -EIO) {
			context->health = SECURITY_KEY_CTAP_HEALTH_FAULTY;
		}
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_OTHER, response,
					      response_length);
		return;
	}

	response[0] = (uint8_t)SECURITY_KEY_CTAP_STATUS_OK;
	*response_length = 1U + result_length;
}

/**
 * @brief Start authenticatorGetAssertion.
 *
 * @param context Context.
 * @param parameters CBOR parameters.
 * @param size Size of the parameters.
 * @param[out] response Response, written for SECURITY_KEY_CTAP_STEP_RESPOND.
 * @param response_size Size of the response buffer.
 * @param[out] response_length Length of the response.
 *
 * @return Next step.
 */
static enum security_key_ctap_step
security_key_ctap_start_get_assertion(struct security_key_ctap_context *context,
				      const uint8_t *parameters, size_t size, uint8_t *response,
				      size_t response_size, size_t *response_length)
{
	struct security_key_ctap_get_assertion *const request = &context->parameters.get_assertion;
	enum security_key_ctap_status status;
	bool found = false;

	status = security_key_ctap_decode_get_assertion(parameters, size, request);
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    security_key_ctap_is_pin_probe(&request->pin_auth)) {
		status = security_key_ctap_start_pin_probe(context);
		if (status == SECURITY_KEY_CTAP_STATUS_OK) {
			return SECURITY_KEY_CTAP_STEP_USER_PRESENCE;
		}
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && request->options.resident_key.present) {
		status = SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_OPTION;
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && request->options.user_verification.value) {
		status = SECURITY_KEY_CTAP_STATUS_INVALID_OPTION;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_ctap_check_user_verification(
			context, &request->pin_auth, SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION,
			request->client_data_hash, &request->relying_party_id);
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && (request->allow_list.count == 0U)) {
		/* No discoverable credential on the badge. */
		status = SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_ctap_open(context, &request->relying_party_id);
	}
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		security_key_ctap_status_only(status, response, response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	}

	for (size_t index = 0U; (index < request->allow_list.count) && !found; index++) {
		found = security_key_credential_is_known(&context->relying_party,
							 request->allow_list.ids[index].data,
							 request->allow_list.ids[index].size);
		context->credential = index;
	}
	security_key_credential_close(&context->relying_party);

	if (!found) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS, response,
					      response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	}

	if (request->options.user_presence.present && !request->options.user_presence.value) {
		security_key_ctap_assert(context, security_key_ctap_flags(context, false), response,
					 response_size, response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	}

	context->pending = SECURITY_KEY_CTAP_PENDING_GET_ASSERTION;

	return SECURITY_KEY_CTAP_STEP_USER_PRESENCE;
}

/**
 * @brief Answer authenticatorClientPIN.
 *
 * @param context Context.
 * @param parameters CBOR parameters.
 * @param size Size of the parameters.
 * @param[out] response Response.
 * @param response_size Size of the response buffer.
 * @param[out] response_length Length of the response.
 */
static void security_key_ctap_client_pin(struct security_key_ctap_context *context,
					 const uint8_t *parameters, size_t size, uint8_t *response,
					 size_t response_size, size_t *response_length)
{
	size_t result_length = 0U;
	const enum security_key_ctap_status status =
		security_key_client_pin_run(parameters, size, &response[1], response_size - 1U,
					    &result_length, &context->health);

	response[0] = (uint8_t)status;
	*response_length = 1U + result_length;
}

/**
 * @brief Answer authenticatorConfig: a status only.
 *
 * @param context Context.
 * @param parameters CBOR parameters.
 * @param size Size of the parameters.
 * @param[out] response Response.
 * @param[out] response_length Length of the response.
 */
static void security_key_ctap_config(struct security_key_ctap_context *context,
				     const uint8_t *parameters, size_t size, uint8_t *response,
				     size_t *response_length)
{
	security_key_ctap_status_only(
		security_key_client_pin_configure(parameters, size, &context->health), response,
		response_length);
}

/**
 * @brief Prepare a context.
 *
 * @param[out] context Context.
 * @param message_size_max Longest request and response, at least 1024.
 */
void security_key_ctap_init(struct security_key_ctap_context *context, size_t message_size_max)
{
	(void)memset(context, 0, sizeof(*context));
	context->message_size_max = message_size_max;
}

/**
 * @brief Start a command.
 *
 * @param context Context.
 * @param request Request: command byte and CBOR parameters.
 * @param request_length Length of the request.
 * @param[out] response Response: status byte and CBOR result, written for
 *             SECURITY_KEY_CTAP_STEP_RESPOND.
 * @param response_size Size of the response buffer, at least 1.
 * @param[out] response_length Length of the response.
 *
 * @return Next step.
 */
enum security_key_ctap_step security_key_ctap_start(struct security_key_ctap_context *context,
						    const uint8_t *request, size_t request_length,
						    uint8_t *response, size_t response_size,
						    size_t *response_length)
{
	enum security_key_ctap_status status;

	context->pending = SECURITY_KEY_CTAP_PENDING_NONE;
	context->health = SECURITY_KEY_CTAP_HEALTH_UNCHANGED;

	if (request_length == 0U) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH, response,
					      response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	}

	switch (request[0]) {
	case SECURITY_KEY_CTAP_COMMAND_GET_INFO:
		security_key_ctap_get_info(context, request_length - 1U, response, response_size,
					   response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	case SECURITY_KEY_CTAP_COMMAND_SELECTION:
		if (request_length != 1U) {
			security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH,
						      response, response_length);
			return SECURITY_KEY_CTAP_STEP_RESPOND;
		}
		context->pending = SECURITY_KEY_CTAP_PENDING_SELECTION;
		return SECURITY_KEY_CTAP_STEP_USER_PRESENCE;
	case SECURITY_KEY_CTAP_COMMAND_MAKE_CREDENTIAL:
		status = security_key_ctap_start_make_credential(context, &request[1],
								 request_length - 1U);
		if (status != SECURITY_KEY_CTAP_STATUS_OK) {
			security_key_ctap_status_only(status, response, response_length);
			return SECURITY_KEY_CTAP_STEP_RESPOND;
		}
		return SECURITY_KEY_CTAP_STEP_USER_PRESENCE;
	case SECURITY_KEY_CTAP_COMMAND_GET_ASSERTION:
		return security_key_ctap_start_get_assertion(context, &request[1],
							     request_length - 1U, response,
							     response_size, response_length);
	case SECURITY_KEY_CTAP_COMMAND_CLIENT_PIN:
		security_key_ctap_client_pin(context, &request[1], request_length - 1U, response,
					     response_size, response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	case SECURITY_KEY_CTAP_COMMAND_CONFIG:
		security_key_ctap_config(context, &request[1], request_length - 1U, response,
					 response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	case SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION:
		/* Only one credential per assertion: no discoverable credential yet. */
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED, response,
					      response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	default:
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_COMMAND, response,
					      response_length);
		return SECURITY_KEY_CTAP_STEP_RESPOND;
	}
}

/**
 * @brief Status of a command whose user presence was not confirmed.
 *
 * @param presence Outcome of the user presence, other than confirmed.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status
security_key_ctap_presence_status(enum security_key_ctap_presence presence)
{
	switch (presence) {
	case SECURITY_KEY_CTAP_PRESENCE_TIMED_OUT:
		return SECURITY_KEY_CTAP_STATUS_USER_ACTION_TIMEOUT;
	case SECURITY_KEY_CTAP_PRESENCE_BUSY:
		return SECURITY_KEY_CTAP_STATUS_CHANNEL_BUSY;
	case SECURITY_KEY_CTAP_PRESENCE_HOST_CANCELLED:
		return SECURITY_KEY_CTAP_STATUS_KEEPALIVE_CANCEL;
	case SECURITY_KEY_CTAP_PRESENCE_REJECTED:
	case SECURITY_KEY_CTAP_PRESENCE_CANCELLED:
	default:
		return SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED;
	}
}

/**
 * @brief Answer the command that waited for the user presence.
 *
 * @param context Context.
 * @param presence Outcome of the user presence.
 * @param[out] response Response: status byte and CBOR result.
 * @param response_size Size of the response buffer, at least 1.
 * @param[out] response_length Length of the response.
 */
void security_key_ctap_continue(struct security_key_ctap_context *context,
				enum security_key_ctap_presence presence, uint8_t *response,
				size_t response_size, size_t *response_length)
{
	const enum security_key_ctap_pending pending = context->pending;

	context->pending = SECURITY_KEY_CTAP_PENDING_NONE;
	context->health = SECURITY_KEY_CTAP_HEALTH_UNCHANGED;

	if (pending == SECURITY_KEY_CTAP_PENDING_NONE) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_OTHER, response,
					      response_length);
		return;
	}
	if (presence != SECURITY_KEY_CTAP_PRESENCE_CONFIRMED) {
		security_key_ctap_status_only(security_key_ctap_presence_status(presence), response,
					      response_length);
		return;
	}

	switch (pending) {
	case SECURITY_KEY_CTAP_PENDING_MAKE_CREDENTIAL:
		security_key_client_pin_spend_token();
		security_key_ctap_make_credential(context, response, response_size,
						  response_length);
		break;
	case SECURITY_KEY_CTAP_PENDING_CREDENTIAL_EXCLUDED:
		security_key_client_pin_spend_token();
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_CREDENTIAL_EXCLUDED,
					      response, response_length);
		break;
	case SECURITY_KEY_CTAP_PENDING_GET_ASSERTION:
		security_key_client_pin_spend_token();
		security_key_ctap_assert(context, security_key_ctap_flags(context, true), response,
					 response_size, response_length);
		break;
	case SECURITY_KEY_CTAP_PENDING_PIN_PROBE:
		security_key_ctap_status_only(context->pin_set
						      ? SECURITY_KEY_CTAP_STATUS_PIN_INVALID
						      : SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET,
					      response, response_length);
		break;
	case SECURITY_KEY_CTAP_PENDING_SELECTION:
	default:
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_OK, response,
					      response_length);
		break;
	}
}

/**
 * @brief The AAGUID of the authenticator: its model, the same on every badge.
 *
 * @return SECURITY_KEY_CTAP_AAGUID_SIZE bytes.
 */
const uint8_t *security_key_ctap_aaguid(void)
{
	return security_key_ctap_aaguid_bytes;
}
