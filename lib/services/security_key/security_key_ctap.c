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
 * Reference: CTAP 2.1, sections 6.4 (authenticatorGetInfo), 6.9 (authenticatorSelection) and 8
 * (message encoding and status codes).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include "security_key_cbor.h"
#include "security_key_ctap.h"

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
	/** Transports. */
	SECURITY_KEY_CTAP_INFO_TRANSPORTS = 0x09,
	/** Algorithms of the credentials. */
	SECURITY_KEY_CTAP_INFO_ALGORITHMS = 0x0A,
};

/** COSE algorithm ES256: ECDSA with SHA-256 on P-256 (RFC 9053). */
#define SECURITY_KEY_CTAP_ALGORITHM_ES256 (-7)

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
 * the texts shorter first, then by their bytes ("rk", "up", "plat"; "alg", "type").
 *
 * @param message_size_max Longest request and response.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_info(size_t message_size_max, uint8_t *buffer, size_t size,
				 size_t *length)
{
	struct security_key_cbor_writer writer;

	security_key_cbor_writer_init(&writer, buffer, size);
	security_key_cbor_start_map(&writer, 6U);

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_VERSIONS);
	security_key_cbor_start_array(&writer, 2U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "FIDO_2_0");
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "FIDO_2_1");

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_AAGUID);
	security_key_cbor_put_bytes(&writer, security_key_ctap_aaguid_bytes,
				    sizeof(security_key_ctap_aaguid_bytes));

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_OPTIONS);
	security_key_cbor_start_map(&writer, 3U);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "rk");
	security_key_cbor_put_bool(&writer, false);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "up");
	security_key_cbor_put_bool(&writer, true);
	SECURITY_KEY_CBOR_PUT_TEXT_LITERAL(&writer, "plat");
	security_key_cbor_put_bool(&writer, false);

	security_key_cbor_put_unsigned(&writer, SECURITY_KEY_CTAP_INFO_MAX_MESSAGE_SIZE);
	security_key_cbor_put_unsigned(&writer, message_size_max);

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

	return security_key_cbor_finish(&writer, length);
}

/**
 * @brief Answer GetInfo.
 *
 * @param context Context.
 * @param parameters_length Length of the parameters: GetInfo has none.
 * @param[out] response Response.
 * @param response_size Size of the response buffer.
 * @param[out] response_length Length of the response.
 */
static void security_key_ctap_get_info(const struct security_key_ctap_context *context,
				       size_t parameters_length, uint8_t *response,
				       size_t response_size, size_t *response_length)
{
	size_t length = 0U;

	if (parameters_length != 0U) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH, response,
					      response_length);
		return;
	}

	if (security_key_ctap_write_info(context->message_size_max, &response[1],
					 response_size - 1U, &length) != 0) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_OTHER, response,
					      response_length);
		return;
	}

	response[0] = (uint8_t)SECURITY_KEY_CTAP_STATUS_OK;
	*response_length = 1U + length;
}

/**
 * @brief Prepare a context.
 *
 * @param[out] context Context.
 * @param message_size_max Longest request and response, at least 1024.
 */
void security_key_ctap_init(struct security_key_ctap_context *context, size_t message_size_max)
{
	context->message_size_max = message_size_max;
	context->command = 0U;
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
	context->command = 0U;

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
		context->command = request[0];
		return SECURITY_KEY_CTAP_STEP_USER_PRESENCE;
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
	const uint8_t command = context->command;

	ARG_UNUSED(response_size);
	context->command = 0U;

	if (command != (uint8_t)SECURITY_KEY_CTAP_COMMAND_SELECTION) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_OTHER, response,
					      response_length);
		return;
	}

	if (presence == SECURITY_KEY_CTAP_PRESENCE_CONFIRMED) {
		security_key_ctap_status_only(SECURITY_KEY_CTAP_STATUS_OK, response,
					      response_length);
		return;
	}

	security_key_ctap_status_only(security_key_ctap_presence_status(presence), response,
				      response_length);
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
