/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the CTAP 2 commands.
 *
 * A CTAP 2 request is a command byte followed by its parameters in CBOR; the response is a status
 * byte followed, on success, by its result in CBOR (CTAP 2.1, section 6). A command runs in one
 * or two steps: security_key_ctap_start() answers it at once, or asks the caller for the user
 * presence first. The caller then asks the application for a confirmation on a button, and gives
 * its outcome to security_key_ctap_continue(), which answers the command.
 *
 * Pure code: no user presence is asked here, nothing is sent.
 *
 * Commands answered: authenticatorGetInfo and authenticatorSelection.
 */

#ifndef TESSERA_SECURITY_KEY_CTAP_H_
#define TESSERA_SECURITY_KEY_CTAP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Size of the AAGUID of the authenticator. */
#define SECURITY_KEY_CTAP_AAGUID_SIZE 16U

/** COSE algorithm ES256: ECDSA with SHA-256 on P-256 (RFC 9053). */
#define SECURITY_KEY_CTAP_ALGORITHM_ES256 (-7)

/** Commands of CTAP 2.1 (section 6), in the first byte of a request. */
enum security_key_ctap_command {
	/** authenticatorMakeCredential: registration. */
	SECURITY_KEY_CTAP_COMMAND_MAKE_CREDENTIAL = 0x01,
	/** authenticatorGetAssertion: authentication. */
	SECURITY_KEY_CTAP_COMMAND_GET_ASSERTION = 0x02,
	/** authenticatorGetInfo: versions, options and limits of the authenticator. */
	SECURITY_KEY_CTAP_COMMAND_GET_INFO = 0x04,
	/** authenticatorClientPIN: PIN and PIN/UV auth tokens. */
	SECURITY_KEY_CTAP_COMMAND_CLIENT_PIN = 0x06,
	/** authenticatorReset: erase every credential and the PIN. */
	SECURITY_KEY_CTAP_COMMAND_RESET = 0x07,
	/** authenticatorGetNextAssertion: next assertion of a GetAssertion. */
	SECURITY_KEY_CTAP_COMMAND_GET_NEXT_ASSERTION = 0x08,
	/** authenticatorCredentialManagement: discoverable credentials. */
	SECURITY_KEY_CTAP_COMMAND_CREDENTIAL_MANAGEMENT = 0x0A,
	/** authenticatorSelection: the user selects this authenticator among several. */
	SECURITY_KEY_CTAP_COMMAND_SELECTION = 0x0B,
	/** authenticatorConfig: settings of the authenticator. */
	SECURITY_KEY_CTAP_COMMAND_CONFIG = 0x0D,
};

/** Status codes of CTAP 2.1 (section 8.2), in the first byte of a response. */
enum security_key_ctap_status {
	/** Success. */
	SECURITY_KEY_CTAP_STATUS_OK = 0x00,
	/** The command is not known or not supported. */
	SECURITY_KEY_CTAP_STATUS_INVALID_COMMAND = 0x01,
	/** A parameter is not valid. */
	SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER = 0x02,
	/** The length of the request is not valid. */
	SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH = 0x03,
	/** The authenticator is busy: the host retries after a short delay. */
	SECURITY_KEY_CTAP_STATUS_CHANNEL_BUSY = 0x06,
	/** A parameter or a member of the wrong CBOR type. */
	SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE = 0x11,
	/** The parameters are not well-formed CBOR. */
	SECURITY_KEY_CTAP_STATUS_INVALID_CBOR = 0x12,
	/** A required parameter or member is absent. */
	SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER = 0x14,
	/** A limit of the authenticator is exceeded, such as the length of a credential list. */
	SECURITY_KEY_CTAP_STATUS_LIMIT_EXCEEDED = 0x15,
	/** A credential of the exclude list is on the authenticator. */
	SECURITY_KEY_CTAP_STATUS_CREDENTIAL_EXCLUDED = 0x19,
	/** No algorithm of the request is supported. */
	SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_ALGORITHM = 0x26,
	/** The user denied the request. */
	SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED = 0x27,
	/** An option that the authenticator does not support. */
	SECURITY_KEY_CTAP_STATUS_UNSUPPORTED_OPTION = 0x2B,
	/** An option that is not valid for the request. */
	SECURITY_KEY_CTAP_STATUS_INVALID_OPTION = 0x2C,
	/** The host cancelled the request. */
	SECURITY_KEY_CTAP_STATUS_KEEPALIVE_CANCEL = 0x2D,
	/** No credential of the request is on the authenticator. */
	SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS = 0x2E,
	/** The user did not act in time. */
	SECURITY_KEY_CTAP_STATUS_USER_ACTION_TIMEOUT = 0x2F,
	/** The request is not allowed now. */
	SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED = 0x30,
	/** The request needs a PIN, and no PIN is set. */
	SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET = 0x35,
	/** Other error. */
	SECURITY_KEY_CTAP_STATUS_OTHER = 0x7F,
};

/** Outcome of the user presence asked for by a command. */
enum security_key_ctap_presence {
	/** The user confirmed it. */
	SECURITY_KEY_CTAP_PRESENCE_CONFIRMED,
	/** The user rejected it. */
	SECURITY_KEY_CTAP_PRESENCE_REJECTED,
	/** The user did not answer within the confirmation timeout. */
	SECURITY_KEY_CTAP_PRESENCE_TIMED_OUT,
	/** The badge cancelled it: it left Run or changed power source. */
	SECURITY_KEY_CTAP_PRESENCE_CANCELLED,
	/** Another confirmation was pending: the request was not asked. */
	SECURITY_KEY_CTAP_PRESENCE_BUSY,
	/** The host cancelled the request. */
	SECURITY_KEY_CTAP_PRESENCE_HOST_CANCELLED,
};

/** Next step of a command. */
enum security_key_ctap_step {
	/** The response is written: send it. */
	SECURITY_KEY_CTAP_STEP_RESPOND,
	/**
	 * Ask for the user presence, then give its outcome to security_key_ctap_continue(), which
	 * writes the response.
	 */
	SECURITY_KEY_CTAP_STEP_USER_PRESENCE,
};

/** The command that waits for the user presence. */
struct security_key_ctap_context {
	/** Longest request and response, announced in GetInfo. */
	size_t message_size_max;
	/** Command of the request that waits, 0 without one. */
	uint8_t command;
};

/**
 * @brief Prepare a context.
 *
 * @param[out] context Context.
 * @param message_size_max Longest request and response, at least 1024.
 */
void security_key_ctap_init(struct security_key_ctap_context *context, size_t message_size_max);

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
						    size_t *response_length);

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
				size_t response_size, size_t *response_length);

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
				 size_t *length);

/**
 * @brief The AAGUID of the authenticator: its model, the same on every badge.
 *
 * @return SECURITY_KEY_CTAP_AAGUID_SIZE bytes.
 */
const uint8_t *security_key_ctap_aaguid(void);

#endif /* TESSERA_SECURITY_KEY_CTAP_H_ */
