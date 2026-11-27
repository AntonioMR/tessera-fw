/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the codes of CTAP 2 and the identity of the model.
 *
 * Shared by the decoders, the encoders and the commands.
 */

#ifndef TESSERA_SECURITY_KEY_CTAP_CODES_H_
#define TESSERA_SECURITY_KEY_CTAP_CODES_H_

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

/**
 * @brief The AAGUID of the authenticator: its model, the same on every badge.
 *
 * @return SECURITY_KEY_CTAP_AAGUID_SIZE bytes.
 */
const uint8_t *security_key_ctap_aaguid(void);

#endif /* TESSERA_SECURITY_KEY_CTAP_CODES_H_ */
