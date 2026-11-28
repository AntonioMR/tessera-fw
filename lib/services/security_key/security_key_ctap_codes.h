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

/** Size of rpIdHash: SHA-256 of the relying party identifier. */
#define SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE 32U

/** Size of a P-256 coordinate. */
#define SECURITY_KEY_CTAP_COORDINATE_SIZE 32U

/** First byte of an uncompressed P-256 public key. */
#define SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED 0x04U

/** Size of an uncompressed P-256 public key: 0x04, X, Y (the PSA export format). */
#define SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE (1U + (2U * SECURITY_KEY_CTAP_COORDINATE_SIZE))

/** PIN/UV auth protocol one: pinUvAuthProtocol 1 of CTAP 2.1. */
#define SECURITY_KEY_CTAP_PIN_PROTOCOL_ONE 1U

/** PIN/UV auth protocol two: pinUvAuthProtocol 2 of CTAP 2.1, the preferred one. */
#define SECURITY_KEY_CTAP_PIN_PROTOCOL_TWO 2U

/** credProtect level userVerificationOptional: the default. */
#define SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL 1U

/** credProtect level userVerificationOptionalWithCredentialIDList. */
#define SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL_WITH_ID_LIST 2U

/** credProtect level userVerificationRequired. */
#define SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED 3U

/** COSE algorithm ES256: ECDSA with SHA-256 on P-256 (RFC 9053). */
#define SECURITY_KEY_CTAP_ALGORITHM_ES256 (-7)

/** COSE algorithm ECDH-ES+HKDF-256: the key agreement key of the PIN/UV auth protocols. */
#define SECURITY_KEY_CTAP_ALGORITHM_ECDH_ES_HKDF_256 (-25)

/** COSE key parameter kty: the key type (RFC 9052). */
#define SECURITY_KEY_CTAP_COSE_KEY_TYPE 1

/** COSE key parameter alg: the algorithm. */
#define SECURITY_KEY_CTAP_COSE_ALGORITHM 3

/** COSE key parameter crv of an EC2 key: the curve. */
#define SECURITY_KEY_CTAP_COSE_CURVE (-1)

/** COSE key parameter x of an EC2 key. */
#define SECURITY_KEY_CTAP_COSE_X (-2)

/** COSE key parameter y of an EC2 key. */
#define SECURITY_KEY_CTAP_COSE_Y (-3)

/** COSE key type EC2: elliptic curve with x and y coordinates. */
#define SECURITY_KEY_CTAP_COSE_KEY_TYPE_EC2 2

/** COSE curve P-256. */
#define SECURITY_KEY_CTAP_COSE_CURVE_P256 1

/** Permission of a pinUvAuthToken: authenticatorMakeCredential (mc). */
#define SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL 0x01U

/** Permission of a pinUvAuthToken: authenticatorGetAssertion (ga). */
#define SECURITY_KEY_CTAP_PERMISSION_GET_ASSERTION 0x02U

/** Permission of a pinUvAuthToken: authenticatorCredentialManagement (cm). */
#define SECURITY_KEY_CTAP_PERMISSION_CREDENTIAL_MANAGEMENT 0x04U

/** Permission of a pinUvAuthToken: authenticatorBioEnrollment (be). */
#define SECURITY_KEY_CTAP_PERMISSION_BIO_ENROLLMENT 0x08U

/** Permission of a pinUvAuthToken: authenticatorLargeBlobs write (lbw). */
#define SECURITY_KEY_CTAP_PERMISSION_LARGE_BLOB_WRITE 0x10U

/** Permission of a pinUvAuthToken: authenticatorConfig (acfg). */
#define SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG 0x20U

/** Subcommands of authenticatorClientPIN (CTAP 2.1, section 6.5.5). */
enum security_key_ctap_client_pin_subcommand {
	/** getPINRetries. */
	SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_RETRIES = 0x01,
	/** getKeyAgreement. */
	SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT = 0x02,
	/** setPIN. */
	SECURITY_KEY_CTAP_CLIENT_PIN_SET_PIN = 0x03,
	/** changePIN. */
	SECURITY_KEY_CTAP_CLIENT_PIN_CHANGE_PIN = 0x04,
	/** getPinToken: the token of CTAP 2.0, with the permissions mc and ga. */
	SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN = 0x05,
	/** getPinUvAuthTokenUsingUvWithPermissions: built-in user verification, not supported. */
	SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_UV = 0x06,
	/** getUVRetries: built-in user verification, not supported. */
	SECURITY_KEY_CTAP_CLIENT_PIN_GET_UV_RETRIES = 0x07,
	/** getPinUvAuthTokenUsingPinWithPermissions. */
	SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN = 0x09,
};

/** Subcommands of authenticatorCredentialManagement (CTAP 2.1, section 6.8). */
enum security_key_ctap_credential_management_subcommand {
	/** getCredsMetadata: the count of discoverable credentials, and of the free records. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA = 0x01,
	/** enumerateRPsBegin: the first relying party. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_BEGIN = 0x02,
	/** enumerateRPsGetNextRP: the next relying party. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT = 0x03,
	/** enumerateCredentialsBegin: the first credential of a relying party. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN = 0x04,
	/** enumerateCredentialsGetNextCredential: the next credential. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT = 0x05,
	/** deleteCredential. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL = 0x06,
	/** updateUserInformation: the user names of a credential. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_UPDATE_USER = 0x07,
};

/** Subcommands of authenticatorConfig (CTAP 2.1, section 6.11). */
enum security_key_ctap_config_subcommand {
	/** enableEnterpriseAttestation: not supported. */
	SECURITY_KEY_CTAP_CONFIG_ENABLE_ENTERPRISE_ATTESTATION = 0x01,
	/** toggleAlwaysUv. */
	SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV = 0x02,
	/** setMinPINLength: not supported. */
	SECURITY_KEY_CTAP_CONFIG_SET_MIN_PIN_LENGTH = 0x03,
	/** vendorPrototype: not supported. */
	SECURITY_KEY_CTAP_CONFIG_VENDOR_PROTOTYPE = 0xFF,
};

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
	/** No room for a new discoverable credential. */
	SECURITY_KEY_CTAP_STATUS_KEY_STORE_FULL = 0x28,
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
	/** The PIN does not match. */
	SECURITY_KEY_CTAP_STATUS_PIN_INVALID = 0x31,
	/** No retry is left: only a reset unblocks the PIN. */
	SECURITY_KEY_CTAP_STATUS_PIN_BLOCKED = 0x32,
	/** The tag of the PIN/UV auth parameter does not match. */
	SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID = 0x33,
	/** Too many wrong PINs in a row: the authenticator must be power-cycled. */
	SECURITY_KEY_CTAP_STATUS_PIN_AUTH_BLOCKED = 0x34,
	/** The request needs a PIN, and no PIN is set. */
	SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET = 0x35,
	/** The request needs a pinUvAuthToken. */
	SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED = 0x36,
	/** The new PIN breaks the PIN policy: too short, or too long. */
	SECURITY_KEY_CTAP_STATUS_PIN_POLICY_VIOLATION = 0x37,
	/** A subcommand that the authenticator does not support. */
	SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND = 0x3E,
	/** The token lacks the permission of the request, or a permission is not supported. */
	SECURITY_KEY_CTAP_STATUS_UNAUTHORIZED_PERMISSION = 0x40,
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
