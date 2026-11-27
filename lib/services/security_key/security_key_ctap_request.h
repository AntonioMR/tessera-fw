/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the parameters of authenticatorMakeCredential and
 * authenticatorGetAssertion.
 *
 * The decoders read the CBOR parameters of a request (CTAP 2.1, sections 6.1 and 6.2) with zcbor,
 * which accepts definite and indefinite lengths. They check the types and the presence of the
 * required parameters, not their meaning: the command decides what a parameter or an option
 * means. Unknown parameters, unknown members of a map and credential types other than
 * "public-key" are skipped, as CTAP asks.
 *
 * The decoded parameters point into the request: it must stay unchanged while they are used. The
 * module keeps the request until its response is sent.
 */

#ifndef TESSERA_SECURITY_KEY_CTAP_REQUEST_H_
#define TESSERA_SECURITY_KEY_CTAP_REQUEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_ctap_codes.h"

/** Size of a client data hash: SHA-256. */
#define SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE 32U

/** Longest user handle (WebAuthn, user.id). */
#define SECURITY_KEY_CTAP_USER_ID_SIZE_MAX 64U

/**
 * Most credential descriptors of an allow or exclude list, announced in GetInfo
 * (maxCredentialCountInList): the host splits a longer list.
 */
#define SECURITY_KEY_CTAP_CREDENTIAL_LIST_MAX 16U

/** Bytes of a request: a byte or text string. */
struct security_key_ctap_bytes {
	/** First byte, in the request. NULL when absent. */
	const uint8_t *data;
	/** Number of bytes. */
	size_t size;
};

/** An option of the options map: absent, true or false. */
struct security_key_ctap_option {
	/** The option is in the map. */
	bool present;
	/** Its value, false when absent. */
	bool value;
};

/** The options map of a request (CTAP 2.1, sections 6.1 and 6.2). */
struct security_key_ctap_options {
	/** "rk": a discoverable credential (MakeCredential only). */
	struct security_key_ctap_option resident_key;
	/** "up": user presence. */
	struct security_key_ctap_option user_presence;
	/** "uv": user verification by the authenticator itself. */
	struct security_key_ctap_option user_verification;
};

/** The PIN/UV auth parameters of a request (CTAP 2.1, section 6.5). */
struct security_key_ctap_pin_auth {
	/** pinUvAuthParam: present, possibly with no byte. */
	bool parameter_present;
	/** pinUvAuthParam. */
	struct security_key_ctap_bytes parameter;
	/** pinUvAuthProtocol: present. */
	bool protocol_present;
	/** pinUvAuthProtocol. */
	uint32_t protocol;
};

/** A list of credential descriptors of type "public-key": their credential IDs. */
struct security_key_ctap_credential_list {
	/** Credential IDs. */
	struct security_key_ctap_bytes ids[SECURITY_KEY_CTAP_CREDENTIAL_LIST_MAX];
	/** Number of credential IDs. */
	size_t count;
};

/** Parameters of authenticatorMakeCredential. */
struct security_key_ctap_make_credential {
	/** clientDataHash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE bytes. */
	const uint8_t *client_data_hash;
	/** rp.id: the relying party identifier, a text. */
	struct security_key_ctap_bytes relying_party_id;
	/** user.id: the user handle, at most SECURITY_KEY_CTAP_USER_ID_SIZE_MAX bytes. */
	struct security_key_ctap_bytes user_id;
	/** pubKeyCredParams is present. */
	bool credential_parameters_present;
	/** pubKeyCredParams holds ES256 for type "public-key". */
	bool es256;
	/** excludeList. */
	struct security_key_ctap_credential_list exclude_list;
	/** extensions: present. Decoded by the extensions that the service answers. */
	struct security_key_ctap_bytes extensions;
	/** options. */
	struct security_key_ctap_options options;
	/** pinUvAuthParam and pinUvAuthProtocol. */
	struct security_key_ctap_pin_auth pin_auth;
	/** enterpriseAttestation: present. */
	bool enterprise_attestation;
};

/** Parameters of authenticatorGetAssertion. */
struct security_key_ctap_get_assertion {
	/** rpId: the relying party identifier, a text. */
	struct security_key_ctap_bytes relying_party_id;
	/** clientDataHash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE bytes. */
	const uint8_t *client_data_hash;
	/** allowList. */
	struct security_key_ctap_credential_list allow_list;
	/** extensions: present. Decoded by the extensions that the service answers. */
	struct security_key_ctap_bytes extensions;
	/** options. */
	struct security_key_ctap_options options;
	/** pinUvAuthParam and pinUvAuthProtocol. */
	struct security_key_ctap_pin_auth pin_auth;
};

/**
 * @brief Decode the parameters of authenticatorMakeCredential.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] request Decoded parameters, pointing into the parameters.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                   Decoded.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_CBOR         Not well-formed CBOR, or truncated.
 * @retval SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE A parameter or a member of the wrong type.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER    A required parameter or member is absent.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH       A client data hash of another size, or a
 *                                                       user handle longer than allowed.
 * @retval SECURITY_KEY_CTAP_STATUS_LIMIT_EXCEEDED       More credential descriptors than
 *                                                       SECURITY_KEY_CTAP_CREDENTIAL_LIST_MAX.
 */
enum security_key_ctap_status
security_key_ctap_decode_make_credential(const uint8_t *parameters, size_t size,
					 struct security_key_ctap_make_credential *request);

/**
 * @brief Decode the parameters of authenticatorGetAssertion.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] request Decoded parameters, pointing into the parameters.
 *
 * @return As security_key_ctap_decode_make_credential().
 */
enum security_key_ctap_status
security_key_ctap_decode_get_assertion(const uint8_t *parameters, size_t size,
				       struct security_key_ctap_get_assertion *request);

#endif /* TESSERA_SECURITY_KEY_CTAP_REQUEST_H_ */
