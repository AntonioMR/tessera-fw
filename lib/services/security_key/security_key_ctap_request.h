/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the parameters of authenticatorMakeCredential,
 * authenticatorGetAssertion, authenticatorClientPIN, authenticatorCredentialManagement and
 * authenticatorConfig.
 *
 * The decoders read the CBOR parameters of a request (CTAP 2.1, sections 6.1, 6.2, 6.5.5, 6.8 and
 * 6.11) with zcbor,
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

/** A user: user.id, user.name and user.displayName (WebAuthn level 2, section 5.4.3). */
struct security_key_ctap_user {
	/** id: the user handle, at most SECURITY_KEY_CTAP_USER_ID_SIZE_MAX bytes. */
	struct security_key_ctap_bytes id;
	/** name, a text. NULL data when absent. */
	struct security_key_ctap_bytes name;
	/** displayName, a text. NULL data when absent. */
	struct security_key_ctap_bytes display_name;
};

/** Longest saltEnc of hmac-secret: the IV of protocol two, then two salts. */
#define SECURITY_KEY_CTAP_HMAC_SECRET_SALT_ENCRYPTED_SIZE_MAX (16U + 64U)

/** Longest saltAuth of hmac-secret: the tag of protocol two. */
#define SECURITY_KEY_CTAP_HMAC_SECRET_SALT_AUTHENTICATION_SIZE_MAX 32U

/** Extension inputs of authenticatorMakeCredential that the service answers. */
struct security_key_ctap_make_credential_extensions {
	/** credProtect: SECURITY_KEY_CTAP_CRED_PROTECT_* level, 0 when absent or unknown. */
	uint32_t cred_protect;
	/** hmac-secret: true. */
	bool hmac_secret;
};

/**
 * The hmac-secret input of authenticatorGetAssertion (CTAP 2.1, section 12.5), copied: the next
 * assertions of a series use it after the request is gone.
 */
struct security_key_ctap_hmac_secret_input {
	/** The extension is present. */
	bool present;
	/** keyAgreement: the public key of the platform, 0x04, X, Y. */
	uint8_t key_agreement[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	/** saltEnc. */
	uint8_t salt_encrypted[SECURITY_KEY_CTAP_HMAC_SECRET_SALT_ENCRYPTED_SIZE_MAX];
	/** Size of saltEnc. */
	size_t salt_encrypted_size;
	/** saltAuth. */
	uint8_t salt_authentication[SECURITY_KEY_CTAP_HMAC_SECRET_SALT_AUTHENTICATION_SIZE_MAX];
	/** Size of saltAuth. */
	size_t salt_authentication_size;
	/** pinUvAuthProtocol: present. */
	bool protocol_present;
	/** pinUvAuthProtocol. */
	uint32_t protocol;
};

/** Parameters of authenticatorMakeCredential. */
struct security_key_ctap_make_credential {
	/** clientDataHash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE bytes. */
	const uint8_t *client_data_hash;
	/** rp.id: the relying party identifier, a text. */
	struct security_key_ctap_bytes relying_party_id;
	/** user: id, name and displayName. */
	struct security_key_ctap_user user;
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

/** Parameters of authenticatorClientPIN. */
struct security_key_ctap_client_pin {
	/** pinUvAuthProtocol: present. */
	bool protocol_present;
	/** pinUvAuthProtocol. */
	uint32_t protocol;
	/** subCommand: present. */
	bool subcommand_present;
	/** subCommand, enum security_key_ctap_client_pin_subcommand or another value. */
	uint32_t subcommand;
	/** keyAgreement: present, a COSE key of P-256. */
	bool key_agreement_present;
	/** keyAgreement: the public key of the platform, 0x04, X, Y. */
	uint8_t key_agreement[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	/** pinUvAuthParam: present, possibly with no byte. */
	bool parameter_present;
	/** pinUvAuthParam. */
	struct security_key_ctap_bytes parameter;
	/** newPinEnc: the new PIN, padded and encrypted. NULL data when absent. */
	struct security_key_ctap_bytes new_pin_encrypted;
	/** pinHashEnc: the hash of the current PIN, encrypted. NULL data when absent. */
	struct security_key_ctap_bytes pin_hash_encrypted;
	/** permissions: present. */
	bool permissions_present;
	/** permissions: the SECURITY_KEY_CTAP_PERMISSION_* bits asked for the token. */
	uint32_t permissions;
	/** rpId: the relying party that the token is bound to, a text. NULL data when absent. */
	struct security_key_ctap_bytes relying_party_id;
};

/** Parameters of authenticatorConfig. */
struct security_key_ctap_config {
	/** subCommand: present. */
	bool subcommand_present;
	/** subCommand, enum security_key_ctap_config_subcommand or another value. */
	uint32_t subcommand;
	/** subCommandParams: the bytes of the map, as the tag covers them. NULL data when absent.
	 */
	struct security_key_ctap_bytes subcommand_parameters;
	/** pinUvAuthParam and pinUvAuthProtocol. */
	struct security_key_ctap_pin_auth pin_auth;
};

/** Parameters of authenticatorCredentialManagement. */
struct security_key_ctap_credential_management {
	/** subCommand: present. */
	bool subcommand_present;
	/** subCommand, enum security_key_ctap_credential_management_subcommand or another value. */
	uint32_t subcommand;
	/** subCommandParams: the bytes of the map, as the tag covers them. NULL data when absent.
	 */
	struct security_key_ctap_bytes subcommand_parameters;
	/** rpIDHash of subCommandParams, of 32 bytes, or NULL. */
	const uint8_t *relying_party_id_hash;
	/** credentialID of subCommandParams: the ID of a descriptor. NULL data when absent. */
	struct security_key_ctap_bytes credential_id;
	/** user of subCommandParams: present. */
	bool user_present;
	/** user of subCommandParams. */
	struct security_key_ctap_user user;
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

/**
 * @brief Decode the parameters of authenticatorClientPIN.
 *
 * Only subCommand is required here: the subcommand decides which other parameters it needs. The
 * keyAgreement map needs kty EC2, crv P-256, and x and y of SECURITY_KEY_CTAP_COORDINATE_SIZE
 * bytes; its other members, alg among them, are skipped. Whether the point is on the curve is
 * checked by the key agreement.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] request Decoded parameters, pointing into the parameters but for keyAgreement.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                   Decoded.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_CBOR         Not well-formed CBOR, or truncated.
 * @retval SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE A parameter or a member of the wrong type.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER    No subCommand, or a keyAgreement without
 *                                                       kty, crv, x or y.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER    A keyAgreement of another key type or
 *                                                       curve, or a coordinate of another size.
 */
enum security_key_ctap_status
security_key_ctap_decode_client_pin(const uint8_t *parameters, size_t size,
				    struct security_key_ctap_client_pin *request);

/**
 * @brief Decode the parameters of authenticatorConfig.
 *
 * Only subCommand is required here. subCommandParams is kept as it is, a map.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] request Decoded parameters, pointing into the parameters.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                   Decoded.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_CBOR         Not well-formed CBOR, or truncated.
 * @retval SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE A parameter of the wrong type.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER    No subCommand.
 */
enum security_key_ctap_status
security_key_ctap_decode_config(const uint8_t *parameters, size_t size,
				struct security_key_ctap_config *request);

/**
 * @brief Decode the parameters of authenticatorCredentialManagement.
 *
 * Only subCommand is required here: the subcommand decides which members of subCommandParams it
 * needs. subCommandParams is kept as it is, and its members are decoded.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] request Decoded parameters, pointing into the parameters.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                   Decoded.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_CBOR         Not well-formed CBOR, or truncated.
 * @retval SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE A parameter or a member of the wrong type.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER    No subCommand, or a credential descriptor
 *                                                       or a user without its required members.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH       An rpIDHash of another size, or a user
 *                                                       handle longer than allowed.
 */
enum security_key_ctap_status security_key_ctap_decode_credential_management(
	const uint8_t *parameters, size_t size,
	struct security_key_ctap_credential_management *request);

/**
 * @brief Decode the extension inputs of authenticatorMakeCredential: credProtect and hmac-secret,
 * the others skipped.
 *
 * A credProtect level other than 1 to 3 is ignored.
 *
 * @param extensions The extensions map of the request; NULL data when absent.
 * @param[out] inputs Decoded inputs.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or the status of the failure.
 */
enum security_key_ctap_status security_key_ctap_decode_make_credential_extensions(
	const struct security_key_ctap_bytes *extensions,
	struct security_key_ctap_make_credential_extensions *inputs);

/**
 * @brief Decode the extension inputs of authenticatorGetAssertion: hmac-secret, the others
 * skipped.
 *
 * hmac-secret needs keyAgreement, saltEnc and saltAuth; saltEnc and saltAuth longer than the
 * protocols give them are refused here, the rest after the user presence.
 *
 * @param extensions The extensions map of the request; NULL data when absent.
 * @param[out] input Decoded and copied input.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                Decoded.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER A member of hmac-secret is absent.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER saltEnc or saltAuth too long, or a
 *                                                    keyAgreement that is not a P-256 key.
 * @retval other                                      The status of a CBOR failure.
 */
enum security_key_ctap_status security_key_ctap_decode_get_assertion_extensions(
	const struct security_key_ctap_bytes *extensions,
	struct security_key_ctap_hmac_secret_input *input);

#endif /* TESSERA_SECURITY_KEY_CTAP_REQUEST_H_ */
