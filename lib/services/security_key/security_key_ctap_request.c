/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the parameters of authenticatorMakeCredential,
 * authenticatorGetAssertion, authenticatorClientPIN, authenticatorCredentialManagement and
 * authenticatorConfig.
 *
 * See security_key_ctap_request.h.
 *
 * Reference: CTAP 2.1, sections 6.1 (authenticatorMakeCredential), 6.2
 * (authenticatorGetAssertion), 6.5.5 (authenticatorClientPIN), 6.8
 * (authenticatorCredentialManagement), 6.11 (authenticatorConfig) and 8.2 (status codes); WebAuthn
 * level 2, section 5.8 (the dictionaries of the relying party, the user, the credential parameters
 * and descriptors); RFC 9053, section 7.1.1 (COSE key of type EC2).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>

#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"

/**
 * Backups of the decoding state: one per level of nesting, up to a member of a credential
 * descriptor in a list in the parameters map, and one spare.
 */
#define SECURITY_KEY_CTAP_REQUEST_BACKUP_COUNT 5

/** Keys of the parameters of authenticatorMakeCredential. */
enum security_key_ctap_make_credential_key {
	/** clientDataHash. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_CLIENT_DATA_HASH = 0x01,
	/** rp: the relying party. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_RELYING_PARTY = 0x02,
	/** user. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_USER = 0x03,
	/** pubKeyCredParams: the credential types and algorithms accepted. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_PARAMETERS = 0x04,
	/** excludeList. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_EXCLUDE_LIST = 0x05,
	/** extensions. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_EXTENSIONS = 0x06,
	/** options. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_OPTIONS = 0x07,
	/** pinUvAuthParam. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_PIN_AUTH_PARAMETER = 0x08,
	/** pinUvAuthProtocol. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_PIN_AUTH_PROTOCOL = 0x09,
	/** enterpriseAttestation. */
	SECURITY_KEY_CTAP_MAKE_CREDENTIAL_ENTERPRISE_ATTESTATION = 0x0A,
};

/** Keys of the parameters of authenticatorGetAssertion. */
enum security_key_ctap_get_assertion_key {
	/** rpId. */
	SECURITY_KEY_CTAP_GET_ASSERTION_RELYING_PARTY_ID = 0x01,
	/** clientDataHash. */
	SECURITY_KEY_CTAP_GET_ASSERTION_CLIENT_DATA_HASH = 0x02,
	/** allowList. */
	SECURITY_KEY_CTAP_GET_ASSERTION_ALLOW_LIST = 0x03,
	/** extensions. */
	SECURITY_KEY_CTAP_GET_ASSERTION_EXTENSIONS = 0x04,
	/** options. */
	SECURITY_KEY_CTAP_GET_ASSERTION_OPTIONS = 0x05,
	/** pinUvAuthParam. */
	SECURITY_KEY_CTAP_GET_ASSERTION_PIN_AUTH_PARAMETER = 0x06,
	/** pinUvAuthProtocol. */
	SECURITY_KEY_CTAP_GET_ASSERTION_PIN_AUTH_PROTOCOL = 0x07,
};

/** Keys of the parameters of authenticatorClientPIN. */
enum security_key_ctap_client_pin_key {
	/** pinUvAuthProtocol. */
	SECURITY_KEY_CTAP_CLIENT_PIN_PROTOCOL = 0x01,
	/** subCommand. */
	SECURITY_KEY_CTAP_CLIENT_PIN_SUBCOMMAND = 0x02,
	/** keyAgreement: the COSE key of the platform. */
	SECURITY_KEY_CTAP_CLIENT_PIN_KEY_AGREEMENT = 0x03,
	/** pinUvAuthParam. */
	SECURITY_KEY_CTAP_CLIENT_PIN_PARAMETER = 0x04,
	/** newPinEnc. */
	SECURITY_KEY_CTAP_CLIENT_PIN_NEW_PIN_ENCRYPTED = 0x05,
	/** pinHashEnc. */
	SECURITY_KEY_CTAP_CLIENT_PIN_PIN_HASH_ENCRYPTED = 0x06,
	/** permissions. */
	SECURITY_KEY_CTAP_CLIENT_PIN_PERMISSIONS = 0x09,
	/** rpId. */
	SECURITY_KEY_CTAP_CLIENT_PIN_RELYING_PARTY_ID = 0x0A,
};

/** Keys of the parameters of authenticatorConfig. */
enum security_key_ctap_config_key {
	/** subCommand. */
	SECURITY_KEY_CTAP_CONFIG_SUBCOMMAND = 0x01,
	/** subCommandParams. */
	SECURITY_KEY_CTAP_CONFIG_SUBCOMMAND_PARAMETERS = 0x02,
	/** pinUvAuthProtocol. */
	SECURITY_KEY_CTAP_CONFIG_PIN_AUTH_PROTOCOL = 0x03,
	/** pinUvAuthParam. */
	SECURITY_KEY_CTAP_CONFIG_PIN_AUTH_PARAMETER = 0x04,
};

/**
 * @brief Status of a failed zcbor call: a wrong type, or anything else.
 *
 * @param state Decoding state.
 *
 * @return SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE or SECURITY_KEY_CTAP_STATUS_INVALID_CBOR.
 */
static enum security_key_ctap_status security_key_ctap_request_error(zcbor_state_t *state)
{
	return (zcbor_pop_error(state) == ZCBOR_ERR_WRONG_TYPE)
		       ? SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE
		       : SECURITY_KEY_CTAP_STATUS_INVALID_CBOR;
}

/**
 * @brief Tell whether a decoded text is a literal.
 *
 * @param text Decoded text.
 * @param literal Literal, without its terminating NUL in its size.
 * @param size Size of the literal.
 *
 * @retval true  Same bytes.
 * @retval false Different.
 */
static bool security_key_ctap_request_text_is(const struct zcbor_string *text, const char *literal,
					      size_t size)
{
	return (text->len == size) && (memcmp(text->value, literal, size) == 0);
}

/**
 * @brief Tell whether a decoded text is a string literal.
 *
 * @param text Decoded text.
 * @param literal String literal.
 */
#define SECURITY_KEY_CTAP_REQUEST_TEXT_IS(text, literal)                                           \
	security_key_ctap_request_text_is((text), (literal), sizeof(literal) - 1U)

/**
 * @brief Decode a byte string.
 *
 * @param state Decoding state.
 * @param[out] bytes Its bytes.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_bytes(zcbor_state_t *state, struct security_key_ctap_bytes *bytes)
{
	struct zcbor_string string = {0};

	if (!zcbor_bstr_decode(state, &string)) {
		return security_key_ctap_request_error(state);
	}
	bytes->data = string.value;
	bytes->size = string.len;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Decode a text string.
 *
 * @param state Decoding state.
 * @param[out] bytes Its bytes, UTF-8 not checked.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_text(zcbor_state_t *state, struct security_key_ctap_bytes *bytes)
{
	struct zcbor_string string = {0};

	if (!zcbor_tstr_decode(state, &string)) {
		return security_key_ctap_request_error(state);
	}
	bytes->data = string.value;
	bytes->size = string.len;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Decode a client data hash: a byte string of SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE.
 *
 * @param state Decoding state.
 * @param[out] hash Its bytes.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH, or the status of
 *         the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_client_data_hash(zcbor_state_t *state, const uint8_t **hash)
{
	struct security_key_ctap_bytes bytes = {0};
	const enum security_key_ctap_status status = security_key_ctap_request_bytes(state, &bytes);

	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}
	if (bytes.size != SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE) {
		return SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH;
	}
	*hash = bytes.data;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Skip a value: a member of a map or an item of an array that the service does not use.
 *
 * zcbor_any_skip() of zcbor 0.9.1 checks the length of a string against the payload left before
 * the head of the string, not after it: a string that ends past the payload, by at most the size
 * of its head, is skipped and leaves the payload pointer past the end. The skip is checked again
 * here. Fixed in zcbor 0.9.2 (nordicsemi/zcbor#594): this check can go when the SDK updates zcbor.
 *
 * @param state Decoding state.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status security_key_ctap_request_skip(zcbor_state_t *state)
{
	if (!zcbor_any_skip(state, NULL)) {
		return security_key_ctap_request_error(state);
	}

	return (state->payload <= state->payload_end) ? SECURITY_KEY_CTAP_STATUS_OK
						      : SECURITY_KEY_CTAP_STATUS_INVALID_CBOR;
}

/**
 * @brief Decode a map with text keys, giving each member to a function.
 *
 * @param state Decoding state.
 * @param member Decodes the value of a member, or skips it: called with the key.
 * @param context Context of the function.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, the status of the failure, or the status of the function.
 */
static enum security_key_ctap_status security_key_ctap_request_text_map(
	zcbor_state_t *state,
	enum security_key_ctap_status (*member)(zcbor_state_t *state,
						const struct zcbor_string *key, void *context),
	void *context)
{
	if (!zcbor_map_start_decode(state)) {
		return security_key_ctap_request_error(state);
	}

	while (!zcbor_array_at_end(state)) {
		struct zcbor_string key = {0};
		enum security_key_ctap_status status;

		if (!zcbor_tstr_decode(state, &key)) {
			return security_key_ctap_request_error(state);
		}
		status = member(state, &key, context);
		if (status != SECURITY_KEY_CTAP_STATUS_OK) {
			return status;
		}
	}

	return zcbor_map_end_decode(state) ? SECURITY_KEY_CTAP_STATUS_OK
					   : security_key_ctap_request_error(state);
}

/** What a credential descriptor or a credential parameters map holds. */
struct security_key_ctap_request_entry {
	/** "type" is present. */
	bool type_present;
	/** "type" is "public-key". */
	bool public_key;
	/** "id" of a descriptor, or NULL. */
	struct security_key_ctap_bytes id;
	/** "alg" of a parameters map is present. */
	bool algorithm_present;
	/** "alg" of a parameters map. */
	int64_t algorithm;
};

/**
 * @brief Decode a member of the relying party map: "id", the others skipped.
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param context The relying party identifier.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_relying_party_member(zcbor_state_t *state, const struct zcbor_string *key,
					       void *context)
{
	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "id")) {
		return security_key_ctap_request_text(state, context);
	}

	return security_key_ctap_request_skip(state);
}

/**
 * @brief Decode a member of the user map: "id", "name" and "displayName", the others skipped.
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param context The user, struct security_key_ctap_user.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_user_member(zcbor_state_t *state, const struct zcbor_string *key,
				      void *context)
{
	struct security_key_ctap_user *const user = context;

	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "id")) {
		return security_key_ctap_request_bytes(state, &user->id);
	}
	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "name")) {
		return security_key_ctap_request_text(state, &user->name);
	}
	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "displayName")) {
		return security_key_ctap_request_text(state, &user->display_name);
	}

	return security_key_ctap_request_skip(state);
}

/**
 * @brief Decode a user map: "id" is required, of at most SECURITY_KEY_CTAP_USER_ID_SIZE_MAX bytes.
 *
 * @param state Decoding state.
 * @param[out] user The user.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, MISSING_PARAMETER without "id", INVALID_LENGTH for a
 *         longer "id", or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_user(zcbor_state_t *state, struct security_key_ctap_user *user)
{
	const enum security_key_ctap_status status = security_key_ctap_request_text_map(
		state, security_key_ctap_request_user_member, user);

	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}
	if (user->id.data == NULL) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	return (user->id.size > SECURITY_KEY_CTAP_USER_ID_SIZE_MAX)
		       ? SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH
		       : SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Decode a member of a credential descriptor or of a credential parameters map: "type",
 * "id" and "alg", the others skipped.
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param context The entry, struct security_key_ctap_request_entry.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_entry_member(zcbor_state_t *state, const struct zcbor_string *key,
				       void *context)
{
	struct security_key_ctap_request_entry *const entry = context;

	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "type")) {
		struct zcbor_string type = {0};

		if (!zcbor_tstr_decode(state, &type)) {
			return security_key_ctap_request_error(state);
		}
		entry->type_present = true;
		entry->public_key = SECURITY_KEY_CTAP_REQUEST_TEXT_IS(&type, "public-key");
		return SECURITY_KEY_CTAP_STATUS_OK;
	}
	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "id")) {
		return security_key_ctap_request_bytes(state, &entry->id);
	}
	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "alg")) {
		if (!zcbor_int64_decode(state, &entry->algorithm)) {
			return security_key_ctap_request_error(state);
		}
		entry->algorithm_present = true;
		return SECURITY_KEY_CTAP_STATUS_OK;
	}

	return security_key_ctap_request_skip(state);
}

/**
 * @brief Decode the array of credential parameters: whether it holds ES256 for "public-key".
 *
 * Each item needs "type" and "alg". Items of another type or algorithm are skipped.
 *
 * @param state Decoding state.
 * @param[out] es256 The array holds ES256 for "public-key".
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER, or the status
 *         of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_credential_parameters(zcbor_state_t *state, bool *es256)
{
	if (!zcbor_list_start_decode(state)) {
		return security_key_ctap_request_error(state);
	}

	while (!zcbor_array_at_end(state)) {
		struct security_key_ctap_request_entry entry = {0};
		const enum security_key_ctap_status status = security_key_ctap_request_text_map(
			state, security_key_ctap_request_entry_member, &entry);

		if (status != SECURITY_KEY_CTAP_STATUS_OK) {
			return status;
		}
		if (!entry.type_present || !entry.algorithm_present) {
			return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
		}
		if (entry.public_key && (entry.algorithm == SECURITY_KEY_CTAP_ALGORITHM_ES256)) {
			*es256 = true;
		}
	}

	return zcbor_list_end_decode(state) ? SECURITY_KEY_CTAP_STATUS_OK
					    : security_key_ctap_request_error(state);
}

/**
 * @brief Decode a list of credential descriptors: the IDs of those of type "public-key".
 *
 * Each descriptor needs "type" and "id". Descriptors of another type are skipped.
 *
 * @param state Decoding state.
 * @param[out] list The credential IDs.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER,
 *         SECURITY_KEY_CTAP_STATUS_LIMIT_EXCEEDED, or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_credential_list(zcbor_state_t *state,
					  struct security_key_ctap_credential_list *list)
{
	if (!zcbor_list_start_decode(state)) {
		return security_key_ctap_request_error(state);
	}

	list->count = 0U;
	while (!zcbor_array_at_end(state)) {
		struct security_key_ctap_request_entry entry = {0};
		const enum security_key_ctap_status status = security_key_ctap_request_text_map(
			state, security_key_ctap_request_entry_member, &entry);

		if (status != SECURITY_KEY_CTAP_STATUS_OK) {
			return status;
		}
		if (!entry.type_present || (entry.id.data == NULL)) {
			return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
		}
		if (!entry.public_key) {
			continue;
		}
		if (list->count == SECURITY_KEY_CTAP_CREDENTIAL_LIST_MAX) {
			return SECURITY_KEY_CTAP_STATUS_LIMIT_EXCEEDED;
		}
		list->ids[list->count] = entry.id;
		list->count++;
	}

	return zcbor_list_end_decode(state) ? SECURITY_KEY_CTAP_STATUS_OK
					    : security_key_ctap_request_error(state);
}

/**
 * @brief Decode a member of the options map: "rk", "up" and "uv", the others skipped.
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param context The options, struct security_key_ctap_options.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_option_member(zcbor_state_t *state, const struct zcbor_string *key,
					void *context)
{
	struct security_key_ctap_options *const options = context;
	struct security_key_ctap_option *option;

	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "rk")) {
		option = &options->resident_key;
	} else if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "up")) {
		option = &options->user_presence;
	} else if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "uv")) {
		option = &options->user_verification;
	} else {
		return security_key_ctap_request_skip(state);
	}

	if (!zcbor_bool_decode(state, &option->value)) {
		return security_key_ctap_request_error(state);
	}
	option->present = true;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Keep a map as it is: the extensions, for the extensions that the service answers, or the
 * parameters of a subcommand, for the tag that covers them.
 *
 * @param state Decoding state.
 * @param[out] map The bytes of the map.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE for another
 *         item than a map, or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_raw_map(zcbor_state_t *state, struct security_key_ctap_bytes *map)
{
	const uint8_t *const start = state->payload;
	enum security_key_ctap_status status;

	if ((start >= state->payload_end) || (ZCBOR_MAJOR_TYPE(*start) != ZCBOR_MAJOR_TYPE_MAP)) {
		return (start >= state->payload_end)
			       ? SECURITY_KEY_CTAP_STATUS_INVALID_CBOR
			       : SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE;
	}
	status = security_key_ctap_request_skip(state);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}
	map->data = start;
	map->size = (size_t)(state->payload - start);

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Decode pinUvAuthParam (a byte string, possibly empty) or pinUvAuthProtocol (an unsigned
 * integer).
 *
 * @param state Decoding state.
 * @param pin_auth The PIN/UV auth parameters.
 * @param protocol Decode pinUvAuthProtocol instead of pinUvAuthParam.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_pin_auth(zcbor_state_t *state,
				   struct security_key_ctap_pin_auth *pin_auth, bool protocol)
{
	if (protocol) {
		if (!zcbor_uint32_decode(state, &pin_auth->protocol)) {
			return security_key_ctap_request_error(state);
		}
		pin_auth->protocol_present = true;
		return SECURITY_KEY_CTAP_STATUS_OK;
	}

	pin_auth->parameter_present = true;

	return security_key_ctap_request_bytes(state, &pin_auth->parameter);
}

/**
 * @brief Decode one parameter of authenticatorMakeCredential.
 *
 * @param state Decoding state.
 * @param key Key of the parameter.
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status security_key_ctap_request_make_credential_parameter(
	zcbor_state_t *state, uint32_t key, struct security_key_ctap_make_credential *request)
{
	switch (key) {
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_CLIENT_DATA_HASH:
		return security_key_ctap_request_client_data_hash(state,
								  &request->client_data_hash);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_RELYING_PARTY:
		return security_key_ctap_request_text_map(
			state, security_key_ctap_request_relying_party_member,
			&request->relying_party_id);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_USER:
		return security_key_ctap_request_user(state, &request->user);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_PARAMETERS:
		request->credential_parameters_present = true;
		return security_key_ctap_request_credential_parameters(state, &request->es256);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_EXCLUDE_LIST:
		return security_key_ctap_request_credential_list(state, &request->exclude_list);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_EXTENSIONS:
		return security_key_ctap_request_raw_map(state, &request->extensions);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_OPTIONS:
		return security_key_ctap_request_text_map(
			state, security_key_ctap_request_option_member, &request->options);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_PIN_AUTH_PARAMETER:
		return security_key_ctap_request_pin_auth(state, &request->pin_auth, false);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_PIN_AUTH_PROTOCOL:
		return security_key_ctap_request_pin_auth(state, &request->pin_auth, true);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_ENTERPRISE_ATTESTATION:
		request->enterprise_attestation = true;
		return security_key_ctap_request_skip(state);
	default:
		return security_key_ctap_request_skip(state);
	}
}

/**
 * @brief Decode one parameter of authenticatorGetAssertion.
 *
 * @param state Decoding state.
 * @param key Key of the parameter.
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_get_assertion_parameter(zcbor_state_t *state, uint32_t key,
						  struct security_key_ctap_get_assertion *request)
{
	switch (key) {
	case SECURITY_KEY_CTAP_GET_ASSERTION_RELYING_PARTY_ID:
		return security_key_ctap_request_text(state, &request->relying_party_id);
	case SECURITY_KEY_CTAP_GET_ASSERTION_CLIENT_DATA_HASH:
		return security_key_ctap_request_client_data_hash(state,
								  &request->client_data_hash);
	case SECURITY_KEY_CTAP_GET_ASSERTION_ALLOW_LIST:
		return security_key_ctap_request_credential_list(state, &request->allow_list);
	case SECURITY_KEY_CTAP_GET_ASSERTION_EXTENSIONS:
		return security_key_ctap_request_raw_map(state, &request->extensions);
	case SECURITY_KEY_CTAP_GET_ASSERTION_OPTIONS:
		return security_key_ctap_request_text_map(
			state, security_key_ctap_request_option_member, &request->options);
	case SECURITY_KEY_CTAP_GET_ASSERTION_PIN_AUTH_PARAMETER:
		return security_key_ctap_request_pin_auth(state, &request->pin_auth, false);
	case SECURITY_KEY_CTAP_GET_ASSERTION_PIN_AUTH_PROTOCOL:
		return security_key_ctap_request_pin_auth(state, &request->pin_auth, true);
	default:
		return security_key_ctap_request_skip(state);
	}
}

/** What the keyAgreement COSE key holds. */
struct security_key_ctap_request_cose_key {
	/** kty is present. */
	bool key_type_present;
	/** kty. */
	int64_t key_type;
	/** crv is present. */
	bool curve_present;
	/** crv. */
	int64_t curve;
	/** x. NULL data when absent. */
	struct security_key_ctap_bytes x;
	/** y. NULL data when absent. */
	struct security_key_ctap_bytes y;
};

/**
 * @brief Decode one member of a COSE key: kty, crv, x and y, the others skipped.
 *
 * @param state Decoding state.
 * @param label Label of the member.
 * @param key The COSE key.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_cose_key_member(zcbor_state_t *state, int64_t label,
					  struct security_key_ctap_request_cose_key *key)
{
	switch (label) {
	case SECURITY_KEY_CTAP_COSE_KEY_TYPE:
		if (!zcbor_int64_decode(state, &key->key_type)) {
			return security_key_ctap_request_error(state);
		}
		key->key_type_present = true;
		return SECURITY_KEY_CTAP_STATUS_OK;
	case SECURITY_KEY_CTAP_COSE_CURVE:
		if (!zcbor_int64_decode(state, &key->curve)) {
			return security_key_ctap_request_error(state);
		}
		key->curve_present = true;
		return SECURITY_KEY_CTAP_STATUS_OK;
	case SECURITY_KEY_CTAP_COSE_X:
		return security_key_ctap_request_bytes(state, &key->x);
	case SECURITY_KEY_CTAP_COSE_Y:
		return security_key_ctap_request_bytes(state, &key->y);
	default:
		return security_key_ctap_request_skip(state);
	}
}

/**
 * @brief Decode the keyAgreement COSE key into an uncompressed P-256 public key.
 *
 * @param state Decoding state.
 * @param[out] public_key Public key, SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE bytes: 0x04, X, Y.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER,
 *         SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER, or the status of the failure.
 */
static enum security_key_ctap_status security_key_ctap_request_cose_key(zcbor_state_t *state,
									uint8_t *public_key)
{
	struct security_key_ctap_request_cose_key key = {0};

	if (!zcbor_map_start_decode(state)) {
		return security_key_ctap_request_error(state);
	}

	while (!zcbor_array_at_end(state)) {
		int64_t label;
		enum security_key_ctap_status status;

		if (!zcbor_int64_decode(state, &label)) {
			return security_key_ctap_request_error(state);
		}
		status = security_key_ctap_request_cose_key_member(state, label, &key);
		if (status != SECURITY_KEY_CTAP_STATUS_OK) {
			return status;
		}
	}

	if (!zcbor_map_end_decode(state)) {
		return security_key_ctap_request_error(state);
	}
	if (!key.key_type_present || !key.curve_present || (key.x.data == NULL) ||
	    (key.y.data == NULL)) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}
	if ((key.key_type != SECURITY_KEY_CTAP_COSE_KEY_TYPE_EC2) ||
	    (key.curve != SECURITY_KEY_CTAP_COSE_CURVE_P256) ||
	    (key.x.size != SECURITY_KEY_CTAP_COORDINATE_SIZE) ||
	    (key.y.size != SECURITY_KEY_CTAP_COORDINATE_SIZE)) {
		return SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}

	public_key[0] = SECURITY_KEY_CTAP_PUBLIC_KEY_UNCOMPRESSED;
	(void)memcpy(&public_key[1], key.x.data, SECURITY_KEY_CTAP_COORDINATE_SIZE);
	(void)memcpy(&public_key[1U + SECURITY_KEY_CTAP_COORDINATE_SIZE], key.y.data,
		     SECURITY_KEY_CTAP_COORDINATE_SIZE);

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Decode one parameter of authenticatorClientPIN.
 *
 * @param state Decoding state.
 * @param key Key of the parameter.
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_client_pin_parameter(zcbor_state_t *state, uint32_t key,
					       struct security_key_ctap_client_pin *request)
{
	switch (key) {
	case SECURITY_KEY_CTAP_CLIENT_PIN_PROTOCOL:
		if (!zcbor_uint32_decode(state, &request->protocol)) {
			return security_key_ctap_request_error(state);
		}
		request->protocol_present = true;
		return SECURITY_KEY_CTAP_STATUS_OK;
	case SECURITY_KEY_CTAP_CLIENT_PIN_SUBCOMMAND:
		if (!zcbor_uint32_decode(state, &request->subcommand)) {
			return security_key_ctap_request_error(state);
		}
		request->subcommand_present = true;
		return SECURITY_KEY_CTAP_STATUS_OK;
	case SECURITY_KEY_CTAP_CLIENT_PIN_KEY_AGREEMENT:
		request->key_agreement_present = true;
		return security_key_ctap_request_cose_key(state, request->key_agreement);
	case SECURITY_KEY_CTAP_CLIENT_PIN_PARAMETER:
		request->parameter_present = true;
		return security_key_ctap_request_bytes(state, &request->parameter);
	case SECURITY_KEY_CTAP_CLIENT_PIN_NEW_PIN_ENCRYPTED:
		return security_key_ctap_request_bytes(state, &request->new_pin_encrypted);
	case SECURITY_KEY_CTAP_CLIENT_PIN_PIN_HASH_ENCRYPTED:
		return security_key_ctap_request_bytes(state, &request->pin_hash_encrypted);
	case SECURITY_KEY_CTAP_CLIENT_PIN_PERMISSIONS:
		if (!zcbor_uint32_decode(state, &request->permissions)) {
			return security_key_ctap_request_error(state);
		}
		request->permissions_present = true;
		return SECURITY_KEY_CTAP_STATUS_OK;
	case SECURITY_KEY_CTAP_CLIENT_PIN_RELYING_PARTY_ID:
		return security_key_ctap_request_text(state, &request->relying_party_id);
	default:
		return security_key_ctap_request_skip(state);
	}
}

/** Keys of subCommandParams of authenticatorCredentialManagement. */
enum security_key_ctap_credential_management_key {
	/** rpIDHash. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_RELYING_PARTY_ID_HASH = 0x01,
	/** credentialID: a credential descriptor. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_CREDENTIAL_ID = 0x02,
	/** user. */
	SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_USER = 0x03,
};

/**
 * @brief Decode a credential descriptor: "type" and "id" are required.
 *
 * @param state Decoding state.
 * @param[out] id The ID of the descriptor.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, MISSING_PARAMETER, or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_descriptor(zcbor_state_t *state, struct security_key_ctap_bytes *id)
{
	struct security_key_ctap_request_entry entry = {0};
	const enum security_key_ctap_status status = security_key_ctap_request_text_map(
		state, security_key_ctap_request_entry_member, &entry);

	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}
	if (!entry.type_present || (entry.id.data == NULL)) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}
	*id = entry.id;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Decode one member of subCommandParams of authenticatorCredentialManagement.
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_management_member(zcbor_state_t *state, uint32_t key,
					    struct security_key_ctap_credential_management *request)
{
	struct security_key_ctap_bytes hash = {0};
	enum security_key_ctap_status status;

	switch (key) {
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_RELYING_PARTY_ID_HASH:
		status = security_key_ctap_request_bytes(state, &hash);
		if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
		    (hash.size != SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE)) {
			status = SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH;
		}
		request->relying_party_id_hash = hash.data;
		return status;
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_CREDENTIAL_ID:
		return security_key_ctap_request_descriptor(state, &request->credential_id);
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_USER:
		request->user_present = true;
		return security_key_ctap_request_user(state, &request->user);
	default:
		return security_key_ctap_request_skip(state);
	}
}

/**
 * @brief Decode one parameter of authenticatorConfig.
 *
 * @param state Decoding state.
 * @param key Key of the parameter.
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_config_parameter(zcbor_state_t *state, uint32_t key,
					   struct security_key_ctap_config *request)
{
	switch (key) {
	case SECURITY_KEY_CTAP_CONFIG_SUBCOMMAND:
		if (!zcbor_uint32_decode(state, &request->subcommand)) {
			return security_key_ctap_request_error(state);
		}
		request->subcommand_present = true;
		return SECURITY_KEY_CTAP_STATUS_OK;
	case SECURITY_KEY_CTAP_CONFIG_SUBCOMMAND_PARAMETERS:
		return security_key_ctap_request_raw_map(state, &request->subcommand_parameters);
	case SECURITY_KEY_CTAP_CONFIG_PIN_AUTH_PROTOCOL:
		return security_key_ctap_request_pin_auth(state, &request->pin_auth, true);
	case SECURITY_KEY_CTAP_CONFIG_PIN_AUTH_PARAMETER:
		return security_key_ctap_request_pin_auth(state, &request->pin_auth, false);
	default:
		return security_key_ctap_request_skip(state);
	}
}

/**
 * @brief Decode a parameters map with unsigned integer keys, giving each parameter to a function.
 *
 * @param parameters CBOR parameters.
 * @param size Size of the parameters.
 * @param parameter Decodes one parameter: called with the key.
 * @param request Parameters of the command, given to the function.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER for no
 *         parameters, the status of the failure, or the status of the function.
 */
static enum security_key_ctap_status security_key_ctap_request_parameters(
	const uint8_t *parameters, size_t size,
	enum security_key_ctap_status (*parameter)(zcbor_state_t *state, uint32_t key,
						   void *request),
	void *request)
{
	enum security_key_ctap_status status = SECURITY_KEY_CTAP_STATUS_OK;

	if (size == 0U) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	ZCBOR_STATE_D(state, SECURITY_KEY_CTAP_REQUEST_BACKUP_COUNT, parameters, size, 1, 0);

	if (!zcbor_map_start_decode(state)) {
		return security_key_ctap_request_error(state);
	}

	while ((status == SECURITY_KEY_CTAP_STATUS_OK) && !zcbor_array_at_end(state)) {
		uint32_t key;

		if (!zcbor_uint32_decode(state, &key)) {
			return security_key_ctap_request_error(state);
		}
		status = parameter(state, key, request);
	}

	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	return zcbor_map_end_decode(state) ? SECURITY_KEY_CTAP_STATUS_OK
					   : security_key_ctap_request_error(state);
}

/**
 * @brief Decode one parameter of authenticatorMakeCredential, with the signature of
 * security_key_ctap_request_parameters().
 *
 * @param state Decoding state.
 * @param key Key of the parameter.
 * @param request struct security_key_ctap_make_credential.
 *
 * @return As security_key_ctap_request_make_credential_parameter().
 */
static enum security_key_ctap_status
security_key_ctap_request_make_credential_entry(zcbor_state_t *state, uint32_t key, void *request)
{
	return security_key_ctap_request_make_credential_parameter(state, key, request);
}

/**
 * @brief Decode one parameter of authenticatorGetAssertion, with the signature of
 * security_key_ctap_request_parameters().
 *
 * @param state Decoding state.
 * @param key Key of the parameter.
 * @param request struct security_key_ctap_get_assertion.
 *
 * @return As security_key_ctap_request_get_assertion_parameter().
 */
static enum security_key_ctap_status
security_key_ctap_request_get_assertion_entry(zcbor_state_t *state, uint32_t key, void *request)
{
	return security_key_ctap_request_get_assertion_parameter(state, key, request);
}

/**
 * @brief Decode one parameter of authenticatorClientPIN, with the signature of
 * security_key_ctap_request_parameters().
 *
 * @param state Decoding state.
 * @param key Key of the parameter.
 * @param request struct security_key_ctap_client_pin.
 *
 * @return As security_key_ctap_request_client_pin_parameter().
 */
static enum security_key_ctap_status
security_key_ctap_request_client_pin_entry(zcbor_state_t *state, uint32_t key, void *request)
{
	return security_key_ctap_request_client_pin_parameter(state, key, request);
}

/**
 * @brief Decode one parameter of authenticatorConfig, with the signature of
 * security_key_ctap_request_parameters().
 *
 * @param state Decoding state.
 * @param key Key of the parameter.
 * @param request struct security_key_ctap_config.
 *
 * @return As security_key_ctap_request_config_parameter().
 */
static enum security_key_ctap_status
security_key_ctap_request_config_entry(zcbor_state_t *state, uint32_t key, void *request)
{
	return security_key_ctap_request_config_parameter(state, key, request);
}

/**
 * @brief Decode one member of subCommandParams of authenticatorCredentialManagement, with the
 * signature of security_key_ctap_request_parameters().
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param request struct security_key_ctap_credential_management.
 *
 * @return As security_key_ctap_request_management_member().
 */
static enum security_key_ctap_status
security_key_ctap_request_management_entry(zcbor_state_t *state, uint32_t key, void *request)
{
	return security_key_ctap_request_management_member(state, key, request);
}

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
					 struct security_key_ctap_make_credential *request)
{
	enum security_key_ctap_status status;

	(void)memset(request, 0, sizeof(*request));

	status = security_key_ctap_request_parameters(
		parameters, size, security_key_ctap_request_make_credential_entry, request);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	if ((request->client_data_hash == NULL) || (request->relying_party_id.data == NULL) ||
	    (request->user.id.data == NULL) || !request->credential_parameters_present) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	return SECURITY_KEY_CTAP_STATUS_OK;
}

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
				       struct security_key_ctap_get_assertion *request)
{
	enum security_key_ctap_status status;

	(void)memset(request, 0, sizeof(*request));

	status = security_key_ctap_request_parameters(
		parameters, size, security_key_ctap_request_get_assertion_entry, request);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	if ((request->client_data_hash == NULL) || (request->relying_party_id.data == NULL)) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	return SECURITY_KEY_CTAP_STATUS_OK;
}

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
				    struct security_key_ctap_client_pin *request)
{
	enum security_key_ctap_status status;

	(void)memset(request, 0, sizeof(*request));

	status = security_key_ctap_request_parameters(
		parameters, size, security_key_ctap_request_client_pin_entry, request);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	return request->subcommand_present ? SECURITY_KEY_CTAP_STATUS_OK
					   : SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
}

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
				struct security_key_ctap_config *request)
{
	enum security_key_ctap_status status;

	(void)memset(request, 0, sizeof(*request));

	status = security_key_ctap_request_parameters(
		parameters, size, security_key_ctap_request_config_entry, request);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	return request->subcommand_present ? SECURITY_KEY_CTAP_STATUS_OK
					   : SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
}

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
	struct security_key_ctap_credential_management *request)
{
	/* The same keys as authenticatorConfig: subCommand, subCommandParams, protocol, tag. */
	struct security_key_ctap_config outer;
	enum security_key_ctap_status status;

	(void)memset(request, 0, sizeof(*request));

	status = security_key_ctap_decode_config(parameters, size, &outer);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}
	request->subcommand_present = outer.subcommand_present;
	request->subcommand = outer.subcommand;
	request->subcommand_parameters = outer.subcommand_parameters;
	request->pin_auth = outer.pin_auth;

	if (outer.subcommand_parameters.data == NULL) {
		return SECURITY_KEY_CTAP_STATUS_OK;
	}

	return security_key_ctap_request_parameters(
		outer.subcommand_parameters.data, outer.subcommand_parameters.size,
		security_key_ctap_request_management_entry, request);
}

/** Keys of the hmac-secret input of authenticatorGetAssertion. */
enum security_key_ctap_hmac_secret_key {
	/** keyAgreement. */
	SECURITY_KEY_CTAP_HMAC_SECRET_KEY_AGREEMENT = 0x01,
	/** saltEnc. */
	SECURITY_KEY_CTAP_HMAC_SECRET_SALT_ENCRYPTED = 0x02,
	/** saltAuth. */
	SECURITY_KEY_CTAP_HMAC_SECRET_SALT_AUTHENTICATION = 0x03,
	/** pinUvAuthProtocol. */
	SECURITY_KEY_CTAP_HMAC_SECRET_PROTOCOL = 0x04,
};

/**
 * @brief Decode a map with text keys from its bytes: the extensions of a request.
 *
 * @param map The bytes of the map.
 * @param member Decodes the value of a member, or skips it: called with the key.
 * @param context Context of the function.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or the status of the failure.
 */
static enum security_key_ctap_status security_key_ctap_request_extension_map(
	const struct security_key_ctap_bytes *map,
	enum security_key_ctap_status (*member)(zcbor_state_t *state,
						const struct zcbor_string *key, void *context),
	void *context)
{
	ZCBOR_STATE_D(state, SECURITY_KEY_CTAP_REQUEST_BACKUP_COUNT, map->data, map->size, 1, 0);

	return security_key_ctap_request_text_map(state, member, context);
}

/**
 * @brief Decode a member of the extensions of authenticatorMakeCredential.
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param context The inputs, struct security_key_ctap_make_credential_extensions.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_make_credential_extension(zcbor_state_t *state,
						    const struct zcbor_string *key, void *context)
{
	struct security_key_ctap_make_credential_extensions *const inputs = context;
	uint32_t level = 0U;

	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "credProtect")) {
		if (!zcbor_uint32_decode(state, &level)) {
			return security_key_ctap_request_error(state);
		}
		inputs->cred_protect = ((level >= SECURITY_KEY_CTAP_CRED_PROTECT_OPTIONAL) &&
					(level <= SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED))
					       ? level
					       : 0U;
		return SECURITY_KEY_CTAP_STATUS_OK;
	}
	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "hmac-secret")) {
		if (!zcbor_bool_decode(state, &inputs->hmac_secret)) {
			return security_key_ctap_request_error(state);
		}
		return SECURITY_KEY_CTAP_STATUS_OK;
	}

	return security_key_ctap_request_skip(state);
}

/**
 * @brief Copy a byte string, refused when longer than its room.
 *
 * @param state Decoding state.
 * @param[out] copy Copy.
 * @param room Size of the copy.
 * @param[out] size Size of the byte string.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, INVALID_PARAMETER for a longer one, or the status of the
 *         failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_copy(zcbor_state_t *state, uint8_t *copy, size_t room, size_t *size)
{
	struct security_key_ctap_bytes bytes = {0};
	const enum security_key_ctap_status status = security_key_ctap_request_bytes(state, &bytes);

	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}
	if (bytes.size > room) {
		return SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}
	(void)memcpy(copy, bytes.data, bytes.size);
	*size = bytes.size;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Decode the hmac-secret input of authenticatorGetAssertion: a map with integer keys.
 *
 * @param state Decoding state.
 * @param[out] input The input.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, MISSING_PARAMETER, INVALID_PARAMETER, or the status of the
 *         failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_hmac_secret(zcbor_state_t *state,
				      struct security_key_ctap_hmac_secret_input *input)
{
	bool key_agreement = false;
	bool salt_encrypted = false;
	bool salt_authentication = false;
	enum security_key_ctap_status status = SECURITY_KEY_CTAP_STATUS_OK;

	if (!zcbor_map_start_decode(state)) {
		return security_key_ctap_request_error(state);
	}

	while ((status == SECURITY_KEY_CTAP_STATUS_OK) && !zcbor_array_at_end(state)) {
		uint32_t key;

		if (!zcbor_uint32_decode(state, &key)) {
			return security_key_ctap_request_error(state);
		}
		switch (key) {
		case SECURITY_KEY_CTAP_HMAC_SECRET_KEY_AGREEMENT:
			key_agreement = true;
			status = security_key_ctap_request_cose_key(state, input->key_agreement);
			break;
		case SECURITY_KEY_CTAP_HMAC_SECRET_SALT_ENCRYPTED:
			salt_encrypted = true;
			status = security_key_ctap_request_copy(state, input->salt_encrypted,
								sizeof(input->salt_encrypted),
								&input->salt_encrypted_size);
			break;
		case SECURITY_KEY_CTAP_HMAC_SECRET_SALT_AUTHENTICATION:
			salt_authentication = true;
			status = security_key_ctap_request_copy(state, input->salt_authentication,
								sizeof(input->salt_authentication),
								&input->salt_authentication_size);
			break;
		case SECURITY_KEY_CTAP_HMAC_SECRET_PROTOCOL:
			if (!zcbor_uint32_decode(state, &input->protocol)) {
				return security_key_ctap_request_error(state);
			}
			input->protocol_present = true;
			break;
		default:
			status = security_key_ctap_request_skip(state);
			break;
		}
	}
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}
	if (!zcbor_map_end_decode(state)) {
		return security_key_ctap_request_error(state);
	}

	return (key_agreement && salt_encrypted && salt_authentication)
		       ? SECURITY_KEY_CTAP_STATUS_OK
		       : SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
}

/**
 * @brief Decode a member of the extensions of authenticatorGetAssertion.
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param context The input, struct security_key_ctap_hmac_secret_input.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_get_assertion_extension(zcbor_state_t *state,
						  const struct zcbor_string *key, void *context)
{
	struct security_key_ctap_hmac_secret_input *const input = context;

	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "hmac-secret")) {
		input->present = true;
		return security_key_ctap_request_hmac_secret(state, input);
	}

	return security_key_ctap_request_skip(state);
}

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
	struct security_key_ctap_make_credential_extensions *inputs)
{
	(void)memset(inputs, 0, sizeof(*inputs));
	if (extensions->data == NULL) {
		return SECURITY_KEY_CTAP_STATUS_OK;
	}

	return security_key_ctap_request_extension_map(
		extensions, security_key_ctap_request_make_credential_extension, inputs);
}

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
enum security_key_ctap_status
security_key_ctap_decode_get_assertion_extensions(const struct security_key_ctap_bytes *extensions,
						  struct security_key_ctap_hmac_secret_input *input)
{
	enum security_key_ctap_status status;

	(void)memset(input, 0, sizeof(*input));
	if (extensions->data == NULL) {
		return SECURITY_KEY_CTAP_STATUS_OK;
	}

	status = security_key_ctap_request_extension_map(
		extensions, security_key_ctap_request_get_assertion_extension, input);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		(void)memset(input, 0, sizeof(*input));
	}

	return status;
}
