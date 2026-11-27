/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the parameters of authenticatorMakeCredential and
 * authenticatorGetAssertion.
 *
 * See security_key_ctap_request.h.
 *
 * Reference: CTAP 2.1, sections 6.1 (authenticatorMakeCredential), 6.2
 * (authenticatorGetAssertion) and 8.2 (status codes); WebAuthn level 2, section 5.8 (the
 * dictionaries of the relying party, the user, the credential parameters and descriptors).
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
 * zcbor_any_skip() of zcbor 0.9 checks the length of a string against the payload left before the
 * head of the string, not after it: a string that ends past the payload, by at most the size of
 * its head, is skipped and leaves the payload pointer past the end. The skip is checked again
 * here.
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
 * @brief Decode a member of the user map: "id", the others skipped.
 *
 * @param state Decoding state.
 * @param key Key of the member.
 * @param context The user handle.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_user_member(zcbor_state_t *state, const struct zcbor_string *key,
				      void *context)
{
	if (SECURITY_KEY_CTAP_REQUEST_TEXT_IS(key, "id")) {
		return security_key_ctap_request_bytes(state, context);
	}

	return security_key_ctap_request_skip(state);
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
 * @brief Keep the extensions map as it is, for the extensions that the service answers.
 *
 * @param state Decoding state.
 * @param[out] extensions The bytes of the map.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, SECURITY_KEY_CTAP_STATUS_CBOR_UNEXPECTED_TYPE for another
 *         item than a map, or the status of the failure.
 */
static enum security_key_ctap_status
security_key_ctap_request_extensions(zcbor_state_t *state,
				     struct security_key_ctap_bytes *extensions)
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
	extensions->data = start;
	extensions->size = (size_t)(state->payload - start);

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
		return security_key_ctap_request_text_map(
			state, security_key_ctap_request_user_member, &request->user_id);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_PARAMETERS:
		request->credential_parameters_present = true;
		return security_key_ctap_request_credential_parameters(state, &request->es256);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_EXCLUDE_LIST:
		return security_key_ctap_request_credential_list(state, &request->exclude_list);
	case SECURITY_KEY_CTAP_MAKE_CREDENTIAL_EXTENSIONS:
		return security_key_ctap_request_extensions(state, &request->extensions);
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
		return security_key_ctap_request_extensions(state, &request->extensions);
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
	    (request->user_id.data == NULL) || !request->credential_parameters_present) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}
	if (request->user_id.size > SECURITY_KEY_CTAP_USER_ID_SIZE_MAX) {
		return SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH;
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
