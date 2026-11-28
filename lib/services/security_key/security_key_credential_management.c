/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: authenticatorCredentialManagement.
 *
 * See security_key_credential_management.h. Everything runs on the module queue.
 *
 * Reference: CTAP 2.1, sections 6.8 (authenticatorCredentialManagement) to 6.8.7 (truncation of
 * relying party identifiers).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include "security_key_client_pin.h"
#include "security_key_credential.h"
#include "security_key_credential_management.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"
#include "security_key_resident.h"
#include "security_key_store.h"

/** The message that a tag covers: the subcommand, then subCommandParams. */
static uint8_t security_key_credential_management_message
	[1U + SECURITY_KEY_CREDENTIAL_MANAGEMENT_PARAMETERS_SIZE_MAX];

/**
 * @brief Status of a use of the FIDO area, and the health of the secure element.
 *
 * @param context Context: healthy on success, faulty for -EIO and -EBADMSG.
 * @param error 0, or an error number.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or OTHER.
 */
static enum security_key_ctap_status
security_key_credential_management_store(struct security_key_ctap_context *context, int error)
{
	if (error == 0) {
		context->health = SECURITY_KEY_CTAP_HEALTH_HEALTHY;
		return SECURITY_KEY_CTAP_STATUS_OK;
	}
	if ((error == -EIO) || (error == -EBADMSG)) {
		context->health = SECURITY_KEY_CTAP_HEALTH_FAULTY;
	}

	return SECURITY_KEY_CTAP_STATUS_OTHER;
}

/**
 * @brief Verify the tag of a subcommand with the token.
 *
 * @param request Parameters, subCommandParams of at most
 *        SECURITY_KEY_CREDENTIAL_MANAGEMENT_PARAMETERS_SIZE_MAX bytes.
 * @param relying_party_id_hash rpIdHash of the credentials of the subcommand, or NULL for every
 *        relying party.
 *
 * @return As security_key_client_pin_verify_management().
 */
static enum security_key_ctap_status security_key_credential_management_verify(
	const struct security_key_ctap_credential_management *request,
	const uint8_t *relying_party_id_hash)
{
	uint8_t *const message = security_key_credential_management_message;
	const size_t parameters_size = request->subcommand_parameters.size;

	message[0] = (uint8_t)request->subcommand;
	if (request->subcommand_parameters.data != NULL) {
		(void)memcpy(&message[1], request->subcommand_parameters.data, parameters_size);
	}

	return security_key_client_pin_verify_management(
		&request->pin_auth, message, 1U + parameters_size, relying_party_id_hash);
}

/**
 * @brief The user of a credential, as a result gives it: its id, and its names when it has some.
 *
 * @param resident Discoverable credential.
 * @param[out] user User.
 */
static void security_key_credential_management_user(const struct security_key_resident *resident,
						    struct security_key_ctap_user_entity *user)
{
	(void)memset(user, 0, sizeof(*user));
	user->id = resident->user_id;
	user->id_size = resident->user_id_size;
	if (resident->user_name_size != 0U) {
		user->name = resident->user_name;
		user->name_size = resident->user_name_size;
	}
	if (resident->user_display_name_size != 0U) {
		user->display_name = resident->user_display_name;
		user->display_name_size = resident->user_display_name_size;
	}
}

/**
 * @brief Answer getCredsMetadata.
 *
 * @param context Context.
 * @param request Parameters.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status security_key_credential_management_metadata(
	struct security_key_ctap_context *context,
	const struct security_key_ctap_credential_management *request, uint8_t *result,
	size_t result_size, size_t *result_length)
{
	uint8_t indices[SECURITY_KEY_STORE_RECORD_COUNT];
	size_t count = 0U;
	enum security_key_ctap_status status =
		security_key_credential_management_verify(request, NULL);

	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_credential_management_store(
			context,
			security_key_resident_list(NULL, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED,
						   indices, &count));
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (security_key_ctap_write_credentials_metadata(
		     count, SECURITY_KEY_STORE_RECORD_COUNT - count, result, result_size,
		     result_length) != 0)) {
		status = SECURITY_KEY_CTAP_STATUS_OTHER;
	}

	return status;
}

/**
 * @brief Write the next relying party of the enumeration.
 *
 * @param context Context, an enumeration of the relying parties open.
 * @param total totalRPs, 0 to leave it out.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status
security_key_credential_management_next_relying_party(struct security_key_ctap_context *context,
						      size_t total, uint8_t *result,
						      size_t result_size, size_t *result_length)
{
	struct security_key_ctap_enumeration *const enumeration = &context->enumeration;
	struct security_key_resident resident;
	enum security_key_ctap_status status = security_key_credential_management_store(
		context,
		security_key_resident_read(enumeration->indices[enumeration->next], &resident));

	enumeration->next++;
	enumeration->last_ms = k_uptime_get();
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (security_key_ctap_write_managed_relying_party(
		     resident.relying_party_id, resident.relying_party_id_size,
		     resident.relying_party_id_hash, total, result, result_size,
		     result_length) != 0)) {
		status = SECURITY_KEY_CTAP_STATUS_OTHER;
	}

	return status;
}

/**
 * @brief Write the next credential of the enumeration, with its public key.
 *
 * @param context Context, an enumeration of the credentials of a relying party open.
 * @param total totalCredentials, 0 to leave it out.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status
security_key_credential_management_next_credential(struct security_key_ctap_context *context,
						   size_t total, uint8_t *result,
						   size_t result_size, size_t *result_length)
{
	struct security_key_ctap_enumeration *const enumeration = &context->enumeration;
	struct security_key_resident resident;
	struct security_key_ctap_user_entity user;
	uint8_t public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	int error = security_key_resident_read(enumeration->indices[enumeration->next], &resident);

	enumeration->next++;
	enumeration->last_ms = k_uptime_get();
	if (error == 0) {
		error = security_key_credential_open_hash(resident.relying_party_id_hash,
							  &context->relying_party);
	}
	if (error == 0) {
		error = security_key_credential_public_key(&context->relying_party, resident.id,
							   public_key);
		security_key_credential_close(&context->relying_party);
	}
	if (error != 0) {
		return security_key_credential_management_store(context, error);
	}
	context->health = SECURITY_KEY_CTAP_HEALTH_HEALTHY;

	security_key_credential_management_user(&resident, &user);

	return (security_key_ctap_write_managed_credential(
			&user, resident.id, sizeof(resident.id), public_key, total,
			security_key_credential_protection(resident.id), result, result_size,
			result_length) == 0)
		       ? SECURITY_KEY_CTAP_STATUS_OK
		       : SECURITY_KEY_CTAP_STATUS_OTHER;
}

/**
 * @brief Answer enumerateRPsBegin: list one record of each relying party, then write the first.
 *
 * @param context Context.
 * @param request Parameters.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status security_key_credential_management_relying_parties(
	struct security_key_ctap_context *context,
	const struct security_key_ctap_credential_management *request, uint8_t *result,
	size_t result_size, size_t *result_length)
{
	struct security_key_ctap_enumeration *const enumeration = &context->enumeration;
	uint8_t hashes[SECURITY_KEY_STORE_RECORD_COUNT]
		      [SECURITY_KEY_CTAP_RELYING_PARTY_ID_HASH_SIZE];
	uint8_t indices[SECURITY_KEY_STORE_RECORD_COUNT];
	struct security_key_resident resident;
	size_t count = 0U;
	enum security_key_ctap_status status =
		security_key_credential_management_verify(request, NULL);

	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_credential_management_store(
			context,
			security_key_resident_list(NULL, SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED,
						   indices, &count));
	}

	enumeration->count = 0U;
	for (size_t index = 0U; (status == SECURITY_KEY_CTAP_STATUS_OK) && (index < count);
	     index++) {
		bool seen = false;

		status = security_key_credential_management_store(
			context, security_key_resident_read(indices[index], &resident));
		for (size_t known = 0U; (status == SECURITY_KEY_CTAP_STATUS_OK) &&
					(known < enumeration->count) && !seen;
		     known++) {
			seen = memcmp(hashes[known], resident.relying_party_id_hash,
				      sizeof(resident.relying_party_id_hash)) == 0;
		}
		if ((status == SECURITY_KEY_CTAP_STATUS_OK) && !seen) {
			(void)memcpy(hashes[enumeration->count], resident.relying_party_id_hash,
				     sizeof(resident.relying_party_id_hash));
			enumeration->indices[enumeration->count] = indices[index];
			enumeration->count++;
		}
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && (enumeration->count == 0U)) {
		status = SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS;
	}
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	enumeration->kind = SECURITY_KEY_CTAP_ENUMERATION_RELYING_PARTIES;
	enumeration->next = 0U;

	return security_key_credential_management_next_relying_party(
		context, enumeration->count, result, result_size, result_length);
}

/**
 * @brief Answer enumerateCredentialsBegin: list the credentials of a relying party, then write the
 * first.
 *
 * @param context Context.
 * @param request Parameters.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status security_key_credential_management_credentials(
	struct security_key_ctap_context *context,
	const struct security_key_ctap_credential_management *request, uint8_t *result,
	size_t result_size, size_t *result_length)
{
	struct security_key_ctap_enumeration *const enumeration = &context->enumeration;
	enum security_key_ctap_status status;

	if (request->relying_party_id_hash == NULL) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	status = security_key_credential_management_verify(request, request->relying_party_id_hash);
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_credential_management_store(
			context,
			security_key_resident_list(request->relying_party_id_hash,
						   SECURITY_KEY_CTAP_CRED_PROTECT_REQUIRED,
						   enumeration->indices, &enumeration->count));
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && (enumeration->count == 0U)) {
		status = SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS;
	}
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	enumeration->kind = SECURITY_KEY_CTAP_ENUMERATION_CREDENTIALS;
	enumeration->next = 0U;

	return security_key_credential_management_next_credential(
		context, enumeration->count, result, result_size, result_length);
}

/**
 * @brief Answer enumerateRPsGetNextRP or enumerateCredentialsGetNextCredential.
 *
 * @param context Context.
 * @param kind What the enumeration must list.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 *
 * @return Status of the response: NOT_ALLOWED without such an enumeration, past its end, after
 *         its time, or once its token is over.
 */
static enum security_key_ctap_status
security_key_credential_management_next(struct security_key_ctap_context *context,
					enum security_key_ctap_enumeration_kind kind,
					uint8_t *result, size_t result_size, size_t *result_length)
{
	struct security_key_ctap_enumeration *const enumeration = &context->enumeration;

	if ((enumeration->kind != kind) || (enumeration->next >= enumeration->count) ||
	    ((k_uptime_get() - enumeration->last_ms) > SECURITY_KEY_CTAP_STATEFUL_TIMEOUT_MS) ||
	    !security_key_client_pin_token_alive()) {
		enumeration->kind = SECURITY_KEY_CTAP_ENUMERATION_NONE;
		return SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED;
	}

	return (kind == SECURITY_KEY_CTAP_ENUMERATION_RELYING_PARTIES)
		       ? security_key_credential_management_next_relying_party(
				 context, 0U, result, result_size, result_length)
		       : security_key_credential_management_next_credential(
				 context, 0U, result, result_size, result_length);
}

/**
 * @brief Find the credential of credentialID, then verify the token for its relying party.
 *
 * @param context Context.
 * @param request Parameters.
 * @param[out] index Index of its record.
 * @param[out] resident The credential.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, MISSING_PARAMETER without credentialID, the status of the
 *         token, NO_CREDENTIALS, or OTHER.
 */
static enum security_key_ctap_status security_key_credential_management_find(
	struct security_key_ctap_context *context,
	const struct security_key_ctap_credential_management *request, size_t *index,
	struct security_key_resident *resident)
{
	const struct security_key_ctap_bytes *const id = &request->credential_id;
	enum security_key_ctap_status status;
	int error;

	if (id->data == NULL) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	error = security_key_resident_find_id(id->data, id->size, index, resident);
	if ((error != 0) && (error != -ENOENT)) {
		return security_key_credential_management_store(context, error);
	}
	context->health = SECURITY_KEY_CTAP_HEALTH_HEALTHY;

	/* Without the credential, only a token bound to no relying party learns it is absent. */
	status = security_key_credential_management_verify(
		request, (error == 0) ? resident->relying_party_id_hash : NULL);
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && (error == -ENOENT)) {
		status = SECURITY_KEY_CTAP_STATUS_NO_CREDENTIALS;
	}

	return status;
}

/**
 * @brief Answer deleteCredential.
 *
 * @param context Context.
 * @param request Parameters.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status security_key_credential_management_delete(
	struct security_key_ctap_context *context,
	const struct security_key_ctap_credential_management *request)
{
	struct security_key_resident resident;
	size_t index = 0U;
	enum security_key_ctap_status status =
		security_key_credential_management_find(context, request, &index, &resident);

	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_credential_management_store(
			context, security_key_resident_delete(index));
	}

	return status;
}

/**
 * @brief Answer updateUserInformation: replace the names of the user of a credential.
 *
 * @param context Context.
 * @param request Parameters.
 *
 * @return Status of the response: INVALID_PARAMETER for another user.id.
 */
static enum security_key_ctap_status security_key_credential_management_update(
	struct security_key_ctap_context *context,
	const struct security_key_ctap_credential_management *request)
{
	struct security_key_resident resident;
	size_t index = 0U;
	enum security_key_ctap_status status;

	if (!request->user_present) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	status = security_key_credential_management_find(context, request, &index, &resident);
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    ((request->user.id.size != resident.user_id_size) ||
	     (memcmp(request->user.id.data, resident.user_id, resident.user_id_size) != 0))) {
		status = SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		security_key_resident_set_names(&resident, &request->user.name,
						&request->user.display_name);
		status = security_key_credential_management_store(
			context, security_key_resident_update(index, &resident));
	}

	return status;
}

/**
 * @brief Answer authenticatorCredentialManagement.
 *
 * @param context Context: its enumeration, its relying party and its health.
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] result Result, CBOR without the status byte, written on success.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result: 0 for a status only.
 *
 * @return Status of the response.
 */
enum security_key_ctap_status
security_key_credential_management_run(struct security_key_ctap_context *context,
				       const uint8_t *parameters, size_t size, uint8_t *result,
				       size_t result_size, size_t *result_length)
{
	struct security_key_ctap_credential_management request;
	enum security_key_ctap_status status;

	*result_length = 0U;

	status = security_key_ctap_decode_credential_management(parameters, size, &request);
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (request.subcommand_parameters.size >
	     SECURITY_KEY_CREDENTIAL_MANAGEMENT_PARAMETERS_SIZE_MAX)) {
		status = SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	if ((request.subcommand != SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT) &&
	    (request.subcommand !=
	     SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT)) {
		context->enumeration.kind = SECURITY_KEY_CTAP_ENUMERATION_NONE;
	}

	switch (request.subcommand) {
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_GET_METADATA:
		status = security_key_credential_management_metadata(context, &request, result,
								     result_size, result_length);
		break;
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_BEGIN:
		status = security_key_credential_management_relying_parties(
			context, &request, result, result_size, result_length);
		break;
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_RPS_NEXT:
		status = security_key_credential_management_next(
			context, SECURITY_KEY_CTAP_ENUMERATION_RELYING_PARTIES, result, result_size,
			result_length);
		break;
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_BEGIN:
		status = security_key_credential_management_credentials(context, &request, result,
									result_size, result_length);
		break;
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_ENUMERATE_CREDENTIALS_NEXT:
		status = security_key_credential_management_next(
			context, SECURITY_KEY_CTAP_ENUMERATION_CREDENTIALS, result, result_size,
			result_length);
		break;
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_DELETE_CREDENTIAL:
		status = security_key_credential_management_delete(context, &request);
		break;
	case SECURITY_KEY_CTAP_CREDENTIAL_MANAGEMENT_UPDATE_USER:
		status = security_key_credential_management_update(context, &request);
		break;
	default:
		status = SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND;
		break;
	}

	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		*result_length = 0U;
		context->enumeration.kind = SECURITY_KEY_CTAP_ENUMERATION_NONE;
	}

	return status;
}
