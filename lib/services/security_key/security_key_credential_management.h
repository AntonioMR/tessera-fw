/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: authenticatorCredentialManagement.
 *
 * The platform reads, deletes and renames the discoverable credentials (security_key_resident.h)
 * with a pinUvAuthToken of the cm permission, whose tag covers the subcommand, then
 * subCommandParams.
 *
 * - **getCredsMetadata** and **enumerateRPsBegin** need a token bound to no relying party.
 * - **enumerateCredentialsBegin**, **deleteCredential** and **updateUserInformation** need a
 *   token bound to no relying party or to that of the credentials.
 * - **enumerateRPsGetNextRP** and **enumerateCredentialsGetNextCredential** go on with the
 *   enumeration that the begin subcommand opened, without a token: within
 *   SECURITY_KEY_CTAP_STATEFUL_TIMEOUT_MS of the previous answer, while the token lives, and
 *   until another command.
 *
 * The public key of an enumerated credential is derived again from its ID. A deleted credential
 * stops signing, also from an allow list.
 */

#ifndef TESSERA_SECURITY_KEY_CREDENTIAL_MANAGEMENT_H_
#define TESSERA_SECURITY_KEY_CREDENTIAL_MANAGEMENT_H_

#include <stddef.h>
#include <stdint.h>

#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"

/** Longest subCommandParams that a tag covers. */
#define SECURITY_KEY_CREDENTIAL_MANAGEMENT_PARAMETERS_SIZE_MAX 512U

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
				       size_t result_size, size_t *result_length);

#endif /* TESSERA_SECURITY_KEY_CREDENTIAL_MANAGEMENT_H_ */
