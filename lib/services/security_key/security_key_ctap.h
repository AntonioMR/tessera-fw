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
 * No user presence is asked here and nothing is sent. The credentials come from
 * security_key_credential.h, which uses the crypto service.
 *
 * Commands answered: authenticatorGetInfo, authenticatorSelection, authenticatorClientPIN,
 * authenticatorConfig, authenticatorCredentialManagement, authenticatorReset, and
 * authenticatorMakeCredential, authenticatorGetAssertion and authenticatorGetNextAssertion of
 * discoverable and non-discoverable credentials, with a pinUvAuthToken or without one, and the
 * extensions credProtect and hmac-secret.
 */

#ifndef TESSERA_SECURITY_KEY_CTAP_H_
#define TESSERA_SECURITY_KEY_CTAP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "security_key_credential.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_store.h"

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

/** Longest authenticator data, with the client data hash after it for the signature. */
#define SECURITY_KEY_CTAP_SIGNED_DATA_SIZE_MAX 384U

/**
 * Longest time between a stateful command and the next one of its series:
 * authenticatorGetNextAssertion, and the next relying party or credential of an enumeration.
 */
#define SECURITY_KEY_CTAP_STATEFUL_TIMEOUT_MS 30000

/** Time after the configuration of the interface during which authenticatorReset is allowed. */
#define SECURITY_KEY_CTAP_RESET_WINDOW_MS 10000

/** What waits for the user presence. */
enum security_key_ctap_pending {
	/** Nothing. */
	SECURITY_KEY_CTAP_PENDING_NONE,
	/** authenticatorSelection. */
	SECURITY_KEY_CTAP_PENDING_SELECTION,
	/** authenticatorMakeCredential: a new credential. */
	SECURITY_KEY_CTAP_PENDING_MAKE_CREDENTIAL,
	/** authenticatorMakeCredential with a credential of the exclude list on the badge. */
	SECURITY_KEY_CTAP_PENDING_CREDENTIAL_EXCLUDED,
	/** authenticatorGetAssertion with a credential of the allow list. */
	SECURITY_KEY_CTAP_PENDING_GET_ASSERTION,
	/** authenticatorGetAssertion of the discoverable credentials of a relying party. */
	SECURITY_KEY_CTAP_PENDING_DISCOVERABLE_ASSERTION,
	/**
	 * authenticatorMakeCredential or authenticatorGetAssertion with an empty pinUvAuthParam:
	 * the platform selects an authenticator, and learns whether a PIN is set.
	 */
	SECURITY_KEY_CTAP_PENDING_PIN_PROBE,
	/** authenticatorReset. */
	SECURITY_KEY_CTAP_PENDING_RESET,
};

/** The discoverable credentials of an authenticatorGetAssertion, for the next assertions. */
struct security_key_ctap_assertions {
	/** Indices of their records in the FIDO area, the latest first. */
	uint8_t indices[SECURITY_KEY_STORE_RECORD_COUNT];
	/** Number of credentials: 0 when no series is open. */
	size_t count;
	/** Index in indices of the next credential. */
	size_t next;
	/** Client data hash of the request, kept: the next request replaces it. */
	uint8_t client_data_hash[SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE];
	/** Flags of the first assertion, for the next ones. */
	uint8_t flags;
	/** Uptime of the last assertion, in milliseconds. */
	int64_t last_ms;
};

/** What an enumeration of authenticatorCredentialManagement lists. */
enum security_key_ctap_enumeration_kind {
	/** No enumeration is open. */
	SECURITY_KEY_CTAP_ENUMERATION_NONE,
	/** The relying parties: one record of each. */
	SECURITY_KEY_CTAP_ENUMERATION_RELYING_PARTIES,
	/** The credentials of a relying party. */
	SECURITY_KEY_CTAP_ENUMERATION_CREDENTIALS,
};

/** An enumeration of authenticatorCredentialManagement. */
struct security_key_ctap_enumeration {
	/** What it lists. */
	enum security_key_ctap_enumeration_kind kind;
	/** Indices of the records. */
	uint8_t indices[SECURITY_KEY_STORE_RECORD_COUNT];
	/** Number of records. */
	size_t count;
	/** Index in indices of the next record. */
	size_t next;
	/** Uptime of the last answer, in milliseconds. */
	int64_t last_ms;
};

/** Health of the secure element seen by the last command. */
enum security_key_ctap_health {
	/** The command did not use the secure element, or the unit cannot hold credentials. */
	SECURITY_KEY_CTAP_HEALTH_UNCHANGED,
	/** The secure element answered. */
	SECURITY_KEY_CTAP_HEALTH_HEALTHY,
	/** The secure element or the cryptography failed. */
	SECURITY_KEY_CTAP_HEALTH_FAULTY,
};

/** The settings of the authenticator, kept in its FIDO area. */
struct security_key_ctap_settings {
	/** A PIN is set. */
	bool pin_set;
	/** Every registration and authentication needs the user verification. */
	bool always_uv;
};

/** The command that waits for the user presence, and what it decoded. */
struct security_key_ctap_context {
	/** Longest request and response, announced in GetInfo. */
	size_t message_size_max;
	/** What waits for the user presence. */
	enum security_key_ctap_pending pending;
	/** Health of the secure element seen by the last step. */
	enum security_key_ctap_health health;
	/** Parameters of the request, pointing into it: the module keeps it while it waits. */
	union {
		/** Of authenticatorMakeCredential. */
		struct security_key_ctap_make_credential make_credential;
		/** Of authenticatorGetAssertion. */
		struct security_key_ctap_get_assertion get_assertion;
	} parameters;
	/** Credential of the allow list chosen by authenticatorGetAssertion. */
	size_t credential;
	/** The request verified the user with a pinUvAuthToken: the UV flag. */
	bool user_verified;
	/** A PIN is set: the answer of SECURITY_KEY_CTAP_PENDING_PIN_PROBE. */
	bool pin_set;
	/** The discoverable credentials of the last authenticatorGetAssertion. */
	struct security_key_ctap_assertions assertions;
	/** The enumeration of authenticatorCredentialManagement. */
	struct security_key_ctap_enumeration enumeration;
	/** Uptime when the interface was configured, in milliseconds. */
	int64_t configured_ms;
	/** Extension inputs of the last authenticatorMakeCredential. */
	struct security_key_ctap_make_credential_extensions make_credential_extensions;
	/** hmac-secret input of the last authenticatorGetAssertion, for its series too. */
	struct security_key_ctap_hmac_secret_input hmac_secret;
	/** Relying party of the request, opened while a step runs. */
	struct security_key_credential_relying_party relying_party;
	/** Authenticator data, then the client data hash: what the credential signs. */
	uint8_t signed_data[SECURITY_KEY_CTAP_SIGNED_DATA_SIZE_MAX];
};

/**
 * @brief Prepare a context.
 *
 * @param[out] context Context.
 * @param message_size_max Longest request and response, at least 1024.
 */
void security_key_ctap_init(struct security_key_ctap_context *context, size_t message_size_max);

/**
 * @brief Note that the interface was configured: the start of the window of authenticatorReset,
 * and the end of every series of stateful commands.
 *
 * @param context Context.
 */
void security_key_ctap_configured(struct security_key_ctap_context *context);

/**
 * @brief Erase every credential, the PIN and the settings, and what the context keeps of the last
 * commands: the erase of the user data.
 *
 * A failure does not stop the rest: the FIDO area is erased even if the master secret is not
 * destroyed, unlike authenticatorReset, which then keeps the credentials. Needs no valid FIDO
 * area. A command that waits for the user presence is forgotten.
 *
 * @param context Context: health set as after a command.
 *
 * @retval 0          Erased.
 * @retval -EPERM     The unit cannot hold credentials.
 * @retval -ESHUTDOWN The crypto service is stopped.
 * @retval -EIO       The secure element fails.
 */
int security_key_ctap_erase(struct security_key_ctap_context *context);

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
 * the texts shorter first, then by their bytes ("rk", "up", "plat", "alwaysUv", "credMgmt",
 * "authnrCfg", "clientPin", "pinUvAuthToken", "makeCredUvNotRqd"; "alg", "type").
 *
 * @param message_size_max Longest request and response.
 * @param settings Settings of the authenticator.
 * @param[out] buffer Buffer.
 * @param size Size of the buffer.
 * @param[out] length Length of the result.
 *
 * @retval 0       Success.
 * @retval -ENOMEM The result does not fit.
 */
int security_key_ctap_write_info(size_t message_size_max,
				 const struct security_key_ctap_settings *settings, uint8_t *buffer,
				 size_t size, size_t *length);

#endif /* TESSERA_SECURITY_KEY_CTAP_H_ */
