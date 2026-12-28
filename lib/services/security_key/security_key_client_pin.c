/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: authenticatorClientPIN, the PIN and the pinUvAuthToken.
 *
 * See security_key_client_pin.h.
 *
 * Reference: CTAP 2.1, sections 6.1.2 and 6.2.2 (the token in a registration and an
 * authentication), 6.5.2 (the pinUvAuthToken and its timers), 6.5.4 (PIN composition), 6.5.5
 * (authenticatorClientPIN), 6.5.5.1 (the power cycle state), 6.8 (the token in
 * authenticatorCredentialManagement) and 6.11 (authenticatorConfig).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/security_log.h>

#include "security_key_client_pin.h"
#include "security_key_crypto_error.h"
#include "security_key_ctap.h"
#include "security_key_ctap_codes.h"
#include "security_key_ctap_request.h"
#include "security_key_ctap_response.h"
#include "security_key_pin_protocol.h"
#include "security_key_store.h"

/** Size of a SHA-256 digest. */
#define SECURITY_KEY_CLIENT_PIN_DIGEST_SIZE 32U

/** Longest newPinEnc: the IV of protocol two, then the padded PIN. */
#define SECURITY_KEY_CLIENT_PIN_NEW_PIN_ENCRYPTED_SIZE_MAX                                         \
	(SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE + SECURITY_KEY_CLIENT_PIN_PADDED_SIZE)

/** Longest pinHashEnc: the IV of protocol two, then the PIN hash. */
#define SECURITY_KEY_CLIENT_PIN_HASH_ENCRYPTED_SIZE_MAX                                            \
	(SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE + SECURITY_KEY_STORE_PIN_HASH_SIZE)

/** Longest encrypted token: the IV of protocol two, then the token. */
#define SECURITY_KEY_CLIENT_PIN_TOKEN_ENCRYPTED_SIZE_MAX                                           \
	(SECURITY_KEY_PIN_PROTOCOL_BLOCK_SIZE + SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE)

/** Bytes of 0xff that start the message covered by the tag of authenticatorConfig. */
#define SECURITY_KEY_CLIENT_PIN_CONFIG_PADDING_SIZE 32U

/** Value of the padding bytes of that message. */
#define SECURITY_KEY_CLIENT_PIN_CONFIG_PADDING 0xFFU

/** Longest subCommandParams of authenticatorConfig: toggleAlwaysUv takes none. */
#define SECURITY_KEY_CLIENT_PIN_CONFIG_PARAMETERS_SIZE_MAX 64U

/** Size of that message without subCommandParams: the padding, the command and the subcommand. */
#define SECURITY_KEY_CLIENT_PIN_CONFIG_MESSAGE_HEAD_SIZE                                           \
	(SECURITY_KEY_CLIENT_PIN_CONFIG_PADDING_SIZE + 2U)

/** Mask of the two high bits of a UTF-8 byte. */
#define SECURITY_KEY_CLIENT_PIN_UTF8_HIGH_BITS 0xC0U

/** The two high bits of a UTF-8 continuation byte: every byte of a code point but the first. */
#define SECURITY_KEY_CLIENT_PIN_UTF8_CONTINUATION 0x80U

/** The pinUvAuthToken. */
struct security_key_client_pin_token {
	/** A token was given to the platform. */
	bool valid;
	/** The token. */
	uint8_t value[SECURITY_KEY_CLIENT_PIN_TOKEN_SIZE];
	/** SECURITY_KEY_CTAP_PERMISSION_* bits. */
	uint32_t permissions;
	/** The token is bound to a relying party. */
	bool relying_party_bound;
	/** SHA-256 of the identifier of the relying party it is bound to. */
	uint8_t relying_party_id_hash[SECURITY_KEY_CLIENT_PIN_DIGEST_SIZE];
	/** Uptime when it was given, in milliseconds. */
	int64_t issued_ms;
	/** It verified a request since it was given. */
	bool used;
};

/** The state of ClientPIN in RAM, lost at a power cycle. */
struct security_key_client_pin_state {
	/** Key agreement key. */
	struct security_key_pin_protocol_key_agreement key_agreement;
	/** Wrong PINs in a row since the last power cycle or right PIN. */
	uint8_t consecutive_failures;
	/** The pinUvAuthToken. */
	struct security_key_client_pin_token token;
};

/** The state. Changed on the module queue only. */
static struct security_key_client_pin_state security_key_client_pin_state;

/**
 * @brief Erase a buffer that held a secret, so that no copy stays in memory.
 *
 * @param buffer Buffer to erase.
 * @param size Size of the buffer in bytes.
 *
 * @internal
 * Volatile accesses: the compiler cannot drop the stores to a buffer that is not used again.
 * @endinternal
 */
static void security_key_client_pin_wipe(void *buffer, size_t size)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0U; index < size; index++) {
		byte[index] = 0U;
	}
}

/**
 * @brief Compare two buffers in constant time.
 *
 * @param left First buffer.
 * @param right Second buffer.
 * @param size Size of each buffer.
 *
 * @retval true  Same bytes.
 * @retval false Different.
 */
static bool security_key_client_pin_equal(const uint8_t *left, const uint8_t *right, size_t size)
{
	uint8_t difference = 0U;

	for (size_t index = 0U; index < size; index++) {
		difference |= (uint8_t)(left[index] ^ right[index]);
	}

	return difference == 0U;
}

/**
 * @brief Forget the token.
 */
static void security_key_client_pin_forget_token(void)
{
	security_key_client_pin_wipe(&security_key_client_pin_state.token,
				     sizeof(security_key_client_pin_state.token));
}

/**
 * @brief Status of a request that an error stopped, and the health of the secure element.
 *
 * @param error Error number: -EIO and -EBADMSG are faults of the secure element or of the engine.
 * @param[out] health Health, set to faulty for a fault, else unchanged.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OTHER.
 */
static enum security_key_ctap_status
security_key_client_pin_failure(int error, enum security_key_ctap_health *health)
{
	if ((error == -EIO) || (error == -EBADMSG)) {
		*health = SECURITY_KEY_CTAP_HEALTH_FAULTY;
	}

	return SECURITY_KEY_CTAP_STATUS_OTHER;
}

/**
 * @brief Read the state of the FIDO area.
 *
 * @param[out] store State.
 * @param[out] health Health: healthy when the secure element answers.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or SECURITY_KEY_CTAP_STATUS_OTHER.
 */
static enum security_key_ctap_status
security_key_client_pin_read(struct security_key_store_state *store,
			     enum security_key_ctap_health *health)
{
	const int result = security_key_store_read(store);

	if (result != 0) {
		return security_key_client_pin_failure(result, health);
	}
	*health = SECURITY_KEY_CTAP_HEALTH_HEALTHY;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Write the state of the FIDO area.
 *
 * @param store State.
 * @param[out] health Health: faulty when the secure element fails.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or SECURITY_KEY_CTAP_STATUS_OTHER.
 */
static enum security_key_ctap_status
security_key_client_pin_write(const struct security_key_store_state *store,
			      enum security_key_ctap_health *health)
{
	const int result = security_key_store_write(store);

	return (result == 0) ? SECURITY_KEY_CTAP_STATUS_OK
			     : security_key_client_pin_failure(result, health);
}

/**
 * @brief Check the protocol of a subcommand that needs one.
 *
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, MISSING_PARAMETER without a protocol, or
 *         INVALID_PARAMETER for a protocol that is not supported.
 */
static enum security_key_ctap_status
security_key_client_pin_check_protocol(const struct security_key_ctap_client_pin *request)
{
	if (!request->protocol_present) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	return security_key_pin_protocol_is_supported(request->protocol)
		       ? SECURITY_KEY_CTAP_STATUS_OK
		       : SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
}

/**
 * @brief Check that the PIN can be checked: set, not blocked, and no power cycle needed.
 *
 * @param store State of the FIDO area.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, PIN_NOT_SET, PIN_BLOCKED or PIN_AUTH_BLOCKED.
 */
static enum security_key_ctap_status
security_key_client_pin_check_blocked(const struct security_key_store_state *store)
{
	if (!store->pin_set) {
		return SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET;
	}
	if (security_key_store_pin_retries(store) == 0U) {
		return SECURITY_KEY_CTAP_STATUS_PIN_BLOCKED;
	}
	if (security_key_client_pin_state.consecutive_failures >=
	    SECURITY_KEY_CLIENT_PIN_CONSECUTIVE_FAILURES_MAX) {
		return SECURITY_KEY_CTAP_STATUS_PIN_AUTH_BLOCKED;
	}

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Agree on a secret with the key agreement key of the platform.
 *
 * @param request Parameters, with keyAgreement and a supported protocol.
 * @param[out] secret Shared secret.
 * @param[out] health Health: faulty when the engine fails.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, INVALID_PARAMETER for a point that is not on the curve or
 *         without a key agreement key of the badge, or OTHER.
 */
static enum security_key_ctap_status
security_key_client_pin_agree(const struct security_key_ctap_client_pin *request,
			      struct security_key_pin_protocol_secret *secret,
			      enum security_key_ctap_health *health)
{
	const int result =
		security_key_pin_protocol_agree(&security_key_client_pin_state.key_agreement,
						request->protocol, request->key_agreement, secret);

	if (result == -EINVAL) {
		return SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}

	return (result == 0) ? SECURITY_KEY_CTAP_STATUS_OK
			     : security_key_client_pin_failure(result, health);
}

/**
 * @brief Status of a decryption that failed.
 *
 * @param result Error of security_key_pin_protocol_decrypt().
 * @param[out] health Health: faulty when the engine fails.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OTHER for a fault of the engine, else INVALID_PARAMETER: a
 *         ciphertext of the wrong length.
 */
static enum security_key_ctap_status
security_key_client_pin_decryption_failure(int result, enum security_key_ctap_health *health)
{
	return (result == -EIO) ? security_key_client_pin_failure(result, health)
				: SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
}

/**
 * @brief Check a padded PIN against the PIN policy.
 *
 * @param padded Padded PIN, SECURITY_KEY_CLIENT_PIN_PADDED_SIZE bytes.
 * @param[out] size Size of the PIN: the padded PIN without its trailing 0x00 bytes.
 *
 * @retval true  SECURITY_KEY_CLIENT_PIN_LENGTH_MIN code points or more, and
 *               SECURITY_KEY_CLIENT_PIN_SIZE_MAX bytes or fewer.
 * @retval false It breaks the policy.
 */
static bool security_key_client_pin_follows_policy(const uint8_t *padded, size_t *size)
{
	size_t pin_size = SECURITY_KEY_CLIENT_PIN_PADDED_SIZE;
	size_t code_points = 0U;

	while ((pin_size > 0U) && (padded[pin_size - 1U] == 0U)) {
		pin_size--;
	}
	for (size_t index = 0U; index < pin_size; index++) {
		if ((padded[index] & SECURITY_KEY_CLIENT_PIN_UTF8_HIGH_BITS) !=
		    SECURITY_KEY_CLIENT_PIN_UTF8_CONTINUATION) {
			code_points++;
		}
	}
	*size = pin_size;

	return (pin_size <= SECURITY_KEY_CLIENT_PIN_SIZE_MAX) &&
	       (code_points >= SECURITY_KEY_CLIENT_PIN_LENGTH_MIN);
}

/**
 * @brief Decrypt a new PIN, check it against the PIN policy, and hash it.
 *
 * @param secret Shared secret.
 * @param encrypted newPinEnc.
 * @param[out] pin_hash Its PIN hash, SECURITY_KEY_STORE_PIN_HASH_SIZE bytes.
 * @param[out] health Health: faulty when the engine fails.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, INVALID_PARAMETER for a padded PIN of the wrong size,
 *         PIN_POLICY_VIOLATION, or OTHER.
 */
static enum security_key_ctap_status
security_key_client_pin_hash_new_pin(const struct security_key_pin_protocol_secret *secret,
				     const struct security_key_ctap_bytes *encrypted,
				     uint8_t *pin_hash, enum security_key_ctap_health *health)
{
	uint8_t padded[SECURITY_KEY_CLIENT_PIN_PADDED_SIZE];
	uint8_t digest[SECURITY_KEY_CLIENT_PIN_DIGEST_SIZE];
	size_t padded_length = 0U;
	size_t pin_size = 0U;
	size_t digest_length = 0U;
	enum security_key_ctap_status status = SECURITY_KEY_CTAP_STATUS_OK;
	int result;

	result = security_key_pin_protocol_decrypt(secret, encrypted->data, encrypted->size, padded,
						   sizeof(padded), &padded_length);
	if (result != 0) {
		status = security_key_client_pin_decryption_failure(result, health);
	} else if (padded_length != SECURITY_KEY_CLIENT_PIN_PADDED_SIZE) {
		status = SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	} else if (!security_key_client_pin_follows_policy(padded, &pin_size)) {
		status = SECURITY_KEY_CTAP_STATUS_PIN_POLICY_VIOLATION;
	} else {
		result = security_key_crypto_error(tessera_crypto_hash_compute(
			PSA_ALG_SHA_256, padded, pin_size, digest, sizeof(digest), &digest_length));
		if (result == 0) {
			(void)memcpy(pin_hash, digest, SECURITY_KEY_STORE_PIN_HASH_SIZE);
		} else {
			status = security_key_client_pin_failure(result, health);
		}
	}

	security_key_client_pin_wipe(padded, sizeof(padded));
	security_key_client_pin_wipe(digest, sizeof(digest));

	return status;
}

/**
 * @brief Record a wrong PIN in the security event log: with the retries left, as blocked when it
 * took the last retry, or as blocked until a power cycle when it is the last wrong PIN in a row.
 *
 * @param retries Retries left, this wrong PIN counted.
 * @param consecutive_failures Wrong PINs in a row since the power cycle, this one included.
 */
static void security_key_client_pin_record_wrong(uint8_t retries, uint8_t consecutive_failures)
{
	if (retries == 0U) {
		security_log_record(SECURITY_LOG_EVENT_PIN_BLOCKED, SECURITY_LOG_PIN_SECURITY_KEY,
				    SECURITY_LOG_PIN_BLOCK_UNTIL_RESET, 0U);
	} else if (consecutive_failures >= SECURITY_KEY_CLIENT_PIN_CONSECUTIVE_FAILURES_MAX) {
		security_log_record(SECURITY_LOG_EVENT_PIN_BLOCKED, SECURITY_LOG_PIN_SECURITY_KEY,
				    SECURITY_LOG_PIN_BLOCK_UNTIL_POWER_CYCLE, 0U);
	} else {
		security_log_record(SECURITY_LOG_EVENT_PIN_WRONG, SECURITY_LOG_PIN_SECURITY_KEY,
				    retries, 0U);
	}
}

/**
 * @brief Check the PIN of the platform: count a wrong PIN in the FIDO area, then compare.
 *
 * A right PIN clears the counts in the state given, which the caller writes. A wrong PIN makes a
 * new key agreement key.
 *
 * @param secret Shared secret.
 * @param encrypted pinHashEnc.
 * @param store State of the FIDO area, with a PIN that can be checked.
 * @param[out] health Health: faulty when the secure element or the engine fails.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK for the right PIN, INVALID_PARAMETER for a pinHashEnc of the
 *         wrong length, PIN_INVALID, PIN_AUTH_BLOCKED, PIN_BLOCKED, or OTHER.
 */
static enum security_key_ctap_status
security_key_client_pin_check_pin(const struct security_key_pin_protocol_secret *secret,
				  const struct security_key_ctap_bytes *encrypted,
				  struct security_key_store_state *store,
				  enum security_key_ctap_health *health)
{
	struct security_key_client_pin_state *const state = &security_key_client_pin_state;
	uint8_t pin_hash[SECURITY_KEY_STORE_PIN_HASH_SIZE];
	size_t pin_hash_length = 0U;
	enum security_key_ctap_status status;
	bool right;
	int result;

	store->pin_failures++;
	status = security_key_client_pin_write(store, health);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	result = security_key_pin_protocol_decrypt(secret, encrypted->data, encrypted->size,
						   pin_hash, sizeof(pin_hash), &pin_hash_length);
	if (result != 0) {
		return security_key_client_pin_decryption_failure(result, health);
	}
	right = (pin_hash_length == SECURITY_KEY_STORE_PIN_HASH_SIZE) &&
		security_key_client_pin_equal(pin_hash, store->pin_hash, sizeof(pin_hash));
	security_key_client_pin_wipe(pin_hash, sizeof(pin_hash));

	if (right) {
		state->consecutive_failures = 0U;
		store->pin_failures = 0U;
		return SECURITY_KEY_CTAP_STATUS_OK;
	}

	state->consecutive_failures++;
	security_key_client_pin_record_wrong(security_key_store_pin_retries(store),
					     state->consecutive_failures);
	result = security_key_pin_protocol_regenerate(&state->key_agreement);
	if (result != 0) {
		return security_key_client_pin_failure(result, health);
	}
	if (security_key_store_pin_retries(store) == 0U) {
		return SECURITY_KEY_CTAP_STATUS_PIN_BLOCKED;
	}
	if (state->consecutive_failures >= SECURITY_KEY_CLIENT_PIN_CONSECUTIVE_FAILURES_MAX) {
		return SECURITY_KEY_CTAP_STATUS_PIN_AUTH_BLOCKED;
	}

	return SECURITY_KEY_CTAP_STATUS_PIN_INVALID;
}

/**
 * @brief Make a new token, and write it encrypted for the platform.
 *
 * @param secret Shared secret.
 * @param permissions SECURITY_KEY_CTAP_PERMISSION_* bits of the token.
 * @param relying_party_id Relying party that the token is bound to; NULL data for none.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 * @param[out] health Health: faulty when the engine fails.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or OTHER.
 */
static enum security_key_ctap_status security_key_client_pin_issue_token(
	const struct security_key_pin_protocol_secret *secret, uint32_t permissions,
	const struct security_key_ctap_bytes *relying_party_id, uint8_t *result, size_t result_size,
	size_t *result_length, enum security_key_ctap_health *health)
{
	struct security_key_client_pin_token *const token = &security_key_client_pin_state.token;
	uint8_t encrypted[SECURITY_KEY_CLIENT_PIN_TOKEN_ENCRYPTED_SIZE_MAX];
	size_t encrypted_length = 0U;
	size_t digest_length = 0U;
	int error;

	security_key_client_pin_forget_token();

	error = security_key_crypto_error(
		tessera_crypto_generate_random(token->value, sizeof(token->value)));
	if ((error == 0) && (relying_party_id->data != NULL)) {
		error = security_key_crypto_error(tessera_crypto_hash_compute(
			PSA_ALG_SHA_256, relying_party_id->data, relying_party_id->size,
			token->relying_party_id_hash, sizeof(token->relying_party_id_hash),
			&digest_length));
		token->relying_party_bound = true;
	}
	if (error == 0) {
		error = security_key_pin_protocol_encrypt(secret, token->value,
							  sizeof(token->value), encrypted,
							  sizeof(encrypted), &encrypted_length);
	}
	if (error == 0) {
		error = security_key_ctap_write_pin_token_result(
			encrypted, encrypted_length, result, result_size, result_length);
	}
	if (error != 0) {
		security_key_client_pin_forget_token();
		return security_key_client_pin_failure(error, health);
	}

	token->permissions = permissions;
	token->issued_ms = k_uptime_get();
	token->valid = true;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Answer getPINRetries: the retries left, and whether a power cycle is needed.
 *
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 * @param[out] health Health of the secure element.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or OTHER.
 */
static enum security_key_ctap_status
security_key_client_pin_get_retries(uint8_t *result, size_t result_size, size_t *result_length,
				    enum security_key_ctap_health *health)
{
	struct security_key_store_state store = {0};
	enum security_key_ctap_status status = security_key_client_pin_read(&store, health);
	const bool power_cycle_needed = security_key_client_pin_state.consecutive_failures >=
					SECURITY_KEY_CLIENT_PIN_CONSECUTIVE_FAILURES_MAX;

	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (security_key_ctap_write_pin_retries_result(security_key_store_pin_retries(&store),
							power_cycle_needed, result, result_size,
							result_length) != 0)) {
		status = SECURITY_KEY_CTAP_STATUS_OTHER;
	}

	return status;
}

/**
 * @brief Answer getKeyAgreement: the public key of the key agreement key.
 *
 * @param request Parameters.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 * @param[out] health Health: faulty when the engine fails.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or the status of the refusal.
 */
static enum security_key_ctap_status security_key_client_pin_get_key_agreement(
	const struct security_key_ctap_client_pin *request, uint8_t *result, size_t result_size,
	size_t *result_length, enum security_key_ctap_health *health)
{
	uint8_t public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	enum security_key_ctap_status status = security_key_client_pin_check_protocol(request);
	int error;

	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	error = security_key_pin_protocol_public_key(&security_key_client_pin_state.key_agreement,
						     public_key);
	if (error == 0) {
		error = security_key_ctap_write_key_agreement_result(public_key, result,
								     result_size, result_length);
	}

	return (error == 0) ? SECURITY_KEY_CTAP_STATUS_OK
			    : security_key_client_pin_failure(error, health);
}

/**
 * @brief Answer setPIN: set the first PIN.
 *
 * @param request Parameters.
 * @param secret Shared secret, erased by the caller.
 * @param[out] health Health of the secure element.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or the status of the refusal.
 */
static enum security_key_ctap_status
security_key_client_pin_set_pin(const struct security_key_ctap_client_pin *request,
				struct security_key_pin_protocol_secret *secret,
				enum security_key_ctap_health *health)
{
	struct security_key_store_state store = {0};
	enum security_key_ctap_status status = security_key_client_pin_check_protocol(request);

	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (!request->key_agreement_present || !request->parameter_present ||
	     (request->new_pin_encrypted.data == NULL))) {
		status = SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_read(&store, health);
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && store.pin_set) {
		status = SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_agree(request, secret, health);
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    !security_key_pin_protocol_verify(request->protocol, secret->hmac_key,
					      request->new_pin_encrypted.data,
					      request->new_pin_encrypted.size,
					      request->parameter.data, request->parameter.size)) {
		status = SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_hash_new_pin(secret, &request->new_pin_encrypted,
							      store.pin_hash, health);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		store.pin_set = true;
		store.pin_failures = 0U;
		status = security_key_client_pin_write(&store, health);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		security_log_record(SECURITY_LOG_EVENT_PIN_CHANGED, SECURITY_LOG_PIN_SECURITY_KEY,
				    SECURITY_LOG_PIN_CHANGE_SET, 0U);
	}

	return status;
}

/**
 * @brief Verify pinUvAuthParam of changePIN: the tag of newPinEnc followed by pinHashEnc.
 *
 * @param request Parameters, with newPinEnc and pinHashEnc of their longest size or shorter.
 * @param secret Shared secret.
 *
 * @retval true  The tag is right.
 * @retval false It is not.
 */
static bool
security_key_client_pin_verify_change(const struct security_key_ctap_client_pin *request,
				      const struct security_key_pin_protocol_secret *secret)
{
	uint8_t message[SECURITY_KEY_CLIENT_PIN_NEW_PIN_ENCRYPTED_SIZE_MAX +
			SECURITY_KEY_CLIENT_PIN_HASH_ENCRYPTED_SIZE_MAX];
	const size_t new_pin_size = request->new_pin_encrypted.size;
	const size_t pin_hash_size = request->pin_hash_encrypted.size;

	(void)memcpy(message, request->new_pin_encrypted.data, new_pin_size);
	(void)memcpy(&message[new_pin_size], request->pin_hash_encrypted.data, pin_hash_size);

	return security_key_pin_protocol_verify(request->protocol, secret->hmac_key, message,
						new_pin_size + pin_hash_size,
						request->parameter.data, request->parameter.size);
}

/**
 * @brief Answer changePIN: check the current PIN, then set the new one.
 *
 * A right current PIN restores the retries even when the new PIN is refused.
 *
 * @param request Parameters.
 * @param secret Shared secret, erased by the caller.
 * @param[out] health Health of the secure element.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or the status of the refusal.
 */
static enum security_key_ctap_status
security_key_client_pin_change_pin(const struct security_key_ctap_client_pin *request,
				   struct security_key_pin_protocol_secret *secret,
				   enum security_key_ctap_health *health)
{
	struct security_key_store_state store = {0};
	uint8_t new_pin_hash[SECURITY_KEY_STORE_PIN_HASH_SIZE] = {0};
	enum security_key_ctap_status status = security_key_client_pin_check_protocol(request);
	enum security_key_ctap_status new_pin_status;

	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (!request->key_agreement_present || !request->parameter_present ||
	     (request->new_pin_encrypted.data == NULL) ||
	     (request->pin_hash_encrypted.data == NULL))) {
		status = SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    ((request->new_pin_encrypted.size >
	      SECURITY_KEY_CLIENT_PIN_NEW_PIN_ENCRYPTED_SIZE_MAX) ||
	     (request->pin_hash_encrypted.size >
	      SECURITY_KEY_CLIENT_PIN_HASH_ENCRYPTED_SIZE_MAX))) {
		status = SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_read(&store, health);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_check_blocked(&store);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_agree(request, secret, health);
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    !security_key_client_pin_verify_change(request, secret)) {
		status = SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_check_pin(secret, &request->pin_hash_encrypted,
							   &store, health);
	}
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	new_pin_status = security_key_client_pin_hash_new_pin(secret, &request->new_pin_encrypted,
							      new_pin_hash, health);
	if (new_pin_status == SECURITY_KEY_CTAP_STATUS_OK) {
		(void)memcpy(store.pin_hash, new_pin_hash, sizeof(store.pin_hash));
	}
	status = security_key_client_pin_write(&store, health);
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (new_pin_status == SECURITY_KEY_CTAP_STATUS_OK)) {
		security_key_client_pin_forget_token();
		security_log_record(SECURITY_LOG_EVENT_PIN_CHANGED, SECURITY_LOG_PIN_SECURITY_KEY,
				    SECURITY_LOG_PIN_CHANGE_CHANGED, 0U);
	}

	return (status == SECURITY_KEY_CTAP_STATUS_OK) ? new_pin_status : status;
}

/**
 * @brief Check the permissions of getPinUvAuthTokenUsingPinWithPermissions.
 *
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, MISSING_PARAMETER without permissions, INVALID_PARAMETER
 *         for no permission, or UNAUTHORIZED_PERMISSION for a permission that is not supported.
 */
static enum security_key_ctap_status
security_key_client_pin_check_permissions(const struct security_key_ctap_client_pin *request)
{
	if (!request->permissions_present) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}
	if (request->permissions == 0U) {
		return SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}
	if ((request->permissions & ~SECURITY_KEY_CLIENT_PIN_SUPPORTED_PERMISSIONS) != 0U) {
		return SECURITY_KEY_CTAP_STATUS_UNAUTHORIZED_PERMISSION;
	}

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Answer getPinToken and getPinUvAuthTokenUsingPinWithPermissions: check the PIN, then
 * give a new token.
 *
 * @param request Parameters, with a supported protocol.
 * @param secret Shared secret, erased by the caller.
 * @param permissions SECURITY_KEY_CTAP_PERMISSION_* bits of the token.
 * @param relying_party_id Relying party that the token is bound to; NULL data for none.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 * @param[out] health Health of the secure element.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or the status of the refusal.
 */
static enum security_key_ctap_status security_key_client_pin_get_token(
	const struct security_key_ctap_client_pin *request,
	struct security_key_pin_protocol_secret *secret, uint32_t permissions,
	const struct security_key_ctap_bytes *relying_party_id, uint8_t *result, size_t result_size,
	size_t *result_length, enum security_key_ctap_health *health)
{
	struct security_key_store_state store = {0};
	enum security_key_ctap_status status = SECURITY_KEY_CTAP_STATUS_OK;

	if (!request->key_agreement_present || (request->pin_hash_encrypted.data == NULL)) {
		status = SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_read(&store, health);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_check_blocked(&store);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_agree(request, secret, health);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_check_pin(secret, &request->pin_hash_encrypted,
							   &store, health);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_write(&store, health);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_issue_token(secret, permissions, relying_party_id,
							     result, result_size, result_length,
							     health);
	}

	return status;
}

/**
 * @brief Answer a subcommand.
 *
 * @param request Parameters.
 * @param secret Shared secret, erased by the caller.
 * @param[out] result Result.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result.
 * @param[out] health Health of the secure element.
 *
 * @return Status of the response.
 */
static enum security_key_ctap_status
security_key_client_pin_subcommand(const struct security_key_ctap_client_pin *request,
				   struct security_key_pin_protocol_secret *secret, uint8_t *result,
				   size_t result_size, size_t *result_length,
				   enum security_key_ctap_health *health)
{
	static const struct security_key_ctap_bytes no_relying_party = {0};
	enum security_key_ctap_status status;

	switch (request->subcommand) {
	case SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_RETRIES:
		return security_key_client_pin_get_retries(result, result_size, result_length,
							   health);
	case SECURITY_KEY_CTAP_CLIENT_PIN_GET_KEY_AGREEMENT:
		return security_key_client_pin_get_key_agreement(request, result, result_size,
								 result_length, health);
	case SECURITY_KEY_CTAP_CLIENT_PIN_SET_PIN:
		return security_key_client_pin_set_pin(request, secret, health);
	case SECURITY_KEY_CTAP_CLIENT_PIN_CHANGE_PIN:
		return security_key_client_pin_change_pin(request, secret, health);
	case SECURITY_KEY_CTAP_CLIENT_PIN_GET_PIN_TOKEN:
		status = security_key_client_pin_check_protocol(request);
		if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
		    (request->permissions_present || (request->relying_party_id.data != NULL))) {
			status = SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
		}
		if (status != SECURITY_KEY_CTAP_STATUS_OK) {
			return status;
		}
		return security_key_client_pin_get_token(
			request, secret, SECURITY_KEY_CLIENT_PIN_DEFAULT_PERMISSIONS,
			&no_relying_party, result, result_size, result_length, health);
	case SECURITY_KEY_CTAP_CLIENT_PIN_GET_TOKEN_USING_PIN:
		status = security_key_client_pin_check_protocol(request);
		if (status == SECURITY_KEY_CTAP_STATUS_OK) {
			status = security_key_client_pin_check_permissions(request);
		}
		if (status != SECURITY_KEY_CTAP_STATUS_OK) {
			return status;
		}
		return security_key_client_pin_get_token(request, secret, request->permissions,
							 &request->relying_party_id, result,
							 result_size, result_length, health);
	default:
		/* getPinUvAuthTokenUsingUvWithPermissions and getUVRetries: no built-in UV. */
		return SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND;
	}
}

/**
 * @brief Answer authenticatorClientPIN.
 *
 * Subcommands answered: getPINRetries, getKeyAgreement, setPIN, changePIN, getPinToken and
 * getPinUvAuthTokenUsingPinWithPermissions, with the PIN/UV auth protocols one and two.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] result Result, CBOR without the status byte, written on success.
 * @param result_size Size of the result buffer.
 * @param[out] result_length Length of the result: 0 for a status only.
 * @param[out] health Health of the secure element seen by the request.
 *
 * @return Status of the response.
 */
enum security_key_ctap_status security_key_client_pin_run(const uint8_t *parameters, size_t size,
							  uint8_t *result, size_t result_size,
							  size_t *result_length,
							  enum security_key_ctap_health *health)
{
	struct security_key_ctap_client_pin request;
	struct security_key_pin_protocol_secret secret = {0};
	enum security_key_ctap_status status;

	*health = SECURITY_KEY_CTAP_HEALTH_UNCHANGED;
	*result_length = 0U;

	status = security_key_ctap_decode_client_pin(parameters, size, &request);
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_subcommand(&request, &secret, result, result_size,
							    result_length, health);
	}
	security_key_pin_protocol_erase(&secret);

	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		*result_length = 0U;
	}

	return status;
}

/**
 * @brief Read the settings of the authenticator from its FIDO area.
 *
 * @param[out] settings Settings; no PIN and no flag when they cannot be read.
 * @param[out] health Health of the secure element.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, or OTHER when the FIDO area cannot be read.
 */
enum security_key_ctap_status
security_key_client_pin_read_settings(struct security_key_ctap_settings *settings,
				      enum security_key_ctap_health *health)
{
	struct security_key_store_state store = {0};
	const enum security_key_ctap_status status = security_key_client_pin_read(&store, health);

	settings->pin_set = (status == SECURITY_KEY_CTAP_STATUS_OK) && store.pin_set;
	settings->always_uv = (status == SECURITY_KEY_CTAP_STATUS_OK) && store.always_uv;

	return status;
}

/**
 * @brief Tell whether the token can verify a request now, and forget it when its time is over.
 *
 * @retval true  Given, and within its timers.
 * @retval false None, unused for SECURITY_KEY_CLIENT_PIN_TOKEN_INITIAL_USAGE_MS, or older than
 *               SECURITY_KEY_CLIENT_PIN_TOKEN_LIFETIME_MS.
 */
static bool security_key_client_pin_token_usable(void)
{
	const struct security_key_client_pin_token *const token =
		&security_key_client_pin_state.token;
	const int64_t age_ms = k_uptime_get() - token->issued_ms;

	if (!token->valid) {
		return false;
	}
	if ((age_ms > SECURITY_KEY_CLIENT_PIN_TOKEN_LIFETIME_MS) ||
	    (!token->used && (age_ms > SECURITY_KEY_CLIENT_PIN_TOKEN_INITIAL_USAGE_MS))) {
		security_key_client_pin_forget_token();
		return false;
	}

	return true;
}

/**
 * @brief Check pinUvAuthProtocol of a request that carries pinUvAuthParam.
 *
 * @param pin_auth PIN/UV auth parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, MISSING_PARAMETER without a protocol, or
 *         INVALID_PARAMETER for a protocol that is not supported.
 */
static enum security_key_ctap_status
security_key_client_pin_check_auth_protocol(const struct security_key_ctap_pin_auth *pin_auth)
{
	if (!pin_auth->protocol_present) {
		return SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER;
	}

	return security_key_pin_protocol_is_supported(pin_auth->protocol)
		       ? SECURITY_KEY_CTAP_STATUS_OK
		       : SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
}

/**
 * @brief Check pinUvAuthParam with the token: usable, the right tag of the message, and the
 * permission.
 *
 * @param pin_auth PIN/UV auth parameters, with a supported protocol.
 * @param message Message that the tag covers.
 * @param size Size of the message.
 * @param permission SECURITY_KEY_CTAP_PERMISSION_* bit that the request needs.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK or PIN_AUTH_INVALID.
 */
static enum security_key_ctap_status
security_key_client_pin_check_token(const struct security_key_ctap_pin_auth *pin_auth,
				    const uint8_t *message, size_t size, uint32_t permission)
{
	const struct security_key_client_pin_token *const token =
		&security_key_client_pin_state.token;

	if (!security_key_client_pin_token_usable() ||
	    !security_key_pin_protocol_verify(pin_auth->protocol, token->value, message, size,
					      pin_auth->parameter.data, pin_auth->parameter.size) ||
	    ((token->permissions & permission) == 0U)) {
		return SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;
	}

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Verify the pinUvAuthParam of a registration or an authentication with the token.
 *
 * The first use binds the token to the relying party of the request.
 *
 * @param pin_auth pinUvAuthParam and pinUvAuthProtocol, pinUvAuthParam present and not empty.
 * @param pin_set A PIN is set.
 * @param permission SECURITY_KEY_CTAP_PERMISSION_MAKE_CREDENTIAL or ..._GET_ASSERTION.
 * @param client_data_hash Client data hash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE bytes.
 * @param relying_party_id Relying party identifier of the request.
 * @param[out] health Health: faulty when the engine fails.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                Verified: the user is verified.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER  No pinUvAuthProtocol.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER  A protocol that is not supported.
 * @retval SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET        No PIN is set.
 * @retval SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID   No usable token, a wrong tag, no permission,
 *                                                     or another relying party.
 * @retval SECURITY_KEY_CTAP_STATUS_OTHER              The engine fails.
 */
enum security_key_ctap_status
security_key_client_pin_verify(const struct security_key_ctap_pin_auth *pin_auth, bool pin_set,
			       uint32_t permission, const uint8_t *client_data_hash,
			       const struct security_key_ctap_bytes *relying_party_id,
			       enum security_key_ctap_health *health)
{
	struct security_key_client_pin_token *const token = &security_key_client_pin_state.token;
	uint8_t relying_party_id_hash[SECURITY_KEY_CLIENT_PIN_DIGEST_SIZE];
	size_t digest_length = 0U;
	int error;
	enum security_key_ctap_status status =
		security_key_client_pin_check_auth_protocol(pin_auth);

	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && !pin_set) {
		status = SECURITY_KEY_CTAP_STATUS_PIN_NOT_SET;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_check_token(
			pin_auth, client_data_hash, SECURITY_KEY_CTAP_CLIENT_DATA_HASH_SIZE,
			permission);
	}
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	error = security_key_crypto_error(tessera_crypto_hash_compute(
		PSA_ALG_SHA_256, relying_party_id->data, relying_party_id->size,
		relying_party_id_hash, sizeof(relying_party_id_hash), &digest_length));
	if (error != 0) {
		return security_key_client_pin_failure(error, health);
	}
	if (token->relying_party_bound &&
	    !security_key_client_pin_equal(relying_party_id_hash, token->relying_party_id_hash,
					   sizeof(relying_party_id_hash))) {
		return SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;
	}

	if (!token->relying_party_bound) {
		(void)memcpy(token->relying_party_id_hash, relying_party_id_hash,
			     sizeof(relying_party_id_hash));
		token->relying_party_bound = true;
	}
	token->used = true;

	return SECURITY_KEY_CTAP_STATUS_OK;
}

/**
 * @brief Check the user verification of authenticatorConfig: a token with the acfg permission, when
 * a PIN is set or alwaysUv is.
 *
 * @param request Parameters.
 *
 * @return SECURITY_KEY_CTAP_STATUS_OK, PUAT_REQUIRED without pinUvAuthParam, or the status of the
 *         protocol and token checks.
 */
static enum security_key_ctap_status
security_key_client_pin_check_config(const struct security_key_ctap_config *request)
{
	uint8_t message[SECURITY_KEY_CLIENT_PIN_CONFIG_MESSAGE_HEAD_SIZE +
			SECURITY_KEY_CLIENT_PIN_CONFIG_PARAMETERS_SIZE_MAX];
	const size_t size = SECURITY_KEY_CLIENT_PIN_CONFIG_MESSAGE_HEAD_SIZE +
			    request->subcommand_parameters.size;
	enum security_key_ctap_status status;

	if (!request->pin_auth.parameter_present) {
		return SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED;
	}
	status = security_key_client_pin_check_auth_protocol(&request->pin_auth);
	if (status != SECURITY_KEY_CTAP_STATUS_OK) {
		return status;
	}

	/* 32 x 0xff, the command, the subcommand, then subCommandParams. */
	(void)memset(message, SECURITY_KEY_CLIENT_PIN_CONFIG_PADDING,
		     SECURITY_KEY_CLIENT_PIN_CONFIG_PADDING_SIZE);
	message[SECURITY_KEY_CLIENT_PIN_CONFIG_PADDING_SIZE] =
		(uint8_t)SECURITY_KEY_CTAP_COMMAND_CONFIG;
	message[SECURITY_KEY_CLIENT_PIN_CONFIG_PADDING_SIZE + 1U] = (uint8_t)request->subcommand;
	if (request->subcommand_parameters.data != NULL) {
		(void)memcpy(&message[SECURITY_KEY_CLIENT_PIN_CONFIG_MESSAGE_HEAD_SIZE],
			     request->subcommand_parameters.data,
			     request->subcommand_parameters.size);
	}

	status = security_key_client_pin_check_token(
		&request->pin_auth, message, size,
		SECURITY_KEY_CTAP_PERMISSION_AUTHENTICATOR_CONFIG);
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		security_key_client_pin_state.token.used = true;
	}

	return status;
}

/**
 * @brief Answer authenticatorConfig.
 *
 * Subcommand answered: toggleAlwaysUv. A token with the acfg permission is needed when a PIN is
 * set or alwaysUv is; authenticatorConfig does not spend it.
 *
 * @param parameters CBOR parameters: the request without its command byte.
 * @param size Size of the parameters.
 * @param[out] health Health of the secure element seen by the request.
 *
 * @return Status of the response, a status only.
 */
enum security_key_ctap_status
security_key_client_pin_configure(const uint8_t *parameters, size_t size,
				  enum security_key_ctap_health *health)
{
	struct security_key_ctap_config request;
	struct security_key_store_state store = {0};
	enum security_key_ctap_status status;

	*health = SECURITY_KEY_CTAP_HEALTH_UNCHANGED;

	status = security_key_ctap_decode_config(parameters, size, &request);
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (request.subcommand != SECURITY_KEY_CTAP_CONFIG_TOGGLE_ALWAYS_UV)) {
		status = SECURITY_KEY_CTAP_STATUS_INVALID_SUBCOMMAND;
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) &&
	    (request.subcommand_parameters.size >
	     SECURITY_KEY_CLIENT_PIN_CONFIG_PARAMETERS_SIZE_MAX)) {
		status = SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_read(&store, health);
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && (store.pin_set || store.always_uv)) {
		status = security_key_client_pin_check_config(&request);
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		store.always_uv = !store.always_uv;
		status = security_key_client_pin_write(&store, health);
	}

	return status;
}

/**
 * @brief Verify the pinUvAuthParam of authenticatorCredentialManagement with the token.
 *
 * @param pin_auth pinUvAuthParam and pinUvAuthProtocol.
 * @param message Message that the tag covers: the subcommand, then subCommandParams.
 * @param size Size of the message.
 * @param relying_party_id_hash rpIdHash of the credentials of the subcommand: a token bound to
 *        another relying party is refused. NULL for a subcommand of every relying party: a token
 *        bound to any is refused.
 *
 * @retval SECURITY_KEY_CTAP_STATUS_OK                Verified.
 * @retval SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED     No pinUvAuthParam.
 * @retval SECURITY_KEY_CTAP_STATUS_MISSING_PARAMETER No pinUvAuthProtocol.
 * @retval SECURITY_KEY_CTAP_STATUS_INVALID_PARAMETER A protocol that is not supported.
 * @retval SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID  No usable token, a wrong tag, no cm
 *                                                    permission, or another relying party.
 */
enum security_key_ctap_status
security_key_client_pin_verify_management(const struct security_key_ctap_pin_auth *pin_auth,
					  const uint8_t *message, size_t size,
					  const uint8_t *relying_party_id_hash)
{
	struct security_key_client_pin_token *const token = &security_key_client_pin_state.token;
	enum security_key_ctap_status status;

	if (!pin_auth->parameter_present) {
		return SECURITY_KEY_CTAP_STATUS_PUAT_REQUIRED;
	}
	status = security_key_client_pin_check_auth_protocol(pin_auth);
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		status = security_key_client_pin_check_token(
			pin_auth, message, size,
			SECURITY_KEY_CTAP_PERMISSION_CREDENTIAL_MANAGEMENT);
	}
	if ((status == SECURITY_KEY_CTAP_STATUS_OK) && token->relying_party_bound &&
	    ((relying_party_id_hash == NULL) ||
	     !security_key_client_pin_equal(relying_party_id_hash, token->relying_party_id_hash,
					    sizeof(token->relying_party_id_hash)))) {
		status = SECURITY_KEY_CTAP_STATUS_PIN_AUTH_INVALID;
	}
	if (status == SECURITY_KEY_CTAP_STATUS_OK) {
		token->used = true;
	}

	return status;
}

/**
 * @brief Tell whether the token can still verify a request: an enumeration started with it ends
 * with it.
 *
 * @retval true  Given, and within its timers.
 * @retval false None, or its time is over.
 */
bool security_key_client_pin_token_alive(void)
{
	return security_key_client_pin_token_usable();
}

/**
 * @brief Spend the token: a registration or an authentication had the user presence.
 *
 * @internal
 * CTAP 2.1 clears the permissions of the token but lbw, and its user verified flag: without
 * large blobs, nothing is left of it.
 * @endinternal
 */
void security_key_client_pin_spend_token(void)
{
	security_key_client_pin_forget_token();
}

/**
 * @brief Agree on a secret with a key agreement key of the platform, for an extension
 * (hmac-secret): the key agreement key of ClientPIN, of this power cycle.
 *
 * @param protocol PIN/UV auth protocol.
 * @param platform_key Public key of the platform: 0x04, X, Y.
 * @param[out] secret Shared secret, erased on an error.
 *
 * @retval 0       Agreed.
 * @retval -EINVAL No such protocol, no key agreement key, or a public key not on the curve.
 * @retval -EIO    The engine fails.
 */
int security_key_client_pin_agree_extension(uint32_t protocol, const uint8_t *platform_key,
					    struct security_key_pin_protocol_secret *secret)
{
	return security_key_pin_protocol_agree(&security_key_client_pin_state.key_agreement,
					       protocol, platform_key, secret);
}

/**
 * @brief Apply a power cycle: the interface stopped.
 *
 * Destroys the key agreement key, clears the count of wrong PINs in a row and forgets the token.
 */
void security_key_client_pin_power_cycle(void)
{
	security_key_pin_protocol_destroy(&security_key_client_pin_state.key_agreement);
	security_key_client_pin_state.consecutive_failures = 0U;
	security_key_client_pin_forget_token();
}
