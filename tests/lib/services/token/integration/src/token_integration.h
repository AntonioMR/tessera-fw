/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared code of the integration tests of the token service: the transport side of the token,
 * the application side of its channels, and the STSAFE-A120 emulator.
 *
 * The test thread is cooperative: the queue of the token runs only while the test waits, so a
 * test can submit and take before the operation runs.
 */

#ifndef TOKEN_INTEGRATION_H_
#define TOKEN_INTEGRATION_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>

#include <tessera/application.h>
#include <tessera/token.h>

/*
 * Longest wait for an answer or a state of the token: an operation may use the secure element,
 * or wait for its timeouts when the secure element does not answer.
 */
#define TOKEN_INTEGRATION_TIMEOUT K_SECONDS(5)

/* Wait that shows that no event comes, and that lets the queue of the token run. */
#define TOKEN_INTEGRATION_SILENCE K_MSEC(50)

/* Longest wait of a management call to the token. */
#define TOKEN_INTEGRATION_CALL_TIMEOUT K_SECONDS(2)

/* The emulator of the secure element. */
extern const struct emul *const token_integration_emulator;

/* Answer of the last operation. */
extern uint8_t token_integration_answer[TOKEN_ANSWER_SIZE_MAX];

/* Length of token_integration_answer. */
extern size_t token_integration_answer_length;

/**
 * @brief Start the crypto service and the token once, for the whole suite. Before, the token
 * refuses every call.
 */
void token_integration_start_modules(void);

/**
 * @brief Publish a lifecycle state of the application, without a pending confirmation.
 *
 * @param lifecycle_state Lifecycle state.
 */
void token_integration_publish_lifecycle(enum application_lifecycle_state lifecycle_state);

/**
 * @brief Publish the state of the application in Run, with or without a pending confirmation of
 * the USB transport.
 *
 * @param other_pending A confirmation of another requester is pending.
 */
void token_integration_publish_application_state(bool other_pending);

/**
 * @brief Wait until the token announces an availability.
 *
 * @param available Availability to wait for.
 */
void token_integration_wait_for_availability(bool available);

/**
 * @brief Wait until the token announces a request that waits for the user.
 *
 * @param request Expected request.
 */
void token_integration_wait_for_announcement(enum application_confirmation_request request);

/**
 * @brief Wait until the token announces a health.
 *
 * @param healthy Expected health.
 *
 * @return true if announced within TOKEN_INTEGRATION_TIMEOUT.
 */
bool token_integration_wait_for_health(bool healthy);

/**
 * @brief Publish the outcome of the setup request, as the application does.
 *
 * @param type Outcome.
 */
void token_integration_publish_outcome(enum application_event_type type);

/**
 * @brief Publish the outcome of the user presence of a command, as the application does.
 *
 * @param type Outcome.
 */
void token_integration_publish_presence_outcome(enum application_event_type type);

/**
 * @brief Publish the outcome of a request of the token, as the application does.
 *
 * @param request Request.
 * @param type Outcome.
 */
void token_integration_publish_request_outcome(enum application_confirmation_request request,
					       enum application_event_type type);

/**
 * @brief Give the token a new secure element, in its factory state, and the application in Run.
 *
 * @param paired The unit is paired with it: host keys in it and in the provisioning data.
 * @param configured Its symmetric key slots take keys, as the configuration of production leaves
 *                   them. Needs paired.
 */
void token_integration_new_secure_element(bool paired, bool configured);

/**
 * @brief Bring the application back to Run, and wait for the crypto service and the token.
 */
void token_integration_return_to_run(void);

/**
 * @brief Drop the events of the token not taken yet.
 */
void token_integration_purge_events(void);

/**
 * @brief Take the next event of the token.
 *
 * @param[out] event Event.
 * @param timeout Longest wait.
 *
 * @return 0, or -EAGAIN without an event within the timeout.
 */
int token_integration_next_event(struct token_event_message *event, k_timeout_t timeout);

/**
 * @brief Wait for the announcement of an answer, then take it into token_integration_answer.
 *
 * @return Result of token_take_answer().
 */
int token_integration_take(void);

/**
 * @brief Run an operation on the USB session: submit it, then take its answer.
 *
 * @param operation Operation.
 * @param command Command APDU, or NULL.
 * @param length Length of the command.
 *
 * @return Result of token_take_answer().
 */
int token_integration_run(enum token_operation operation, const uint8_t *command, size_t length);

/**
 * @brief Run a command APDU, which must be answered with a bare status word.
 *
 * @param command Command APDU, or NULL.
 * @param length Length of the command.
 *
 * @return Status word of the answer.
 */
uint16_t token_integration_status_word(const uint8_t *command, size_t length);

/**
 * @brief Power the card on and select the OpenPGP application.
 */
void token_integration_open_session(void);

/**
 * @brief Run VERIFY.
 *
 * @param reference P2: 81, 82 or 83.
 * @param pin PIN as text, NULL without data.
 *
 * @return Status word.
 */
uint16_t token_integration_verify(uint8_t reference, const char *pin);

/**
 * @brief Set the first PINs through the setup request, confirmed by the user.
 *
 * @param user_pin User PIN.
 * @param admin_pin Admin PIN.
 * @param resetting_code Resetting code, NULL for none.
 */
void token_integration_set_up(const char *user_pin, const char *admin_pin,
			      const char *resetting_code);

/**
 * @brief Ask for the setup with PINs as text.
 *
 * @param user_pin User PIN.
 * @param admin_pin Admin PIN.
 * @param resetting_code Resetting code, NULL for none.
 * @param[out] invalid_pin As token_request_setup(). May be NULL.
 *
 * @return Result of token_request_setup().
 */
int token_integration_request_setup(const char *user_pin, const char *admin_pin,
				    const char *resetting_code, enum token_pin *invalid_pin);

/**
 * @brief Read the state of the first use.
 *
 * @return The state.
 */
struct token_setup_state token_integration_read_setup(void);

#endif /* TOKEN_INTEGRATION_H_ */
