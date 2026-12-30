/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: module, sessions of the transports and their operations.
 *
 * See <tessera/token.h>.
 *
 * - **Operations.** One exchange holds the operation of a transport, from token_submit() until
 *   token_take_answer(): the command, then the answer. Its state is atomic, since the transports
 *   submit and take from their own queues while the operation runs on the queue of the token.
 * - **Sessions.** A transport opens its session by powering the card on, and closes it by
 *   powering the card off or with token_release(). A command APDU needs an open session. Each
 *   session has its own APDU level (chain, response) and its own state of the application, both
 *   forgotten when it opens and when it closes.
 * - **Availability.** The token is available while the application is in Run. When it is not,
 *   every session closes and the operations are refused, also those submitted before.
 * - **Serial number of the card.** The product serial number of the provisioning data, or else
 *   the low 32 bits of the device ID, read once by the init.
 * - **Erase of the user data** (<tessera/user_data_erase.h>). In the services step, the token
 *   erases the card one part at a time, and leaves it in its factory state. Outside Run no command
 *   and no setup can write to it again.
 * - **First use.** The management interface asks for the setup through the request slot of the
 *   module: the handler checks the card and announces the request on token_state_channel, then
 *   returns. The application answers on application_event_channel; a confirmation stores the
 *   PINs. The copy of the PINs is erased after any outcome.
 * - **Health.** Each command and each setup tells whether the secure element worked or failed:
 *   the module publishes the health of the service on token_state_channel.
 * - **User presence.** A command that waits for a confirmation of the user (a key whose user
 *   interaction flag is on, or TERMINATE DF) keeps its exchange running and announces the request
 *   on token_state_channel, unless another confirmation is pending. The outcome of the
 *   application runs the command, or answers it with "security-related issue". token_release()
 *   of its transport and leaving Run withdraw the request.
 * - **Life cycle.** When the token becomes available, it finishes a factory reset that a power
 *   loss cut (token_lifecycle.h).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/hwinfo.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/drivers/provisioning_data.h>
#include <tessera/module_runtime.h>
#include <tessera/security_log.h>
#include <tessera/token.h>
#include <tessera/user_data_erase.h>

#include "token_apdu.h"
#include "token_area.h"
#include "token_lifecycle.h"
#include "token_openpgp.h"
#include "token_pin.h"
#include "token_store.h"
#include "token_test.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(token, CONFIG_TESSERA_TOKEN_LOG_LEVEL);

/** Start order of the token module: a domain service, after the security key. */
#define TOKEN_MODULE_ORDER 250

/** Notification priority of the module listener on each channel. */
#define TOKEN_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define TOKEN_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Longest device ID read from HWINFO: the low 32 bits are its last bytes. */
#define TOKEN_MODULE_DEVICE_ID_SIZE_MAX 16U

/** Provisioning data of the unit, or NULL on a board without provisioning data. */
#define TOKEN_MODULE_PROVISIONING_DATA                                                             \
	COND_CODE_1(DT_HAS_CHOSEN(tessera_provisioning_data),                                      \
		    (DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data))), (NULL))

BUILD_ASSERT(TOKEN_APDU_ANSWER_TO_RESET_SIZE <= TOKEN_ANSWER_SIZE_MAX,
	     "The answer to reset fits in an answer");
BUILD_ASSERT(TOKEN_APDU_SHORT_RESPONSE_SIZE_MAX + TOKEN_APDU_STATUS_WORD_SIZE <=
		     TOKEN_ANSWER_SIZE_MAX,
	     "A part of a response fits in an answer");
BUILD_ASSERT(TOKEN_OPENPGP_PRODUCT_SERIAL_NUMBER_MAX >= PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_MAX,
	     "Every product serial number is a serial number of the card");

/** State of the exchange. */
enum token_module_exchange_state {
	/** No operation: a transport may submit one. */
	TOKEN_MODULE_EXCHANGE_IDLE,
	/** An operation is queued or runs. */
	TOKEN_MODULE_EXCHANGE_RUNNING,
	/** The operation has ended: its answer waits for its transport. */
	TOKEN_MODULE_EXCHANGE_ANSWERED,
	/** Its transport gave the operation up: nobody takes its answer. */
	TOKEN_MODULE_EXCHANGE_ABANDONED,
};

/** The operation of a transport, from its submission until its answer is taken. */
struct token_module_exchange {
	/** Work item that runs the operation on the queue of the token. */
	struct module_runtime_work work;
	/** State: enum token_module_exchange_state. */
	atomic_t state;
	/** Transport that submitted the operation. */
	enum token_transport transport;
	/** Operation. */
	enum token_operation operation;
	/** Length of the command APDU. */
	size_t command_length;
	/** Command APDU of TOKEN_OPERATION_COMMAND. */
	uint8_t command[TOKEN_COMMAND_SIZE_MAX];
	/** Result of the operation, for token_take_answer(). */
	int result;
	/** Length of the answer. */
	size_t answer_length;
	/** Answer: the answer to reset, or the response APDU. */
	uint8_t answer[TOKEN_ANSWER_SIZE_MAX];
};

/** Session of a transport. */
struct token_module_session {
	/** Work item that closes the session for token_release(). */
	struct module_runtime_work release_work;
	/** Transport of the session. */
	enum token_transport transport;
	/** The card is powered on for the transport. Touched on the queue of the token only. */
	bool open;
	/** APDU level of the session: chain and response. */
	struct token_apdu_session apdu;
	/** State of the OpenPGP application in the session. */
	struct token_openpgp_session openpgp;
};

static int token_module_init(void);

/** Operation of the request slot of the module. */
enum token_module_operation {
	/** Ask for the setup of the first PINs. */
	TOKEN_MODULE_OPERATION_SETUP,
	/** Read the state of the first use. */
	TOKEN_MODULE_OPERATION_READ_SETUP,
};

/** The request slot and the data of its request. */
struct token_module_request {
	/** Request slot of the module runtime. */
	struct module_runtime_request request;
	/** Operation. */
	enum token_module_operation operation;
	/** Length of each PIN of a setup, in token_module_request_pins. */
	size_t lengths[TOKEN_PIN_COUNT];
	/** The PIN whose length is out of range, on -ERANGE. */
	enum token_pin invalid_pin;
	/** State read by TOKEN_MODULE_OPERATION_READ_SETUP. */
	struct token_setup_state setup_state;
};

/** The command that waits for a confirmation of the user. */
struct token_module_presence {
	/** A command waits for its confirmation. Changed on the module queue only. */
	bool pending;
	/** Request announced for the command. */
	enum application_confirmation_request request;
	/**
	 * The command. Its data stay in the exchange, or in the chain of its session, which nothing
	 * touches until the exchange ends.
	 */
	struct token_apdu_command command;
};

/** The setup that waits for the user. */
struct token_module_setup {
	/** A setup waits for the outcome of its confirmation. Changed on the module queue only. */
	bool pending;
	/** Status of the last setup request. */
	enum token_setup_status status;
	/** Length of each PIN. */
	size_t lengths[TOKEN_PIN_COUNT];
	/** The PINs, erased after the outcome. */
	uint8_t values[TOKEN_PIN_COUNT][TOKEN_PIN_SIZE_MAX];
};

/**
 * The token module: not essential. A fault of the secure element, or the module quarantined,
 * leaves the other functions of the badge running, with a reader without a card.
 */
MODULE_RUNTIME_DEFINE(token, TOKEN_MODULE_ORDER, CONFIG_TESSERA_TOKEN_QUEUE_PRIORITY,
		      CONFIG_TESSERA_TOKEN_QUEUE_STACK_SIZE, false, token_module_init,
		      CONFIG_TESSERA_TOKEN_JOB_TIME_LIMIT_MS);

/** The exchange of the operations. */
static struct token_module_exchange token_module_exchange;

/** Session of each transport. */
static struct token_module_session token_module_sessions[TOKEN_TRANSPORT_COUNT];

/** Provisioning data of the unit, which holds the product serial number. */
static const struct device *const token_module_provisioning_data = TOKEN_MODULE_PROVISIONING_DATA;

/** Set at the end of the init: the module runs the operations. */
static atomic_t token_module_initialised;

/** The token is available: the application is in Run. Written on the queue of the token. */
static atomic_t token_module_available;

/** State published on token_state_channel. Changed on the module queue only. */
static struct token_state_message token_module_state = {
	.available = false,
	.healthy = true,
	.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
	.erase_result = USER_DATA_ERASE_RESULT_NONE,
};

/** Erases one part of the card in the erase of the user data. */
static struct module_runtime_work token_module_erase_work;

/**
 * Step of the erase of the user data, USER_DATA_ERASE_STEP_NONE outside the Erase state. Used on
 * the module queue only.
 */
static enum user_data_erase_step token_module_erase_step = USER_DATA_ERASE_STEP_NONE;

/** Next part of the card to erase. Used on the module queue only. */
static size_t token_module_erase_next_part;

/** First error of the parts erased, 0 without one. Used on the module queue only. */
static int token_module_erase_error;

/** The request slot of the module, with the data of its request. */
static struct token_module_request token_module_request;

/** Copy of the PINs of the request in the slot. Erased when the request ends. */
static uint8_t token_module_request_pins[TOKEN_PIN_COUNT][TOKEN_PIN_SIZE_MAX];

/** The setup that waits for the user, and the status of the last one. */
static struct token_module_setup token_module_setup;

/** The command that waits for a confirmation of the user. */
static struct token_module_presence token_module_presence;

#ifdef CONFIG_TESSERA_TOKEN_TEST_SHELL
/** Delay of every command APDU, in milliseconds, set by the shell command of the test images. */
static atomic_t token_module_test_latency;

/**
 * @brief Delay every command APDU of the token, as a long operation of the secure element does.
 *
 * The delay runs on the queue of the token, before the command. Power on and power off are not
 * delayed.
 *
 * @param milliseconds Delay, 0 for none, at most TOKEN_TEST_LATENCY_MAX_MS.
 */
void token_module_set_test_latency(uint32_t milliseconds)
{
	atomic_set(&token_module_test_latency,
		   (atomic_val_t)MIN(milliseconds, TOKEN_TEST_LATENCY_MAX_MS));
}
#endif

/**
 * @brief Erase a buffer that held PINs.
 *
 * @param buffer Buffer.
 * @param size Size of the buffer.
 */
static void token_module_erase(void *buffer, size_t size)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0U; index < size; index++) {
		byte[index] = 0U;
	}
}

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 */
static void token_module_set_state(const struct token_state_message *state)
{
	int result;

	if ((state->available == token_module_state.available) &&
	    (state->healthy == token_module_state.healthy) &&
	    (state->confirmation_request == token_module_state.confirmation_request) &&
	    (state->erase_result == token_module_state.erase_result)) {
		return;
	}

	token_module_state = *state;

	result = zbus_chan_pub(&token_state_channel, &token_module_state,
			       TOKEN_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("State not published (%d)", result);
	}
}

/**
 * @brief Announce the request that waits for the user, if it changed.
 *
 * @param request Request, APPLICATION_CONFIRMATION_REQUEST_NONE to withdraw it.
 */
static void token_module_announce(enum application_confirmation_request request)
{
	struct token_state_message state = token_module_state;

	state.confirmation_request = request;
	token_module_set_state(&state);
}

/**
 * @brief Apply what a command or a setup tells of the health of the secure element.
 *
 * @param health Health seen.
 */
static void token_module_apply_health(enum token_openpgp_health health)
{
	struct token_state_message state = token_module_state;

	switch (health) {
	case TOKEN_OPENPGP_HEALTH_HEALTHY:
		state.healthy = true;
		break;
	case TOKEN_OPENPGP_HEALTH_FAULTY:
		LOG_WRN("Secure element fault");
		state.healthy = false;
		break;
	case TOKEN_OPENPGP_HEALTH_UNCHANGED:
	default:
		return;
	}

	token_module_set_state(&state);
}

/**
 * @brief Apply the health of the secure element from the result of an operation of the setup.
 *
 * @param result 0, or an error of token_store.h or token_pin.h.
 *
 * @return result.
 */
static int token_module_note_result(int result)
{
	switch (result) {
	case 0:
		token_module_apply_health(TOKEN_OPENPGP_HEALTH_HEALTHY);
		break;
	case -EIO:
	case -ENOSPC:
	case -EBADMSG:
		token_module_apply_health(TOKEN_OPENPGP_HEALTH_FAULTY);
		break;
	default:
		break;
	}

	return result;
}

/**
 * @brief Open or close a session: in both cases its APDU level and its application start anew.
 *
 * @param session Session.
 * @param open The card is powered on.
 */
static void token_module_set_session(struct token_module_session *session, bool open)
{
	session->open = open;
	token_apdu_reset(&session->apdu);
	token_openpgp_reset(&session->openpgp);
}

/**
 * @brief Write the response APDU of a whole command into the exchange.
 *
 * @param session Session of the transport.
 * @param exchange Exchange of the command.
 * @param command The command.
 * @param status_word Status word.
 * @param length Length of the response data in the buffer of the session.
 */
static void token_module_respond(struct token_module_session *session,
				 struct token_module_exchange *exchange,
				 const struct token_apdu_command *command, uint16_t status_word,
				 size_t length)
{
	exchange->answer_length = token_apdu_respond(&session->apdu, command, status_word, length,
						     exchange->answer, sizeof(exchange->answer));
}

/**
 * @brief End the operation of the exchange: erase its command, which may carry a PIN, then
 * announce its answer, unless its transport gave the operation up.
 *
 * @param exchange Exchange of the operation.
 */
static void token_module_complete(struct token_module_exchange *exchange)
{
	struct token_event_message event = {
		.type = TOKEN_EVENT_TYPE_ANSWERED,
		.transport = exchange->transport,
	};
	int result;

	(void)memset(exchange->command, 0, exchange->command_length);
	exchange->command_length = 0U;

	if (!atomic_cas(&exchange->state, TOKEN_MODULE_EXCHANGE_RUNNING,
			TOKEN_MODULE_EXCHANGE_ANSWERED)) {
		atomic_set(&exchange->state, TOKEN_MODULE_EXCHANGE_IDLE);
		return;
	}

	result = zbus_chan_pub(&token_event_channel, &event, TOKEN_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Answer of transport %d not announced (%d)", (int)event.transport, result);
	}
}

/**
 * @brief Ask the application for the confirmation of the user of a command.
 *
 * A confirmation of another requester already pending ends the command at once with
 * "security-related issue".
 *
 * @param session Session of the transport.
 * @param exchange Exchange of the command.
 * @param command The command, kept until the outcome.
 * @param request Request to announce.
 *
 * @return true when the command waits for the user; false when it is answered.
 */
static bool token_module_ask_presence(struct token_module_session *session,
				      struct token_module_exchange *exchange,
				      const struct token_apdu_command *command,
				      enum application_confirmation_request request)
{
	struct application_state_message application_state = {
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
	};

	(void)zbus_chan_read(&application_state_channel, &application_state,
			     TOKEN_MODULE_CHANNEL_TIMEOUT);
	if (application_state.confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_NONE) {
		LOG_INF("User presence busy: another confirmation is pending");
		token_module_respond(session, exchange, command, TOKEN_APDU_STATUS_SECURITY_ISSUE,
				     0U);
		return false;
	}

	token_module_presence.command = *command;
	token_module_presence.request = request;
	token_module_presence.pending = true;
	token_module_announce(request);
	LOG_INF("User presence asked (%d)", (int)request);

	return true;
}

/**
 * @brief The request that the application shows for a confirmation of a command.
 *
 * @param confirmation What the command waits for the user to confirm.
 *
 * @return Request: the user presence for the use of a key, the token reset for TERMINATE DF.
 */
static enum application_confirmation_request
token_module_confirmation_request(enum token_openpgp_confirmation confirmation)
{
	return (confirmation == TOKEN_OPENPGP_CONFIRMATION_FACTORY_RESET)
		       ? APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET
		       : APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE;
}

/**
 * @brief Run a command APDU of an open session: the APDU level, then the application.
 *
 * @param session Session of the transport.
 * @param exchange Exchange of the command, which receives the response APDU.
 *
 * @return true when the command waits for a confirmation of the user: its answer comes with the
 *         outcome.
 */
static bool token_module_run_command(struct token_module_session *session,
				     struct token_module_exchange *exchange)
{
	struct token_apdu_command command;
	struct token_openpgp_response response = {
		.data = token_apdu_response_buffer(&session->apdu),
		.size = TOKEN_APDU_DATA_SIZE_MAX,
	};

	if (token_apdu_receive(&session->apdu, exchange->command, exchange->command_length,
			       &command, exchange->answer, sizeof(exchange->answer),
			       &exchange->answer_length) == TOKEN_APDU_RECEPTION_ANSWERED) {
		return false;
	}

	token_openpgp_handle(&session->openpgp, &command, &response);
	token_module_apply_health(response.health);

	if (response.confirmation != TOKEN_OPENPGP_CONFIRMATION_NONE) {
		return token_module_ask_presence(
			session, exchange, &command,
			token_module_confirmation_request(response.confirmation));
	}

	token_module_respond(session, exchange, &command, response.status_word, response.length);

	return false;
}

/**
 * @brief Run an operation and keep its result and its answer in the exchange.
 *
 * @param exchange Exchange of the operation.
 *
 * @return true when a command waits for a confirmation of the user: the exchange stays running.
 */
static bool token_module_run(struct token_module_exchange *exchange)
{
	struct token_module_session *session = &token_module_sessions[exchange->transport];
	bool waits = false;

	exchange->result = 0;
	exchange->answer_length = 0U;

	if (!atomic_get(&token_module_available)) {
		exchange->result = -EACCES;
	} else {
		switch (exchange->operation) {
		case TOKEN_OPERATION_POWER_ON:
			token_module_set_session(session, true);
			exchange->answer_length = token_apdu_write_answer_to_reset(
				exchange->answer, sizeof(exchange->answer));
			LOG_DBG("Session %d open", (int)exchange->transport);
			break;
		case TOKEN_OPERATION_POWER_OFF:
			token_module_set_session(session, false);
			LOG_DBG("Session %d closed", (int)exchange->transport);
			break;
		case TOKEN_OPERATION_COMMAND:
			if (!session->open) {
				exchange->result = -EPERM;
				break;
			}
			waits = token_module_run_command(session, exchange);
			break;
		default:
			exchange->result = -EINVAL;
			break;
		}
	}

	return waits;
}

/**
 * @brief Run the operation of the exchange and announce its answer. Handler of its work item.
 *
 * An operation given up before it starts does not run. One given up while it runs is not
 * announced. A command that waits for the user is answered with the outcome.
 *
 * @param work work member of the exchange.
 */
static void token_module_on_exchange(struct module_runtime_work *work)
{
	struct token_module_exchange *exchange =
		CONTAINER_OF(work, struct token_module_exchange, work);

	if (atomic_get(&exchange->state) == TOKEN_MODULE_EXCHANGE_ABANDONED) {
		/* Erased before the exchange is free for the next operation. */
		token_module_complete(exchange);
		return;
	}

#ifdef CONFIG_TESSERA_TOKEN_TEST_SHELL
	if (exchange->operation == TOKEN_OPERATION_COMMAND) {
		k_msleep((int32_t)atomic_get(&token_module_test_latency));
	}
#endif

	if (token_module_run(exchange)) {
		return;
	}

	token_module_complete(exchange);
}

/**
 * @brief Answer the command that waited for the user, and end its exchange.
 *
 * A confirmed command runs, unless its transport gave it up meanwhile. Any other outcome ends it
 * with "security-related issue", without running it.
 *
 * @param confirmed The user confirmed the command.
 */
static void token_module_finish_presence(bool confirmed)
{
	struct token_module_exchange *exchange = &token_module_exchange;
	struct token_module_session *session = &token_module_sessions[exchange->transport];
	struct token_openpgp_response response = {
		.data = token_apdu_response_buffer(&session->apdu),
		.size = TOKEN_APDU_DATA_SIZE_MAX,
		.status_word = TOKEN_APDU_STATUS_SECURITY_ISSUE,
	};

	token_module_presence.pending = false;
	token_module_announce(APPLICATION_CONFIRMATION_REQUEST_NONE);

	if (confirmed && (atomic_get(&exchange->state) == TOKEN_MODULE_EXCHANGE_RUNNING)) {
		token_openpgp_handle_confirmed(&session->openpgp, &token_module_presence.command,
					       &response);
		token_module_apply_health(response.health);
	}

	token_module_respond(session, exchange, &token_module_presence.command,
			     response.status_word, response.length);
	(void)memset(&token_module_presence.command, 0, sizeof(token_module_presence.command));
	token_module_complete(exchange);
}

/**
 * @brief Close the session of a transport. Handler of its release work item.
 *
 * @param work release_work member of the session.
 */
static void token_module_on_release(struct module_runtime_work *work)
{
	struct token_module_session *session =
		CONTAINER_OF(work, struct token_module_session, release_work);

	if (token_module_presence.pending &&
	    (token_module_exchange.transport == session->transport)) {
		LOG_INF("User presence withdrawn: the transport gave the command up");
		token_module_finish_presence(false);
	}

	token_module_set_session(session, false);
	LOG_DBG("Session %d released", (int)session->transport);
}

/**
 * @brief Record the end of a setup in the security event log: done, rejected, timed out or
 * failed. A cancelled or busy setup is not recorded.
 *
 * @param status Status of the setup.
 */
static void token_module_record_setup(enum token_setup_status status)
{
	enum security_log_outcome outcome;

	switch (status) {
	case TOKEN_SETUP_STATUS_DONE:
		outcome = SECURITY_LOG_OUTCOME_SUCCEEDED;
		break;
	case TOKEN_SETUP_STATUS_REJECTED:
		outcome = SECURITY_LOG_OUTCOME_REJECTED;
		break;
	case TOKEN_SETUP_STATUS_TIMED_OUT:
		outcome = SECURITY_LOG_OUTCOME_TIMED_OUT;
		break;
	case TOKEN_SETUP_STATUS_FAILED:
		outcome = SECURITY_LOG_OUTCOME_FAILED;
		break;
	default:
		return;
	}

	security_log_record(SECURITY_LOG_EVENT_PIN_SETUP, (uint8_t)outcome, 0U, 0U);
}

/**
 * @brief End the setup that waits for the user: erase its PINs, withdraw its request, and record
 * its end in the security event log.
 *
 * @param status Status of the setup.
 */
static void token_module_end_setup(enum token_setup_status status)
{
	token_module_erase(token_module_setup.values, sizeof(token_module_setup.values));
	(void)memset(token_module_setup.lengths, 0, sizeof(token_module_setup.lengths));
	token_module_setup.pending = false;
	token_module_setup.status = status;
	token_module_announce(APPLICATION_CONFIRMATION_REQUEST_NONE);
	token_module_record_setup(status);
}

/**
 * @brief Store the PINs of the setup that the user confirmed.
 */
static void token_module_finish_setup(void)
{
	const struct token_setup_pins pins = {
		.user_pin = token_module_setup.values[TOKEN_PIN_USER],
		.user_pin_length = token_module_setup.lengths[TOKEN_PIN_USER],
		.admin_pin = token_module_setup.values[TOKEN_PIN_ADMIN],
		.admin_pin_length = token_module_setup.lengths[TOKEN_PIN_ADMIN],
		.resetting_code = token_module_setup.values[TOKEN_PIN_RESETTING_CODE],
		.resetting_code_length = token_module_setup.lengths[TOKEN_PIN_RESETTING_CODE],
	};
	const int result = token_module_note_result(token_pin_set_up(&pins));

	if (result != 0) {
		LOG_ERR("PINs not stored (%d)", result);
		token_module_end_setup(TOKEN_SETUP_STATUS_FAILED);
		return;
	}

	LOG_INF("PINs set: the card left its factory state");
	token_module_end_setup(TOKEN_SETUP_STATUS_DONE);
}

/**
 * @brief Follow the lifecycle state of the application: the token is available in Run only.
 *
 * Leaving Run ends a command that waits for the user with "security-related issue", closes every
 * session, cancels a setup that waits for the user, and drops the copy of the OpenPGP area.
 * Entering Run finishes a factory reset that a power loss cut. Each change is published on
 * token_state_channel.
 *
 * @param message State of the application.
 */
static void token_module_on_application_state(const struct application_state_message *message)
{
	const bool available = (message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN);
	struct token_state_message state;

	if (available == (atomic_get(&token_module_available) != 0)) {
		return;
	}

	atomic_set(&token_module_available, available ? 1 : 0);
	if (!available) {
		if (token_module_presence.pending) {
			token_module_finish_presence(false);
		}
		for (size_t index = 0; index < ARRAY_SIZE(token_module_sessions); index++) {
			token_module_set_session(&token_module_sessions[index], false);
		}
		if (token_module_setup.pending) {
			token_module_end_setup(TOKEN_SETUP_STATUS_CANCELLED);
		}
		token_store_forget();
	}

	LOG_INF("Token %s", available ? "available" : "unavailable");

	state = token_module_state;
	state.available = available;
	token_module_set_state(&state);

	if (available && (token_module_note_result(token_lifecycle_resume()) != 0)) {
		LOG_ERR("Factory reset not finished");
	}
}

/**
 * @brief Erase the next part of the card in the erase of the user data, and report the result
 * after the last one. Handler of the erase work item.
 *
 * One part per run: a secure element that does not answer delays each part, and all of them
 * together would exceed the job time limit. A part that fails does not stop the others.
 *
 * @param work Unused.
 */
static void token_module_erase_card(struct module_runtime_work *work)
{
	struct token_state_message state;
	int result;

	/* The application went on without the result. */
	if (token_module_erase_step != USER_DATA_ERASE_STEP_SERVICES) {
		return;
	}

	result = token_lifecycle_erase_part(token_module_erase_next_part);
	if (result != 0) {
		LOG_ERR("Part %zu of the card not erased (%d)", token_module_erase_next_part,
			result);
		if (token_module_erase_error == 0) {
			token_module_erase_error = result;
		}
	}

	token_module_erase_next_part++;
	if (token_module_erase_next_part < TOKEN_LIFECYCLE_ERASE_PART_COUNT) {
		(void)module_runtime_work_submit(work);
		return;
	}

	/* The next need reads what the secure element holds. */
	token_store_forget();
	(void)token_module_note_result(token_module_erase_error);
	state = token_module_state;
	state.erase_result = (token_module_erase_error == 0) ? USER_DATA_ERASE_RESULT_DONE
							     : USER_DATA_ERASE_RESULT_FAILED;
	token_module_set_state(&state);
}

/**
 * @brief React to the application state in the erase of the user data: erase the card in the
 * services step, and forget the result after it.
 *
 * Called before token_module_on_application_state(), which may wait for the secure element: the
 * result of an earlier erase does not stay meanwhile. The erase runs after both.
 *
 * @param message State of the application.
 */
static void token_module_on_erase_step(const struct application_state_message *message)
{
	const enum user_data_erase_step step =
		(message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERASE)
			? (enum user_data_erase_step)message->user_data_erase_step
			: USER_DATA_ERASE_STEP_NONE;
	struct token_state_message state = token_module_state;

	if (step == token_module_erase_step) {
		return;
	}

	token_module_erase_step = step;
	state.erase_result = USER_DATA_ERASE_RESULT_NONE;
	token_module_set_state(&state);

	if (step == USER_DATA_ERASE_STEP_SERVICES) {
		token_module_erase_next_part = 0U;
		token_module_erase_error = 0;
		(void)module_runtime_work_submit(&token_module_erase_work);
	}
}

/**
 * @brief Apply the outcome of the confirmation of the command that waits for the user.
 *
 * @param type Outcome.
 */
static void token_module_on_presence_outcome(enum application_event_type type)
{
	switch (type) {
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED:
		LOG_INF("User presence confirmed");
		token_module_finish_presence(true);
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED:
	case APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT:
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED:
	case APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY:
		LOG_INF("User presence not confirmed (%d)", (int)type);
		token_module_finish_presence(false);
		break;
	default:
		break;
	}
}

/**
 * @brief Apply the outcome of the confirmation of the setup that waits for the user.
 *
 * @param type Outcome.
 */
static void token_module_on_setup_outcome(enum application_event_type type)
{
	switch (type) {
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED:
		token_module_finish_setup();
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED:
		LOG_INF("Setup rejected by the user");
		token_module_end_setup(TOKEN_SETUP_STATUS_REJECTED);
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT:
		LOG_INF("Setup timed out");
		token_module_end_setup(TOKEN_SETUP_STATUS_TIMED_OUT);
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED:
		LOG_INF("Setup cancelled");
		token_module_end_setup(TOKEN_SETUP_STATUS_CANCELLED);
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY:
		LOG_INF("Setup busy: another confirmation is pending");
		token_module_end_setup(TOKEN_SETUP_STATUS_BUSY);
		break;
	default:
		break;
	}
}

/**
 * @brief Handle an event of the application: the outcome of the command or of the setup that
 * waits for the user.
 *
 * @param message Event of application_event_channel.
 */
static void token_module_on_application_event(const struct application_event_message *message)
{
	if (message->confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_TOKEN) {
		return;
	}

	if (token_module_presence.pending &&
	    (message->confirmation_request == token_module_presence.request)) {
		token_module_on_presence_outcome(message->type);
	} else if (token_module_setup.pending && (message->confirmation_request ==
						  APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP)) {
		token_module_on_setup_outcome(message->type);
	} else {
		/* An outcome of a request already ended. */
	}
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void token_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &application_state_channel) {
		token_module_on_erase_step(message);
		token_module_on_application_state(message);
	} else if (channel == &application_event_channel) {
		token_module_on_application_event(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the channels of the application, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(token, token_listener, token_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, token_listener, TOKEN_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(application_event_channel, token_listener, TOKEN_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Check a transport.
 *
 * @param transport Transport.
 *
 * @return true if the transport is known.
 */
static bool token_module_is_transport(enum token_transport transport)
{
	return (uint32_t)transport < (uint32_t)TOKEN_TRANSPORT_COUNT;
}

/**
 * @brief Submit an operation to the token.
 *
 * The token copies the command and runs the operation on its queue, then announces the answer on
 * token_event_channel (TOKEN_EVENT_TYPE_ANSWERED). The answer waits for token_take_answer(), and
 * the token refuses other operations until then.
 *
 * @param transport Transport of the session.
 * @param operation Operation.
 * @param command   Command APDU of TOKEN_OPERATION_COMMAND. Ignored by the other operations.
 * @param length    Length of the command, at most TOKEN_COMMAND_SIZE_MAX. A command shorter
 *                  than its header is answered by the card.
 *
 * @retval 0         The operation is queued.
 * @retval -EINVAL   Unknown transport or operation, or a command of some length without its
 *                   buffer.
 * @retval -EMSGSIZE The command is longer than TOKEN_COMMAND_SIZE_MAX.
 * @retval -ENODEV   The token is not initialised.
 * @retval -EACCES   The token is not available.
 * @retval -EBUSY    An operation runs, or its answer has not been taken yet.
 * @retval <0        Error from module_runtime_work_submit().
 */
int token_submit(enum token_transport transport, enum token_operation operation,
		 const uint8_t *command, size_t length)
{
	struct token_module_exchange *exchange = &token_module_exchange;
	int result;

	if (!token_module_is_transport(transport) ||
	    ((uint32_t)operation > (uint32_t)TOKEN_OPERATION_COMMAND)) {
		return -EINVAL;
	}

	if (operation == TOKEN_OPERATION_COMMAND) {
		if (length > TOKEN_COMMAND_SIZE_MAX) {
			return -EMSGSIZE;
		}
		if ((command == NULL) && (length > 0U)) {
			return -EINVAL;
		}
	}

	if (!atomic_get(&token_module_initialised)) {
		return -ENODEV;
	}

	if (!atomic_get(&token_module_available)) {
		return -EACCES;
	}

	if (!atomic_cas(&exchange->state, TOKEN_MODULE_EXCHANGE_IDLE,
			TOKEN_MODULE_EXCHANGE_RUNNING)) {
		return -EBUSY;
	}

	exchange->transport = transport;
	exchange->operation = operation;
	exchange->command_length = 0U;
	if ((operation == TOKEN_OPERATION_COMMAND) && (length > 0U)) {
		(void)memcpy(exchange->command, command, length);
		exchange->command_length = length;
	}

	result = module_runtime_work_submit(&exchange->work);
	if (result < 0) {
		atomic_set(&exchange->state, TOKEN_MODULE_EXCHANGE_IDLE);
		return result;
	}

	return 0;
}

/**
 * @brief Take the answer of the operation of a transport.
 *
 * Copies the answer and frees the token for the next operation. A result other than -EAGAIN and
 * -ENOENT ends the operation, with or without its answer.
 *
 * @param transport Transport of the session.
 * @param answer    Buffer for the answer: the ATR, or the response APDU.
 * @param size      Size of the buffer. TOKEN_ANSWER_SIZE_MAX holds every answer.
 * @param length    Length of the answer, 0 without one.
 *
 * @retval 0        The answer is copied.
 * @retval -EINVAL  Unknown transport.
 * @retval -EAGAIN  The operation of the transport has not ended yet.
 * @retval -ENOENT  The transport has no operation.
 * @retval -EACCES  The token was no longer available when the operation ran.
 * @retval -EPERM   A command APDU without a session: the card was not powered on.
 * @retval -ENOBUFS The answer is longer than the buffer: it is dropped.
 */
int token_take_answer(enum token_transport transport, uint8_t *answer, size_t size, size_t *length)
{
	struct token_module_exchange *exchange = &token_module_exchange;
	const atomic_val_t state = atomic_get(&exchange->state);
	int result;

	*length = 0U;

	if (!token_module_is_transport(transport)) {
		return -EINVAL;
	}

	if ((state == TOKEN_MODULE_EXCHANGE_IDLE) || (state == TOKEN_MODULE_EXCHANGE_ABANDONED) ||
	    (exchange->transport != transport)) {
		return -ENOENT;
	}

	if (state != TOKEN_MODULE_EXCHANGE_ANSWERED) {
		return -EAGAIN;
	}

	result = exchange->result;
	if (result == 0) {
		if (exchange->answer_length > size) {
			result = -ENOBUFS;
		} else {
			(void)memcpy(answer, exchange->answer, exchange->answer_length);
			*length = exchange->answer_length;
		}
	}

	atomic_set(&exchange->state, TOKEN_MODULE_EXCHANGE_IDLE);

	return result;
}

/**
 * @brief End the session of a transport and give its operation up.
 *
 * For a transport that loses its link, for example an interface that the host disables. The
 * operation of the transport still runs to its end if it has started, but nobody takes its
 * answer, and the session of the transport ends after it. Call it from the context of the
 * transport.
 *
 * @param transport Transport of the session.
 *
 * @retval 0        Success.
 * @retval -EINVAL  Unknown transport.
 * @retval -ENODEV  The token is not initialised.
 * @retval <0       Error from module_runtime_work_submit().
 */
int token_release(enum token_transport transport)
{
	struct token_module_exchange *exchange = &token_module_exchange;
	int result;

	if (!token_module_is_transport(transport)) {
		return -EINVAL;
	}

	if (!atomic_get(&token_module_initialised)) {
		return -ENODEV;
	}

	if (exchange->transport == transport) {
		if (!atomic_cas(&exchange->state, TOKEN_MODULE_EXCHANGE_RUNNING,
				TOKEN_MODULE_EXCHANGE_ABANDONED)) {
			(void)atomic_cas(&exchange->state, TOKEN_MODULE_EXCHANGE_ANSWERED,
					 TOKEN_MODULE_EXCHANGE_IDLE);
		}
	}

	result = module_runtime_work_submit(&token_module_sessions[transport].release_work);

	return (result < 0) ? result : 0;
}

/**
 * @brief Ask for the setup: check the card, keep the PINs, announce the request.
 *
 * Runs on the queue of the token, for the request slot.
 *
 * @return 0 when the request waits for the user, or an error of token_request_setup().
 */
static int token_module_request_setup(void)
{
	struct application_state_message application_state = {
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
	};
	int result;

	if (!atomic_get(&token_module_available)) {
		return -ESHUTDOWN;
	}

	if (token_module_setup.pending) {
		return -EBUSY;
	}

	result = token_module_note_result(token_store_load());
	if (result != 0) {
		return result;
	}

	if (!token_area_is_factory(token_store_area())) {
		return -EALREADY;
	}

	/* The PIN key first: a secure element that is not configured is refused at once. */
	result = token_module_note_result(token_pin_prepare_key());
	if (result != 0) {
		return result;
	}

	(void)zbus_chan_read(&application_state_channel, &application_state,
			     TOKEN_MODULE_CHANNEL_TIMEOUT);
	if (application_state.confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_NONE) {
		return -EBUSY;
	}

	(void)memcpy(token_module_setup.values, token_module_request_pins,
		     sizeof(token_module_setup.values));
	(void)memcpy(token_module_setup.lengths, token_module_request.lengths,
		     sizeof(token_module_setup.lengths));
	token_module_setup.pending = true;
	token_module_setup.status = TOKEN_SETUP_STATUS_PENDING;
	token_module_announce(APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP);
	LOG_INF("Setup asked: waits for the user");

	return 0;
}

/**
 * @brief Read the state of the first use: factory state and status of the last setup.
 *
 * Runs on the queue of the token, for the request slot.
 *
 * @param[out] state State.
 *
 * @return 0, or an error of token_read_setup().
 */
static int token_module_read_setup(struct token_setup_state *state)
{
	int result;

	if (!atomic_get(&token_module_available)) {
		return -ESHUTDOWN;
	}

	result = token_module_note_result(token_store_load());
	if (result == -EPERM) {
		/* A unit that is not paired: its card stays in the factory state. */
		state->factory = true;
	} else if (result == 0) {
		state->factory = token_area_is_factory(token_store_area());
	} else {
		return result;
	}

	state->status = token_module_setup.status;

	return 0;
}

/**
 * @brief Run the request of the request slot. Handler of the slot.
 *
 * The copy of the PINs of the request is erased at its end.
 *
 * @param request request member of token_module_request.
 *
 * @return Result of the request.
 */
static int token_module_handle_request(struct module_runtime_request *request)
{
	struct token_module_request *token_request =
		CONTAINER_OF(request, struct token_module_request, request);
	int result;

	switch (token_request->operation) {
	case TOKEN_MODULE_OPERATION_SETUP:
		result = token_module_request_setup();
		break;
	case TOKEN_MODULE_OPERATION_READ_SETUP:
		result = token_module_read_setup(&token_request->setup_state);
		break;
	default:
		result = -EINVAL;
		break;
	}

	token_module_erase(token_module_request_pins, sizeof(token_module_request_pins));
	(void)memset(token_request->lengths, 0, sizeof(token_request->lengths));

	return result;
}

/**
 * @brief Ask to set the first PINs of the card, which leave its factory state.
 *
 * The token checks the PINs and the state of the card, keeps the PINs and asks the user for a
 * confirmation on a button, then returns: it does not wait for the user. On a confirmation it
 * stores the PINs in one atomic write of the secure element, and erases its copy of them after
 * any outcome. token_read_setup() gives the outcome.
 *
 * @param pins The PINs: the user PIN, the admin PIN and an optional resetting code.
 * @param[out] invalid_pin On -ERANGE, the PIN whose length is out of range. May be NULL.
 * @param timeout Longest wait for the token.
 *
 * @retval 0           The request waits for the user.
 * @retval -EINVAL     No PINs, or a PIN of some length without its bytes.
 * @retval -ERANGE     A PIN is shorter or longer than its limits.
 * @retval -EALREADY   The card is not in its factory state: the PINs change with the OpenPGP
 *                     commands.
 * @retval -EPERM      The unit is not paired with its secure element, or the secure element is not
 *                     configured.
 * @retval -EBUSY      A confirmation of the user is pending: this request, or another one.
 * @retval -EIO        The secure element failed.
 * @retval -EBADMSG    The OpenPGP area of the card is not valid.
 * @retval -ESHUTDOWN  The token or the crypto service is not available.
 * @retval -ENODEV     The token is not initialised.
 * @retval -EAGAIN     The token did not answer within the timeout.
 */
int token_request_setup(const struct token_setup_pins *pins, enum token_pin *invalid_pin,
			k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	const uint8_t *values[TOKEN_PIN_COUNT];
	size_t lengths[TOKEN_PIN_COUNT];
	int result;

	if (pins == NULL) {
		return -EINVAL;
	}

	values[TOKEN_PIN_USER] = pins->user_pin;
	lengths[TOKEN_PIN_USER] = pins->user_pin_length;
	values[TOKEN_PIN_RESETTING_CODE] = pins->resetting_code;
	lengths[TOKEN_PIN_RESETTING_CODE] = pins->resetting_code_length;
	values[TOKEN_PIN_ADMIN] = pins->admin_pin;
	lengths[TOKEN_PIN_ADMIN] = pins->admin_pin_length;

	for (size_t pin = 0U; pin < (size_t)TOKEN_PIN_COUNT; pin++) {
		if ((values[pin] == NULL) && (lengths[pin] != 0U)) {
			return -EINVAL;
		}
	}

	for (size_t pin = 0U; pin < (size_t)TOKEN_PIN_COUNT; pin++) {
		if (!token_area_pin_length_is_valid((enum token_pin)pin, lengths[pin])) {
			if (invalid_pin != NULL) {
				*invalid_pin = (enum token_pin)pin;
			}
			return -ERANGE;
		}
	}

	result = module_runtime_request_take(&token_module_request.request, end);
	if (result != 0) {
		return result;
	}

	for (size_t pin = 0U; pin < (size_t)TOKEN_PIN_COUNT; pin++) {
		if (lengths[pin] != 0U) {
			(void)memcpy(token_module_request_pins[pin], values[pin], lengths[pin]);
		}
		token_module_request.lengths[pin] = lengths[pin];
	}
	token_module_request.operation = TOKEN_MODULE_OPERATION_SETUP;

	if (module_runtime_request_run(&token_module_request.request, end,
				       MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT) != 0) {
		return -EAGAIN;
	}

	result = token_module_request.request.result;
	module_runtime_request_release(&token_module_request.request);

	return result;
}

/**
 * @brief Read the state of the first use of the card: factory state, and the status of the last
 * setup request.
 *
 * A unit that is not paired with its secure element has a card in its factory state.
 *
 * @param[out] state State.
 * @param timeout Longest wait for the token.
 *
 * @retval 0          Read.
 * @retval -EINVAL    No state.
 * @retval -EIO       The secure element failed.
 * @retval -EBADMSG   The OpenPGP area of the card is not valid.
 * @retval -ESHUTDOWN The token or the crypto service is not available.
 * @retval -ENODEV    The token is not initialised.
 * @retval -EAGAIN    The token did not answer within the timeout.
 */
int token_read_setup(struct token_setup_state *state, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	if (state == NULL) {
		return -EINVAL;
	}

	result = module_runtime_request_take(&token_module_request.request, end);
	if (result != 0) {
		return result;
	}

	token_module_request.operation = TOKEN_MODULE_OPERATION_READ_SETUP;

	if (module_runtime_request_run(&token_module_request.request, end,
				       MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT) != 0) {
		return -EAGAIN;
	}

	result = token_module_request.request.result;
	if (result == 0) {
		*state = token_module_request.setup_state;
	}
	module_runtime_request_release(&token_module_request.request);

	return result;
}

/**
 * @brief Read the product serial number from the provisioning data.
 *
 * @param[out] product_serial_number Product serial number.
 *
 * @retval 0       Success.
 * @retval -ENODEV The board has no provisioning data, or its device is not ready.
 * @retval -ERANGE The value is 0 or has more than 8 decimal digits.
 * @retval <0      Other error from the provisioning data, -ENOENT when production has not
 *                 written one.
 */
static int token_module_read_product_serial_number(uint32_t *product_serial_number)
{
	uint8_t value[PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_SIZE];
	uint32_t number;
	int result;

	if ((token_module_provisioning_data == NULL) ||
	    !device_is_ready(token_module_provisioning_data)) {
		return -ENODEV;
	}

	result = provisioning_data_read(token_module_provisioning_data,
					PROVISIONING_DATA_ITEM_PRODUCT_SERIAL_NUMBER, value,
					sizeof(value));
	if (result != 0) {
		return result;
	}

	number = sys_get_be32(value);
	if ((number == 0U) || (number > PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_MAX)) {
		return -ERANGE;
	}

	*product_serial_number = number;

	return 0;
}

/**
 * @brief Set the serial number of the card: the product serial number, or else the low 32 bits
 * of the device ID, as the USB serial number.
 *
 * A unit without either keeps the serial number 0.
 */
static void token_module_set_serial_number(void)
{
	uint8_t serial_number[TOKEN_OPENPGP_SERIAL_NUMBER_SIZE] = {0};
	uint8_t device_id[TOKEN_MODULE_DEVICE_ID_SIZE_MAX];
	uint32_t product_serial_number = 0U;
	ssize_t length;

	if ((token_module_read_product_serial_number(&product_serial_number) == 0) &&
	    (token_openpgp_encode_product_serial_number(product_serial_number, serial_number) ==
	     0)) {
		token_openpgp_set_serial_number(serial_number);
		LOG_INF("Card serial number: product serial number");
		return;
	}

	length = hwinfo_get_device_id(device_id, sizeof(device_id));
	if ((length > 0) &&
	    (token_openpgp_take_device_id(device_id, (size_t)length, serial_number) == 0)) {
		LOG_INF("Card serial number: device ID");
	} else {
		LOG_WRN("No serial number for the card (%d)", (int)length);
	}

	token_openpgp_set_serial_number(serial_number);
}

/**
 * @brief Init of the token module.
 *
 * Sets the serial number of the card, and reads the state of the application, published before
 * the module was prepared.
 *
 * @retval 0 Success.
 */
static int token_module_init(void)
{
	struct application_state_message application_state;

	token_module_set_serial_number();
	module_runtime_request_init(&token_module_request.request, MODULE_RUNTIME_GET(token),
				    token_module_handle_request);
	module_runtime_work_init(&token_module_erase_work, MODULE_RUNTIME_GET(token),
				 token_module_erase_card);

#ifdef CONFIG_TESSERA_TOKEN_TEST_SHELL
	/* The test latency delays the exchange: its limit covers the longest one. */
	module_runtime_work_init_with_limit(
		&token_module_exchange.work, MODULE_RUNTIME_GET(token), token_module_on_exchange,
		K_MSEC(CONFIG_TESSERA_TOKEN_JOB_TIME_LIMIT_MS + TOKEN_TEST_LATENCY_MAX_MS));
#else
	module_runtime_work_init(&token_module_exchange.work, MODULE_RUNTIME_GET(token),
				 token_module_on_exchange);
#endif
	atomic_set(&token_module_exchange.state, TOKEN_MODULE_EXCHANGE_IDLE);

	for (size_t index = 0; index < ARRAY_SIZE(token_module_sessions); index++) {
		token_module_sessions[index].transport = (enum token_transport)index;
		token_module_set_session(&token_module_sessions[index], false);
		module_runtime_work_init(&token_module_sessions[index].release_work,
					 MODULE_RUNTIME_GET(token), token_module_on_release);
	}

	if (zbus_chan_read(&application_state_channel, &application_state,
			   TOKEN_MODULE_CHANNEL_TIMEOUT) == 0) {
		token_module_on_erase_step(&application_state);
		token_module_on_application_state(&application_state);
	}

	atomic_set(&token_module_initialised, 1);

	return 0;
}
