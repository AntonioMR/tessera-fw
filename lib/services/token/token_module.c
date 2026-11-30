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
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_openpgp.h"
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

/** The token module: essential, since the token is a function of the badge (FR-04). */
MODULE_RUNTIME_DEFINE(token, TOKEN_MODULE_ORDER, CONFIG_TESSERA_TOKEN_QUEUE_PRIORITY,
		      CONFIG_TESSERA_TOKEN_QUEUE_STACK_SIZE, true, token_module_init);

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
 * @brief Run a command APDU of an open session: the APDU level, then the application.
 *
 * @param session Session of the transport.
 * @param exchange Exchange of the command, which receives the response APDU.
 */
static void token_module_run_command(struct token_module_session *session,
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
		return;
	}

	token_openpgp_handle(&session->openpgp, &command, &response);

	exchange->answer_length =
		token_apdu_respond(&session->apdu, &command, response.status_word, response.length,
				   exchange->answer, sizeof(exchange->answer));
}

/**
 * @brief Run an operation and keep its result and its answer in the exchange.
 *
 * The command is erased once it has run: it may carry a PIN.
 *
 * @param exchange Exchange of the operation.
 */
static void token_module_run(struct token_module_exchange *exchange)
{
	struct token_module_session *session = &token_module_sessions[exchange->transport];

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
			token_module_run_command(session, exchange);
			break;
		default:
			exchange->result = -EINVAL;
			break;
		}
	}

	(void)memset(exchange->command, 0, exchange->command_length);
	exchange->command_length = 0U;
}

/**
 * @brief Run the operation of the exchange and announce its answer. Handler of its work item.
 *
 * An operation given up before it starts does not run. One given up while it runs is not
 * announced.
 *
 * @param work work member of the exchange.
 */
static void token_module_on_exchange(struct module_runtime_work *work)
{
	struct token_module_exchange *exchange =
		CONTAINER_OF(work, struct token_module_exchange, work);
	struct token_event_message event = {
		.type = TOKEN_EVENT_TYPE_ANSWERED,
		.transport = exchange->transport,
	};
	int result;

	if (atomic_get(&exchange->state) == TOKEN_MODULE_EXCHANGE_ABANDONED) {
		/* Erased before the exchange is free for the next operation. */
		(void)memset(exchange->command, 0, exchange->command_length);
		exchange->command_length = 0U;
		atomic_set(&exchange->state, TOKEN_MODULE_EXCHANGE_IDLE);
		return;
	}

#ifdef CONFIG_TESSERA_TOKEN_TEST_SHELL
	if (exchange->operation == TOKEN_OPERATION_COMMAND) {
		k_msleep((int32_t)atomic_get(&token_module_test_latency));
	}
#endif

	token_module_run(exchange);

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
 * @brief Close the session of a transport. Handler of its release work item.
 *
 * @param work release_work member of the session.
 */
static void token_module_on_release(struct module_runtime_work *work)
{
	struct token_module_session *session =
		CONTAINER_OF(work, struct token_module_session, release_work);

	token_module_set_session(session, false);
	LOG_DBG("Session %d released", (int)session->transport);
}

/**
 * @brief Follow the lifecycle state of the application: the token is available in Run only.
 *
 * Leaving Run closes every session. Each change is published on token_state_channel.
 *
 * @param message State of the application.
 */
static void token_module_on_application_state(const struct application_state_message *message)
{
	const bool available = (message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN);
	const struct token_state_message state = {.available = available};
	int result;

	if (available == (atomic_get(&token_module_available) != 0)) {
		return;
	}

	atomic_set(&token_module_available, available ? 1 : 0);
	if (!available) {
		for (size_t index = 0; index < ARRAY_SIZE(token_module_sessions); index++) {
			token_module_set_session(&token_module_sessions[index], false);
		}
	}

	LOG_INF("Token %s", available ? "available" : "unavailable");

	result = zbus_chan_pub(&token_state_channel, &state, TOKEN_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("State not published (%d)", result);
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
		token_module_on_application_state(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the application state, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(token, token_listener, token_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, token_listener, TOKEN_MODULE_OBSERVER_PRIORITY);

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

	module_runtime_work_init(&token_module_exchange.work, MODULE_RUNTIME_GET(token),
				 token_module_on_exchange);
	atomic_set(&token_module_exchange.state, TOKEN_MODULE_EXCHANGE_IDLE);

	for (size_t index = 0; index < ARRAY_SIZE(token_module_sessions); index++) {
		token_module_sessions[index].transport = (enum token_transport)index;
		token_module_set_session(&token_module_sessions[index], false);
		module_runtime_work_init(&token_module_sessions[index].release_work,
					 MODULE_RUNTIME_GET(token), token_module_on_release);
	}

	if (zbus_chan_read(&application_state_channel, &application_state,
			   TOKEN_MODULE_CHANNEL_TIMEOUT) == 0) {
		token_module_on_application_state(&application_state);
	}

	atomic_set(&token_module_initialised, 1);

	return 0;
}
