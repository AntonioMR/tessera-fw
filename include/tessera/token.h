/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: public interface.
 */

#ifndef TESSERA_TOKEN_H_
#define TESSERA_TOKEN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/user_data_erase.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup token Token service
 * @ingroup services_layer
 * @brief Cryptographic token: the smart card that the transports expose to the host.
 *
 * The token is the card behind the CCID interface of the USB device. It answers the power on of
 * the card with its answer to reset (ATR), and each command APDU (ISO/IEC 7816-4) with a response
 * APDU. It does not know the framing of the transports: each transport has its own session of the
 * card (enum token_transport), so a later transport only adds its framing.
 *
 * An operation runs on the queue of the token, without blocking the transport: the transport
 * submits it with token_submit(), the token announces the answer on token_event_channel, and the
 * transport takes it with token_take_answer(). One operation runs at a time, whatever its
 * transport. A transport that ends its session meanwhile, for example when its interface is
 * disabled, gives its operation up with token_release().
 *
 * A signature, a decryption or an authentication with the user interaction flag of its key on
 * waits for a confirmation of the user on a button before its answer: the token announces
 * APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE on token_state_channel, and the answer comes with
 * the outcome, at most the confirmation timeout of the application later. The factory reset of
 * the card (TERMINATE DF) always waits that way, for APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET.
 * The transport keeps the host waiting meanwhile.
 *
 * The token is available only while the application is in Run (token_state_channel). Outside
 * Run it refuses the operations, and every session ends.
 *
 * The card holds the OpenPGP application (OpenPGP card 3.4). Its commands are short APDUs:
 * longer data come with command chaining, and longer responses in parts read with GET RESPONSE.
 *
 * The card has no default PIN. It leaves its factory state when the host sets its PINs with
 * token_request_setup(), which the user confirms on a button: the token announces the request on
 * token_state_channel, and the application publishes the outcome on application_event_channel
 * (requester APPLICATION_CONFIRMATION_REQUESTER_TOKEN). The secure element keeps an HMAC of each
 * PIN, never the PIN, and counts each wrong PIN before it compares it, so that a reset gives no
 * attempt back. The unit must be paired with its secure element and configured for its symmetric
 * key slots.
 *
 * The erase of the user data (<tessera/user_data_erase.h>) erases the keys, the PINs, the
 * certificates and the data objects, and leaves the card in its factory state.
 * @{
 */

/** Longest PIN, PW1, PW3 or resetting code: bytes of UTF-8. */
#define TOKEN_PIN_SIZE_MAX 127U

/** Shortest user PIN (PW1). */
#define TOKEN_USER_PIN_SIZE_MIN 6U

/** Shortest admin PIN (PW3). */
#define TOKEN_ADMIN_PIN_SIZE_MIN 8U

/** Shortest resetting code. */
#define TOKEN_RESETTING_CODE_SIZE_MIN 8U

/** A PIN of the card, in the order of the PW status bytes. */
enum token_pin {
	/** User PIN (PW1): signatures, decryption, authentication. */
	TOKEN_PIN_USER,
	/** Resetting code: a new PW1 without PW3. Optional. */
	TOKEN_PIN_RESETTING_CODE,
	/** Admin PIN (PW3): keys, data objects, factory reset. */
	TOKEN_PIN_ADMIN,
	/** Number of PINs. */
	TOKEN_PIN_COUNT,
};

/** The first PINs of the card, for token_request_setup(). */
struct token_setup_pins {
	/** User PIN (PW1). */
	const uint8_t *user_pin;
	/** Length of the user PIN, TOKEN_USER_PIN_SIZE_MIN to TOKEN_PIN_SIZE_MAX. */
	size_t user_pin_length;
	/** Admin PIN (PW3). */
	const uint8_t *admin_pin;
	/** Length of the admin PIN, TOKEN_ADMIN_PIN_SIZE_MIN to TOKEN_PIN_SIZE_MAX. */
	size_t admin_pin_length;
	/** Resetting code, NULL without one. */
	const uint8_t *resetting_code;
	/**
	 * Length of the resetting code: 0 without one, or TOKEN_RESETTING_CODE_SIZE_MIN to
	 * TOKEN_PIN_SIZE_MAX.
	 */
	size_t resetting_code_length;
};

/** Status of the last setup request. */
enum token_setup_status {
	/** No request since the start-up. */
	TOKEN_SETUP_STATUS_NONE = 0,
	/** The request waits for the user. */
	TOKEN_SETUP_STATUS_PENDING = 1,
	/** The user confirmed it, and the card holds its PINs: it left the factory state. */
	TOKEN_SETUP_STATUS_DONE = 2,
	/** The user rejected it. */
	TOKEN_SETUP_STATUS_REJECTED = 3,
	/** The user did not answer within the confirmation timeout of the application. */
	TOKEN_SETUP_STATUS_TIMED_OUT = 4,
	/** Cancelled: the application or the token left Run. */
	TOKEN_SETUP_STATUS_CANCELLED = 5,
	/** Not started: a request of another service was already waiting for the user. */
	TOKEN_SETUP_STATUS_BUSY = 6,
	/** The user confirmed it, but the secure element did not store the PINs. */
	TOKEN_SETUP_STATUS_FAILED = 7,
};

/** State of the first use of the card, from token_read_setup(). */
struct token_setup_state {
	/** The card is in its factory state: it has no PIN. */
	bool factory;
	/** Status of the last setup request. */
	enum token_setup_status status;
};

/** Longest command APDU: a short APDU with 255 bytes of data and Le (ISO/IEC 7816-4). */
#define TOKEN_COMMAND_SIZE_MAX 261U

/** Longest answer: a response APDU with 256 bytes of data and its status word. */
#define TOKEN_ANSWER_SIZE_MAX 258U

/** Transport of a session of the card. */
enum token_transport {
	/** CCID interface of the USB device. */
	TOKEN_TRANSPORT_USB,
	/** Number of transports. */
	TOKEN_TRANSPORT_COUNT,
};

/** Operation that a transport submits to the token. */
enum token_operation {
	/** Power the card on: a new session, whose answer is the ATR. */
	TOKEN_OPERATION_POWER_ON,
	/** Power the card off: the session ends, with an empty answer. */
	TOKEN_OPERATION_POWER_OFF,
	/** Command APDU of the session, whose answer is the response APDU. */
	TOKEN_OPERATION_COMMAND,
};

/** Message of token_state_channel. */
struct token_state_message {
	/** The token accepts operations: the application is in Run. */
	bool available;
	/**
	 * false after a fault: the secure element failed, or the OpenPGP area of the card is not
	 * valid. The next successful access to the secure element sets it again. A unit that is
	 * not paired or not configured is not faulty: its card stays in the factory state.
	 */
	bool healthy;
	/**
	 * Request that waits for a confirmation of the user:
	 * APPLICATION_CONFIRMATION_REQUEST_TOKEN_SETUP while a setup request waits,
	 * APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE while a command waits to use a key,
	 * APPLICATION_CONFIRMATION_REQUEST_TOKEN_RESET while TERMINATE DF waits,
	 * APPLICATION_CONFIRMATION_REQUEST_NONE otherwise. Announced NONE after each outcome, and
	 * to withdraw the request.
	 */
	enum application_confirmation_request confirmation_request;
	/**
	 * In the services step of the erase of the user data: whether the card is erased.
	 * USER_DATA_ERASE_RESULT_NONE before the end, and outside that step.
	 */
	enum user_data_erase_result erase_result;
};

/** Type of an event of the token. */
enum token_event_type {
	/** The operation of a transport has ended: its answer waits for token_take_answer(). */
	TOKEN_EVENT_TYPE_ANSWERED,
};

/** Message of token_event_channel. */
struct token_event_message {
	/** Type of the event. */
	enum token_event_type type;
	/** Transport whose operation the event is about. */
	enum token_transport transport;
};

/** State of the token service. Published by the token service only. */
ZBUS_CHAN_DECLARE(token_state_channel);

/** Events of the token service. Published by the token service only. */
ZBUS_CHAN_DECLARE(token_event_channel);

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
		 const uint8_t *command, size_t length);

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
int token_take_answer(enum token_transport transport, uint8_t *answer, size_t size, size_t *length);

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
int token_release(enum token_transport transport);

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
			k_timeout_t timeout);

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
int token_read_setup(struct token_setup_state *state, k_timeout_t timeout);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_TOKEN_H_ */
