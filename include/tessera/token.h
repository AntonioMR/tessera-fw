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

#include <zephyr/zbus/zbus.h>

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
 * The token is available only while the application is in Run (token_state_channel). Outside
 * Run it refuses the operations, and every session ends.
 *
 * This version holds no card application yet. It answers SELECT with "file or application not
 * found", a command shorter than its header with "wrong length", and every other command with
 * "instruction not supported".
 * @{
 */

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

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_TOKEN_H_ */
