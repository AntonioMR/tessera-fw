/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake token service of the CCID tests: the functions of <tessera/token.h>, with answers, a
 * latency and refusals set by the tests. The answer is announced on token_event_channel from the
 * system work queue, as the token announces it from its own queue.
 */

#ifndef FAKE_TOKEN_H_
#define FAKE_TOKEN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>

#include <tessera/token.h>

/** What the fake token received. */
struct fake_token_record {
	/** Operations accepted. */
	unsigned int submissions;
	/** Calls of token_submit(), refused ones included. */
	unsigned int attempts;
	/** Calls of token_release(). */
	unsigned int releases;
	/** Last operation accepted. */
	enum token_operation operation;
	/** Length of the last command APDU. */
	size_t length;
	/** Last command APDU. */
	uint8_t command[TOKEN_COMMAND_SIZE_MAX];
};

/**
 * @brief Forget the operations and the settings: no latency, no refusal, the default answers
 * (a test ATR, and status word 9000 to every command APDU).
 */
void fake_token_reset(void);

/**
 * @brief Set the availability of the token and publish it on token_state_channel.
 *
 * @param available The token accepts operations.
 */
void fake_token_set_available(bool available);

/**
 * @brief Set the time each operation takes before its answer is announced.
 *
 * @param latency Latency.
 */
void fake_token_set_latency(k_timeout_t latency);

/**
 * @brief Set the answer to an operation.
 *
 * @param operation Operation.
 * @param result    Result given by token_take_answer().
 * @param answer    Answer, or NULL.
 * @param length    Length of the answer, at most TOKEN_ANSWER_SIZE_MAX.
 */
void fake_token_set_answer(enum token_operation operation, int result, const uint8_t *answer,
			   size_t length);

/**
 * @brief Refuse the next submissions as busy (-EBUSY).
 *
 * @param count Number of submissions refused.
 */
void fake_token_set_busy(unsigned int count);

/**
 * @brief What the fake token received.
 *
 * @return Record of the fake token.
 */
const struct fake_token_record *fake_token_record(void);

/** Test ATR of the fake token. */
extern const uint8_t fake_token_answer_to_reset[];

/** Length of fake_token_answer_to_reset. */
extern const size_t fake_token_answer_to_reset_length;

#endif /* FAKE_TOKEN_H_ */
