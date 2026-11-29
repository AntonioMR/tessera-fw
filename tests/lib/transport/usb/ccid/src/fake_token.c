/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake token service of the CCID tests. See fake_token.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/token.h>

#include "fake_token.h"

/* Number of operations. */
#define FAKE_TOKEN_OPERATION_COUNT 3U

/* State of the operation. */
enum fake_token_state {
	/* No operation. */
	FAKE_TOKEN_STATE_IDLE,
	/* The operation waits for its latency. */
	FAKE_TOKEN_STATE_RUNNING,
	/* The answer waits for token_take_answer(). */
	FAKE_TOKEN_STATE_ANSWERED,
};

/* Answer to an operation. */
struct fake_token_answer {
	/* Result of token_take_answer(). */
	int result;
	/* Length of the answer. */
	size_t length;
	/* Answer. */
	uint8_t data[TOKEN_ANSWER_SIZE_MAX];
};

const uint8_t fake_token_answer_to_reset[] = {0x3B, 0x81, 0x80, 0x01, 0x80, 0x80};

const size_t fake_token_answer_to_reset_length = sizeof(fake_token_answer_to_reset);

/* Answer of each operation. */
static struct fake_token_answer fake_token_answers[FAKE_TOKEN_OPERATION_COUNT];

/* What the token received. */
static struct fake_token_record fake_token_received;

/* State: enum fake_token_state. */
static atomic_t fake_token_state;

/* The token accepts operations. */
static atomic_t fake_token_available;

/* Submissions still refused as busy. */
static atomic_t fake_token_busy;

/* Latency of the operations. */
static k_timeout_t fake_token_latency;

/* Operation running. */
static enum token_operation fake_token_operation;

/**
 * @brief Announce the answer of the operation, after its latency. Runs on the system work queue.
 *
 * @param work Unused.
 */
static void fake_token_on_answer(struct k_work *work)
{
	const struct token_event_message event = {
		.type = TOKEN_EVENT_TYPE_ANSWERED,
		.transport = TOKEN_TRANSPORT_USB,
	};

	ARG_UNUSED(work);

	if (atomic_cas(&fake_token_state, FAKE_TOKEN_STATE_RUNNING, FAKE_TOKEN_STATE_ANSWERED)) {
		(void)zbus_chan_pub(&token_event_channel, &event, K_MSEC(100));
	}
}

/* Delayable work item that announces the answer. */
static K_WORK_DELAYABLE_DEFINE(fake_token_answer_work, fake_token_on_answer);

void fake_token_reset(void)
{
	(void)k_work_cancel_delayable(&fake_token_answer_work);
	atomic_set(&fake_token_state, FAKE_TOKEN_STATE_IDLE);
	atomic_set(&fake_token_busy, 0);
	fake_token_latency = K_NO_WAIT;
	(void)memset(&fake_token_received, 0, sizeof(fake_token_received));
	(void)memset(fake_token_answers, 0, sizeof(fake_token_answers));

	fake_token_set_answer(TOKEN_OPERATION_POWER_ON, 0, fake_token_answer_to_reset,
			      fake_token_answer_to_reset_length);
	fake_token_set_answer(TOKEN_OPERATION_POWER_OFF, 0, NULL, 0U);
	fake_token_set_answer(TOKEN_OPERATION_COMMAND, 0, (const uint8_t[]){0x90, 0x00}, 2U);
}

void fake_token_set_available(bool available)
{
	const struct token_state_message state = {.available = available};

	atomic_set(&fake_token_available, available ? 1 : 0);
	zassert_ok(zbus_chan_pub(&token_state_channel, &state, K_MSEC(100)));
}

void fake_token_set_latency(k_timeout_t latency)
{
	fake_token_latency = latency;
}

void fake_token_set_answer(enum token_operation operation, int result, const uint8_t *answer,
			   size_t length)
{
	struct fake_token_answer *entry = &fake_token_answers[operation];

	__ASSERT_NO_MSG(length <= sizeof(entry->data));

	entry->result = result;
	entry->length = length;
	if (length > 0U) {
		(void)memcpy(entry->data, answer, length);
	}
}

void fake_token_set_busy(unsigned int count)
{
	atomic_set(&fake_token_busy, (atomic_val_t)count);
}

const struct fake_token_record *fake_token_record(void)
{
	return &fake_token_received;
}

int token_submit(enum token_transport transport, enum token_operation operation,
		 const uint8_t *command, size_t length)
{
	__ASSERT_NO_MSG(transport == TOKEN_TRANSPORT_USB);
	fake_token_received.attempts++;

	if (!atomic_get(&fake_token_available)) {
		return -EACCES;
	}

	if (atomic_get(&fake_token_busy) > 0) {
		(void)atomic_dec(&fake_token_busy);
		return -EBUSY;
	}

	if (atomic_get(&fake_token_state) != FAKE_TOKEN_STATE_IDLE) {
		return -EBUSY;
	}

	__ASSERT_NO_MSG(length <= TOKEN_COMMAND_SIZE_MAX);
	fake_token_received.submissions++;
	fake_token_received.operation = operation;
	fake_token_received.length = length;
	if (length > 0U) {
		(void)memcpy(fake_token_received.command, command, length);
	}

	fake_token_operation = operation;
	atomic_set(&fake_token_state, FAKE_TOKEN_STATE_RUNNING);
	(void)k_work_schedule(&fake_token_answer_work, fake_token_latency);

	return 0;
}

int token_take_answer(enum token_transport transport, uint8_t *answer, size_t size, size_t *length)
{
	const struct fake_token_answer *entry = &fake_token_answers[fake_token_operation];
	const atomic_val_t state = atomic_get(&fake_token_state);

	__ASSERT_NO_MSG(transport == TOKEN_TRANSPORT_USB);
	*length = 0U;

	if (state == FAKE_TOKEN_STATE_IDLE) {
		return -ENOENT;
	}

	if (state != FAKE_TOKEN_STATE_ANSWERED) {
		return -EAGAIN;
	}

	atomic_set(&fake_token_state, FAKE_TOKEN_STATE_IDLE);

	if (entry->result != 0) {
		return entry->result;
	}

	__ASSERT_NO_MSG(entry->length <= size);
	(void)memcpy(answer, entry->data, entry->length);
	*length = entry->length;

	return 0;
}

int token_release(enum token_transport transport)
{
	__ASSERT_NO_MSG(transport == TOKEN_TRANSPORT_USB);

	fake_token_received.releases++;
	(void)k_work_cancel_delayable(&fake_token_answer_work);
	atomic_set(&fake_token_state, FAKE_TOKEN_STATE_IDLE);

	return 0;
}
