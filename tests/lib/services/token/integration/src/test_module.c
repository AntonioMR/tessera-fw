/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service: the module on its work queue, with the zbus channels.
 * The tests play the USB transport through the interface of the service, and the application on
 * its state channel.
 *
 * The test thread is cooperative: the queue of the token runs only while the test waits, so a
 * test can submit and take before the operation runs.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/token.h>

#include "token_apdu.h"
#include "token_openpgp.h"

/* Notification priority of the test listener. */
#define TEST_OBSERVER_PRIORITY 1

/* Longest wait for an answer or a state of the token. */
#define TEST_TIMEOUT K_SECONDS(1)

/* Wait that shows that no event comes, and that lets the queue of the token run. */
#define TEST_SILENCE K_MSEC(50)

/* Poll interval of a state. */
#define TEST_POLL_INTERVAL_MS 10

/* Polls of a state before TEST_TIMEOUT. */
#define TEST_POLL_COUNT 100

MODULE_RUNTIME_DECLARE(token);

/* SELECT of the OpenPGP application by its DF name. */
static const uint8_t test_select[] = {0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2,
				      0x76, 0x00, 0x01, 0x24, 0x01, 0x00};

/* GET DATA of the application related data. */
static const uint8_t test_get_data[] = {0x00, 0xCA, 0x00, 0x6E, 0x00};

/* Events published by the service. */
K_MSGQ_DEFINE(test_events, sizeof(struct token_event_message), 8, 4);

/* Answer of the last operation. */
static uint8_t test_answer[TOKEN_ANSWER_SIZE_MAX];

/* Length of test_answer. */
static size_t test_answer_length;

/**
 * @brief Listener of token_event_channel: queue each event for the test.
 *
 * Runs in the context of the publisher, the queue of the module.
 *
 * @param channel token_event_channel.
 */
static void test_on_event(const struct zbus_channel *channel)
{
	const struct token_event_message *message = zbus_chan_const_msg(channel);

	(void)k_msgq_put(&test_events, message, K_NO_WAIT);
}

ZBUS_LISTENER_DEFINE(test_event_listener, test_on_event);

ZBUS_CHAN_ADD_OBS(token_event_channel, test_event_listener, TEST_OBSERVER_PRIORITY);

/**
 * @brief Publish a lifecycle state of the application, as the application does.
 *
 * @param lifecycle_state Lifecycle state.
 */
static void test_publish_lifecycle_state(enum application_lifecycle_state lifecycle_state)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_USB_POWERED
					: APPLICATION_RUN_SUBSTATE_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Wait until the token announces an availability.
 *
 * @param available Availability to wait for.
 */
static void test_wait_for_availability(bool available)
{
	struct token_state_message state;

	for (int poll = 0; poll < TEST_POLL_COUNT; poll++) {
		zassert_ok(zbus_chan_read(&token_state_channel, &state, K_MSEC(100)));
		if (state.available == available) {
			return;
		}
		k_msleep(TEST_POLL_INTERVAL_MS);
	}

	zassert_unreachable("Availability %d not announced", (int)available);
}

/**
 * @brief Wait for the announcement of an answer, then take it into test_answer.
 *
 * @return Result of token_take_answer().
 */
static int test_take(void)
{
	struct token_event_message event;

	zassert_ok(k_msgq_get(&test_events, &event, TEST_TIMEOUT), "No answer announced");
	zassert_equal(event.type, TOKEN_EVENT_TYPE_ANSWERED);
	zassert_equal(event.transport, TOKEN_TRANSPORT_USB);

	return token_take_answer(TOKEN_TRANSPORT_USB, test_answer, sizeof(test_answer),
				 &test_answer_length);
}

/**
 * @brief Run an operation on the USB session: submit it, then take its answer.
 *
 * @param operation Operation.
 * @param command Command APDU, or NULL.
 * @param length Length of the command.
 *
 * @return Result of token_take_answer().
 */
static int test_run(enum token_operation operation, const uint8_t *command, size_t length)
{
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, operation, command, length));

	return test_take();
}

/**
 * @brief Run a command APDU, which must be answered with a bare status word.
 *
 * @param command Command APDU, or NULL.
 * @param length Length of the command.
 *
 * @return Status word of the answer.
 */
static uint16_t test_status_word(const uint8_t *command, size_t length)
{
	zassert_ok(test_run(TOKEN_OPERATION_COMMAND, command, length));
	zassert_equal(test_answer_length, TOKEN_APDU_STATUS_WORD_SIZE);

	return sys_get_be16(test_answer);
}

/**
 * @brief Start the module once. Before, the token refuses every call.
 *
 * @return Unused fixture.
 */
static void *module_setup(void)
{
	struct token_state_message state;

	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U),
		      -ENODEV);
	zassert_equal(token_release(TOKEN_TRANSPORT_USB), -ENODEV);

	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(token)));
	zassert_ok(module_runtime_start(MODULE_RUNTIME_GET(token), K_SECONDS(1)));

	/* The application is still in Init. */
	zassert_ok(zbus_chan_read(&token_state_channel, &state, K_MSEC(100)));
	zassert_false(state.available);

	return NULL;
}

/**
 * @brief Before each test: the application in Run, and no session, operation or event.
 *
 * @param fixture Unused.
 */
static void module_before(void *fixture)
{
	ARG_UNUSED(fixture);

	test_publish_lifecycle_state(APPLICATION_LIFECYCLE_STATE_RUN);
	test_wait_for_availability(true);
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));
	k_sleep(TEST_SILENCE);
	k_msgq_purge(&test_events);
	(void)memset(test_answer, 0, sizeof(test_answer));
	test_answer_length = 0U;
}

ZTEST_SUITE(token_module, NULL, module_setup, module_before, NULL, NULL);

/** @verifies SW-06 */
ZTEST(token_module, test_power_on_answers_the_answer_to_reset)
{
	uint8_t expected[TOKEN_ANSWER_SIZE_MAX];
	const size_t expected_length = token_apdu_write_answer_to_reset(expected, sizeof(expected));

	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	zassert_equal(test_answer_length, expected_length);
	zassert_mem_equal(test_answer, expected, expected_length);
}

/** @verifies SW-06 */
ZTEST(token_module, test_commands_of_a_session_are_answered)
{
	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	zassert_equal(test_status_word(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_status_word(test_get_data, sizeof(test_get_data)),
		      TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
	zassert_equal(test_status_word(NULL, 0U), TOKEN_APDU_STATUS_WRONG_LENGTH);
}

/** @verifies FR-04 */
ZTEST(token_module, test_aid_carries_a_serial_number)
{
	uint8_t device_id[TOKEN_OPENPGP_SERIAL_NUMBER_SIZE];
	uint8_t select[5U + TOKEN_OPENPGP_AID_SIZE] = {0x00, 0xA4, 0x04, 0x00,
						       TOKEN_OPENPGP_AID_SIZE};

	/*
	 * The test board has no provisioning data: the serial number is the low 32 bits of the
	 * device ID, all of it on native_sim.
	 */
	zassert_equal(hwinfo_get_device_id(device_id, sizeof(device_id)), sizeof(device_id));
	zassert_mem_equal(&token_openpgp_aid()[TOKEN_OPENPGP_AID_SERIAL_NUMBER_OFFSET], device_id,
			  sizeof(device_id));

	(void)memcpy(&select[5], token_openpgp_aid(), TOKEN_OPENPGP_AID_SIZE);
	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(test_status_word(select, sizeof(select)), TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(token_module, test_chain_belongs_to_its_session)
{
	/* A piece of a chain of PUT DATA. */
	static const uint8_t piece[] = {0x10, 0xDA, 0x01, 0x01, 0x02, 0x41, 0x42};

	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	/* SELECT in the middle of the chain breaks it. */
	zassert_equal(test_status_word(piece, sizeof(piece)), TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(test_status_word(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_LAST_COMMAND_EXPECTED);

	/* Powering the card off and on drops the chain. */
	zassert_equal(test_status_word(piece, sizeof(piece)), TOKEN_APDU_STATUS_SUCCESS);
	zassert_ok(test_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(test_status_word(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* So does the release of the session. */
	zassert_equal(test_status_word(piece, sizeof(piece)), TOKEN_APDU_STATUS_SUCCESS);
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));
	k_sleep(TEST_SILENCE);
	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(test_status_word(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_SUCCESS);
}

ZTEST(token_module, test_command_needs_a_session)
{
	zassert_equal(test_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)), -EPERM);
	zassert_equal(test_answer_length, 0U);

	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_ok(test_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
	zassert_equal(test_answer_length, 0U);

	zassert_equal(test_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)), -EPERM);
}

ZTEST(token_module, test_one_operation_runs_at_a_time)
{
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U));

	/* Queued, not run yet. */
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_OFF, NULL, 0U),
		      -EBUSY);
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, test_answer, sizeof(test_answer),
					&test_answer_length),
		      -EAGAIN);

	/* Answered, not taken yet. */
	k_sleep(TEST_SILENCE);
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_OFF, NULL, 0U),
		      -EBUSY);

	zassert_ok(test_take());
	zassert_ok(test_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
}

ZTEST(token_module, test_take_without_an_operation)
{
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, test_answer, sizeof(test_answer),
					&test_answer_length),
		      -ENOENT);
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_COUNT, test_answer, sizeof(test_answer),
					&test_answer_length),
		      -EINVAL);
	zassert_equal(test_answer_length, 0U);
}

ZTEST(token_module, test_answer_longer_than_the_buffer_is_dropped)
{
	struct token_event_message event;

	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_ok(k_msgq_get(&test_events, &event, TEST_TIMEOUT));

	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, test_answer,
					TOKEN_APDU_ANSWER_TO_RESET_SIZE - 1U, &test_answer_length),
		      -ENOBUFS);
	zassert_equal(test_answer_length, 0U);

	/* The operation has ended: the token takes the next one. */
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, test_answer, sizeof(test_answer),
					&test_answer_length),
		      -ENOENT);
	zassert_ok(test_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
}

ZTEST(token_module, test_released_operation_is_not_announced)
{
	struct token_event_message event;

	/* Given up before it runs: it does not run, so the session stays closed. */
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));

	zassert_equal(k_msgq_get(&test_events, &event, TEST_SILENCE), -EAGAIN);
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, test_answer, sizeof(test_answer),
					&test_answer_length),
		      -ENOENT);
	zassert_equal(test_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)), -EPERM);
}

ZTEST(token_module, test_release_ends_the_session_and_its_answer)
{
	struct token_event_message event;

	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	/* An answer that nobody takes. */
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_COMMAND, test_select,
				sizeof(test_select)));
	zassert_ok(k_msgq_get(&test_events, &event, TEST_TIMEOUT));
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));

	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, test_answer, sizeof(test_answer),
					&test_answer_length),
		      -ENOENT);
	zassert_equal(test_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)), -EPERM);
}

/** @verifies FW-07 */
ZTEST(token_module, test_token_is_unavailable_outside_run)
{
	test_publish_lifecycle_state(APPLICATION_LIFECYCLE_STATE_ERROR);
	test_wait_for_availability(false);

	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U),
		      -EACCES);

	test_publish_lifecycle_state(APPLICATION_LIFECYCLE_STATE_RUN);
	test_wait_for_availability(true);

	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
}

/** @verifies FW-07 */
ZTEST(token_module, test_leaving_run_ends_every_session)
{
	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	test_publish_lifecycle_state(APPLICATION_LIFECYCLE_STATE_ERROR);
	test_wait_for_availability(false);
	test_publish_lifecycle_state(APPLICATION_LIFECYCLE_STATE_RUN);
	test_wait_for_availability(true);

	zassert_equal(test_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)), -EPERM);
}

/** @verifies FW-07 */
ZTEST(token_module, test_operation_queued_before_leaving_run_is_refused)
{
	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	/* The new state reaches the queue of the token before the command. */
	test_publish_lifecycle_state(APPLICATION_LIFECYCLE_STATE_ERROR);
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_COMMAND, test_select,
				sizeof(test_select)));

	zassert_equal(test_take(), -EACCES);
	zassert_equal(test_answer_length, 0U);
}

ZTEST(token_module, test_invalid_calls_are_refused)
{
	static uint8_t long_command[TOKEN_COMMAND_SIZE_MAX + 1U];

	zassert_equal(token_submit(TOKEN_TRANSPORT_COUNT, TOKEN_OPERATION_POWER_ON, NULL, 0U),
		      -EINVAL);
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, (enum token_operation)99, NULL, 0U),
		      -EINVAL);
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_COMMAND, NULL, 5U),
		      -EINVAL);
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_COMMAND, long_command,
				   sizeof(long_command)),
		      -EMSGSIZE);
	zassert_equal(token_release(TOKEN_TRANSPORT_COUNT), -EINVAL);

	/* Nothing was queued. */
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, test_answer, sizeof(test_answer),
					&test_answer_length),
		      -ENOENT);
}

ZTEST(token_module, test_longest_command_is_accepted)
{
	/* SELECT with 255 bytes of name and Le: no such application. */
	static uint8_t command[TOKEN_COMMAND_SIZE_MAX] = {0x00, 0xA4, 0x04, 0x00, 0xFF};

	zassert_ok(test_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(test_status_word(command, sizeof(command)), TOKEN_APDU_STATUS_NOT_FOUND);
}
