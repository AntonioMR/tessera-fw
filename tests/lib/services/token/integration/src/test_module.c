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
#include "token_integration.h"
#include "token_openpgp.h"

MODULE_RUNTIME_DECLARE(token);

/* Longest device ID of the targets, as the token reads it. */
#define TEST_DEVICE_ID_SIZE_MAX 16U

/* SELECT of the OpenPGP application by its DF name. */
static const uint8_t test_select[] = {0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2,
				      0x76, 0x00, 0x01, 0x24, 0x01, 0x00};

/* An instruction that the card does not have. */
static const uint8_t test_unknown_instruction[] = {0x00, 0xFF, 0x00, 0x00, 0x00};

/**
 * @brief Start the modules once: before, the token refuses every call. Then a new secure
 * element, with a card in its factory state.
 *
 * @return Unused fixture.
 */
static void *module_setup(void)
{
	token_integration_start_modules();

	/* A card in its factory state, whatever an earlier suite left. */
	token_integration_new_secure_element(true, true);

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

	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN);
	token_integration_wait_for_availability(true);
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	token_integration_purge_events();
	(void)memset(token_integration_answer, 0, sizeof(token_integration_answer));
	token_integration_answer_length = 0U;
}

ZTEST_SUITE(token_module, NULL, module_setup, module_before, NULL, NULL);

ZTEST(token_module, test_token_is_not_essential)
{
	/* A fault or a quarantine of the token leaves the other functions of the badge running. */
	zassert_false(MODULE_RUNTIME_GET(token)->essential);
}

/** @verifies SW-06 */
ZTEST(token_module, test_power_on_answers_the_answer_to_reset)
{
	uint8_t expected[TOKEN_ANSWER_SIZE_MAX];
	const size_t expected_length = token_apdu_write_answer_to_reset(expected, sizeof(expected));

	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	zassert_equal(token_integration_answer_length, expected_length);
	zassert_mem_equal(token_integration_answer, expected, expected_length);
}

/** @verifies SW-06 */
ZTEST(token_module, test_commands_of_a_session_are_answered)
{
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	zassert_equal(token_integration_status_word(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_status_word(test_unknown_instruction,
						    sizeof(test_unknown_instruction)),
		      TOKEN_APDU_STATUS_INSTRUCTION_NOT_SUPPORTED);
	zassert_equal(token_integration_status_word(NULL, 0U), TOKEN_APDU_STATUS_WRONG_LENGTH);
}

/** @verifies FR-04 */
ZTEST(token_module, test_aid_carries_a_serial_number)
{
	uint8_t device_id[TEST_DEVICE_ID_SIZE_MAX];
	uint8_t select[5U + TOKEN_OPENPGP_AID_SIZE] = {0x00, 0xA4, 0x04, 0x00,
						       TOKEN_OPENPGP_AID_SIZE};
	ssize_t length;

	/*
	 * The test board has no product serial number: the serial number is the low 32 bits of the
	 * device ID, its last bytes (all of it on native_sim, half of it on the nRF52840).
	 */
	length = hwinfo_get_device_id(device_id, sizeof(device_id));
	zassert_true(length >= (ssize_t)TOKEN_OPENPGP_SERIAL_NUMBER_SIZE);
	zassert_mem_equal(&token_openpgp_aid()[TOKEN_OPENPGP_AID_SERIAL_NUMBER_OFFSET],
			  &device_id[length - (ssize_t)TOKEN_OPENPGP_SERIAL_NUMBER_SIZE],
			  TOKEN_OPENPGP_SERIAL_NUMBER_SIZE);

	(void)memcpy(&select[5], token_openpgp_aid(), TOKEN_OPENPGP_AID_SIZE);
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(token_integration_status_word(select, sizeof(select)),
		      TOKEN_APDU_STATUS_SUCCESS);
}

/** @verifies SW-06 */
ZTEST(token_module, test_chain_belongs_to_its_session)
{
	/* A piece of a chain of PUT DATA. */
	static const uint8_t piece[] = {0x10, 0xDA, 0x01, 0x01, 0x02, 0x41, 0x42};

	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	/* SELECT in the middle of the chain breaks it. */
	zassert_equal(token_integration_status_word(piece, sizeof(piece)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_equal(token_integration_status_word(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_LAST_COMMAND_EXPECTED);

	/* Powering the card off and on drops the chain. */
	zassert_equal(token_integration_status_word(piece, sizeof(piece)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(token_integration_status_word(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_SUCCESS);

	/* So does the release of the session. */
	zassert_equal(token_integration_status_word(piece, sizeof(piece)),
		      TOKEN_APDU_STATUS_SUCCESS);
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(token_integration_status_word(test_select, sizeof(test_select)),
		      TOKEN_APDU_STATUS_SUCCESS);
}

ZTEST(token_module, test_command_needs_a_session)
{
	zassert_equal(
		token_integration_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)),
		-EPERM);
	zassert_equal(token_integration_answer_length, 0U);

	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
	zassert_equal(token_integration_answer_length, 0U);

	zassert_equal(
		token_integration_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)),
		-EPERM);
}

ZTEST(token_module, test_one_operation_runs_at_a_time)
{
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U));

	/* Queued, not run yet. */
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_OFF, NULL, 0U),
		      -EBUSY);
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
					sizeof(token_integration_answer),
					&token_integration_answer_length),
		      -EAGAIN);

	/* Answered, not taken yet. */
	k_sleep(TOKEN_INTEGRATION_SILENCE);
	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_OFF, NULL, 0U),
		      -EBUSY);

	zassert_ok(token_integration_take());
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
}

ZTEST(token_module, test_take_without_an_operation)
{
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
					sizeof(token_integration_answer),
					&token_integration_answer_length),
		      -ENOENT);
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_COUNT, token_integration_answer,
					sizeof(token_integration_answer),
					&token_integration_answer_length),
		      -EINVAL);
	zassert_equal(token_integration_answer_length, 0U);
}

ZTEST(token_module, test_answer_longer_than_the_buffer_is_dropped)
{
	struct token_event_message event;

	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_ok(token_integration_next_event(&event, TOKEN_INTEGRATION_TIMEOUT));

	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
					TOKEN_APDU_ANSWER_TO_RESET_SIZE - 1U,
					&token_integration_answer_length),
		      -ENOBUFS);
	zassert_equal(token_integration_answer_length, 0U);

	/* The operation has ended: the token takes the next one. */
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
					sizeof(token_integration_answer),
					&token_integration_answer_length),
		      -ENOENT);
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U));
}

ZTEST(token_module, test_released_operation_is_not_announced)
{
	struct token_event_message event;

	/* Given up before it runs: it does not run, so the session stays closed. */
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));

	zassert_equal(token_integration_next_event(&event, TOKEN_INTEGRATION_SILENCE), -EAGAIN);
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
					sizeof(token_integration_answer),
					&token_integration_answer_length),
		      -ENOENT);
	zassert_equal(
		token_integration_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)),
		-EPERM);
}

ZTEST(token_module, test_release_ends_the_session_and_its_answer)
{
	struct token_event_message event;

	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	/* An answer that nobody takes. */
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_COMMAND, test_select,
				sizeof(test_select)));
	zassert_ok(token_integration_next_event(&event, TOKEN_INTEGRATION_TIMEOUT));
	zassert_ok(token_release(TOKEN_TRANSPORT_USB));

	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
					sizeof(token_integration_answer),
					&token_integration_answer_length),
		      -ENOENT);
	zassert_equal(
		token_integration_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)),
		-EPERM);
}

/** @verifies FW-07 */
ZTEST(token_module, test_token_is_unavailable_outside_run)
{
	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_ERROR);
	token_integration_wait_for_availability(false);

	zassert_equal(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_POWER_ON, NULL, 0U),
		      -EACCES);

	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN);
	token_integration_wait_for_availability(true);

	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
}

/** @verifies FW-07 */
ZTEST(token_module, test_leaving_run_ends_every_session)
{
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_ERROR);
	token_integration_wait_for_availability(false);
	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_RUN);
	token_integration_wait_for_availability(true);

	zassert_equal(
		token_integration_run(TOKEN_OPERATION_COMMAND, test_select, sizeof(test_select)),
		-EPERM);
}

/** @verifies FW-07 */
ZTEST(token_module, test_operation_queued_before_leaving_run_is_refused)
{
	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));

	/* The new state reaches the queue of the token before the command. */
	token_integration_publish_lifecycle(APPLICATION_LIFECYCLE_STATE_ERROR);
	zassert_ok(token_submit(TOKEN_TRANSPORT_USB, TOKEN_OPERATION_COMMAND, test_select,
				sizeof(test_select)));

	zassert_equal(token_integration_take(), -EACCES);
	zassert_equal(token_integration_answer_length, 0U);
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
	zassert_equal(token_take_answer(TOKEN_TRANSPORT_USB, token_integration_answer,
					sizeof(token_integration_answer),
					&token_integration_answer_length),
		      -ENOENT);
}

ZTEST(token_module, test_longest_command_is_accepted)
{
	/* SELECT with 255 bytes of name and Le: no such application. */
	static uint8_t command[TOKEN_COMMAND_SIZE_MAX] = {0x00, 0xA4, 0x04, 0x00, 0xFF};

	zassert_ok(token_integration_run(TOKEN_OPERATION_POWER_ON, NULL, 0U));
	zassert_equal(token_integration_status_word(command, sizeof(command)),
		      TOKEN_APDU_STATUS_NOT_FOUND);
}
