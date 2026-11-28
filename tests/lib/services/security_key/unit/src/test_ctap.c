/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security key service: the CTAP 2 commands. The expected GetInfo results were
 * written by cbor2 (Python) with canonical=True from the same maps.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "fake_client_pin.h"
#include "fake_hmac_secret.h"
#include "fake_store.h"
#include "security_key_ctap.h"

/* Longest message of the tests, the default of the module. */
#define TEST_MESSAGE_SIZE_MAX 1024U

/*
 * Result of GetInfo: versions FIDO_2_0 and FIDO_2_1, extensions credProtect and hmac-secret,
 * the AAGUID, options rk true, up true,
 * plat false, alwaysUv false, credMgmt true, authnrCfg true, clientPin false, pinUvAuthToken true,
 * makeCredUvNotRqd true, maxMsgSize 1024, pinUvAuthProtocols [2, 1], maxCredentialCountInList 16,
 * transport usb, algorithm ES256, minPINLength 4.
 */
static const uint8_t test_info[] = {
	0xaa, 0x01, 0x82, 0x68, 0x46, 0x49, 0x44, 0x4f, 0x5f, 0x32, 0x5f, 0x30, 0x68, 0x46, 0x49,
	0x44, 0x4f, 0x5f, 0x32, 0x5f, 0x31, 0x02, 0x82, 0x6b, 0x63, 0x72, 0x65, 0x64, 0x50, 0x72,
	0x6f, 0x74, 0x65, 0x63, 0x74, 0x6b, 0x68, 0x6d, 0x61, 0x63, 0x2d, 0x73, 0x65, 0x63, 0x72,
	0x65, 0x74, 0x03, 0x50, 0x34, 0x49, 0xf6, 0x0f, 0x17, 0xe0, 0x4d, 0x2c, 0x81, 0xf0, 0xf5,
	0xbe, 0xff, 0x1b, 0x22, 0x1f, 0x04, 0xa9, 0x62, 0x72, 0x6b, 0xf5, 0x62, 0x75, 0x70, 0xf5,
	0x64, 0x70, 0x6c, 0x61, 0x74, 0xf4, 0x68, 0x61, 0x6c, 0x77, 0x61, 0x79, 0x73, 0x55, 0x76,
	0xf4, 0x68, 0x63, 0x72, 0x65, 0x64, 0x4d, 0x67, 0x6d, 0x74, 0xf5, 0x69, 0x61, 0x75, 0x74,
	0x68, 0x6e, 0x72, 0x43, 0x66, 0x67, 0xf5, 0x69, 0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x50,
	0x69, 0x6e, 0xf4, 0x6e, 0x70, 0x69, 0x6e, 0x55, 0x76, 0x41, 0x75, 0x74, 0x68, 0x54, 0x6f,
	0x6b, 0x65, 0x6e, 0xf5, 0x70, 0x6d, 0x61, 0x6b, 0x65, 0x43, 0x72, 0x65, 0x64, 0x55, 0x76,
	0x4e, 0x6f, 0x74, 0x52, 0x71, 0x64, 0xf5, 0x05, 0x19, 0x04, 0x00, 0x06, 0x82, 0x02, 0x01,
	0x07, 0x10, 0x09, 0x81, 0x63, 0x75, 0x73, 0x62, 0x0a, 0x81, 0xa2, 0x63, 0x61, 0x6c, 0x67,
	0x26, 0x64, 0x74, 0x79, 0x70, 0x65, 0x6a, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x2d, 0x6b,
	0x65, 0x79, 0x0d, 0x04,
};

/* The same with a PIN and alwaysUv: alwaysUv true, clientPin true, makeCredUvNotRqd false. */
static const uint8_t test_info_with_pin_and_always_uv[] = {
	0xaa, 0x01, 0x82, 0x68, 0x46, 0x49, 0x44, 0x4f, 0x5f, 0x32, 0x5f, 0x30, 0x68, 0x46, 0x49,
	0x44, 0x4f, 0x5f, 0x32, 0x5f, 0x31, 0x02, 0x82, 0x6b, 0x63, 0x72, 0x65, 0x64, 0x50, 0x72,
	0x6f, 0x74, 0x65, 0x63, 0x74, 0x6b, 0x68, 0x6d, 0x61, 0x63, 0x2d, 0x73, 0x65, 0x63, 0x72,
	0x65, 0x74, 0x03, 0x50, 0x34, 0x49, 0xf6, 0x0f, 0x17, 0xe0, 0x4d, 0x2c, 0x81, 0xf0, 0xf5,
	0xbe, 0xff, 0x1b, 0x22, 0x1f, 0x04, 0xa9, 0x62, 0x72, 0x6b, 0xf5, 0x62, 0x75, 0x70, 0xf5,
	0x64, 0x70, 0x6c, 0x61, 0x74, 0xf4, 0x68, 0x61, 0x6c, 0x77, 0x61, 0x79, 0x73, 0x55, 0x76,
	0xf5, 0x68, 0x63, 0x72, 0x65, 0x64, 0x4d, 0x67, 0x6d, 0x74, 0xf5, 0x69, 0x61, 0x75, 0x74,
	0x68, 0x6e, 0x72, 0x43, 0x66, 0x67, 0xf5, 0x69, 0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x50,
	0x69, 0x6e, 0xf5, 0x6e, 0x70, 0x69, 0x6e, 0x55, 0x76, 0x41, 0x75, 0x74, 0x68, 0x54, 0x6f,
	0x6b, 0x65, 0x6e, 0xf5, 0x70, 0x6d, 0x61, 0x6b, 0x65, 0x43, 0x72, 0x65, 0x64, 0x55, 0x76,
	0x4e, 0x6f, 0x74, 0x52, 0x71, 0x64, 0xf4, 0x05, 0x19, 0x04, 0x00, 0x06, 0x82, 0x02, 0x01,
	0x07, 0x10, 0x09, 0x81, 0x63, 0x75, 0x73, 0x62, 0x0a, 0x81, 0xa2, 0x63, 0x61, 0x6c, 0x67,
	0x26, 0x64, 0x74, 0x79, 0x70, 0x65, 0x6a, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x2d, 0x6b,
	0x65, 0x79, 0x0d, 0x04,
};

/* Context under test. */
static struct security_key_ctap_context test_context;

/* Response of the commands. */
static uint8_t test_response[TEST_MESSAGE_SIZE_MAX];

/* Length of the response. */
static size_t test_response_length;

/**
 * @brief Start a command.
 *
 * @param request Request.
 * @param length Length of the request.
 *
 * @return Next step.
 */
static enum security_key_ctap_step test_start(const uint8_t *request, size_t length)
{
	return security_key_ctap_start(&test_context, request, length, test_response,
				       sizeof(test_response), &test_response_length);
}

/**
 * @brief Check a response that holds a status only.
 *
 * @param status Expected status.
 */
static void test_assert_status_only(enum security_key_ctap_status status)
{
	zassert_equal(test_response_length, 1U, "length %zu", test_response_length);
	zassert_equal(test_response[0], status, "status 0x%02x, expected 0x%02x", test_response[0],
		      status);
}

/**
 * @brief Before each test: a new context and an empty response.
 *
 * @param fixture Unused.
 */
static void ctap_before(void *fixture)
{
	ARG_UNUSED(fixture);

	security_key_ctap_init(&test_context, TEST_MESSAGE_SIZE_MAX);
	fake_client_pin_reset();
	fake_hmac_secret_reset();
	fake_store_reset();
	(void)memset(test_response, 0xAA, sizeof(test_response));
	test_response_length = 0U;
}

ZTEST_SUITE(security_key_ctap, NULL, NULL, ctap_before, NULL, NULL);

/** @verifies FR-14 */
ZTEST(security_key_ctap, test_get_info_gives_the_canonical_result)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};

	zassert_equal(test_start(request, sizeof(request)), SECURITY_KEY_CTAP_STEP_RESPOND);

	zassert_equal(test_response_length, 1U + sizeof(test_info), "length %zu",
		      test_response_length);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(&test_response[1], test_info, sizeof(test_info));
}

/** @verifies FR-14 */
ZTEST(security_key_ctap, test_get_info_follows_the_settings)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};

	fake_client_pin.settings.pin_set = true;
	fake_client_pin.settings.always_uv = true;
	fake_client_pin.settings_health = SECURITY_KEY_CTAP_HEALTH_HEALTHY;

	zassert_equal(test_start(request, sizeof(request)), SECURITY_KEY_CTAP_STEP_RESPOND);

	zassert_equal(test_response_length, 1U + sizeof(test_info_with_pin_and_always_uv));
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(&test_response[1], test_info_with_pin_and_always_uv,
			  sizeof(test_info_with_pin_and_always_uv));
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_HEALTHY);
}

ZTEST(security_key_ctap, test_get_info_without_settings_announces_no_pin)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};

	fake_client_pin.settings_status = SECURITY_KEY_CTAP_STATUS_OTHER;
	fake_client_pin.settings_health = SECURITY_KEY_CTAP_HEALTH_FAULTY;
	fake_client_pin.settings.pin_set = true;

	zassert_equal(test_start(request, sizeof(request)), SECURITY_KEY_CTAP_STEP_RESPOND);

	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OK);
	zassert_mem_equal(&test_response[1], test_info, sizeof(test_info));
	zassert_equal(test_context.health, SECURITY_KEY_CTAP_HEALTH_FAULTY);
}

ZTEST(security_key_ctap, test_get_info_takes_no_parameters)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO, 0xa0};

	zassert_equal(test_start(request, sizeof(request)), SECURITY_KEY_CTAP_STEP_RESPOND);

	test_assert_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH);
}

ZTEST(security_key_ctap, test_get_info_that_does_not_fit_is_an_error)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};
	size_t length = 0U;

	zassert_equal(security_key_ctap_start(&test_context, request, sizeof(request),
					      test_response, sizeof(test_info), &length),
		      SECURITY_KEY_CTAP_STEP_RESPOND);

	zassert_equal(length, 1U);
	zassert_equal(test_response[0], SECURITY_KEY_CTAP_STATUS_OTHER);
}

ZTEST(security_key_ctap, test_empty_request_is_an_invalid_length)
{
	zassert_equal(test_start(NULL, 0U), SECURITY_KEY_CTAP_STEP_RESPOND);

	test_assert_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH);
}

ZTEST(security_key_ctap, test_commands_not_answered_yet_are_invalid)
{
	static const uint8_t commands[] = {0x40, 0xff};

	for (size_t index = 0U; index < ARRAY_SIZE(commands); index++) {
		zassert_equal(test_start(&commands[index], 1U), SECURITY_KEY_CTAP_STEP_RESPOND);
		test_assert_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_COMMAND);
	}
}

/** @verifies FR-14 */
ZTEST(security_key_ctap, test_selection_asks_for_the_user_presence)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_SELECTION};

	zassert_equal(test_start(request, sizeof(request)), SECURITY_KEY_CTAP_STEP_USER_PRESENCE);

	security_key_ctap_continue(&test_context, SECURITY_KEY_CTAP_PRESENCE_CONFIRMED,
				   test_response, sizeof(test_response), &test_response_length);
	test_assert_status_only(SECURITY_KEY_CTAP_STATUS_OK);
}

ZTEST(security_key_ctap, test_selection_takes_no_parameters)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_SELECTION, 0xa0};

	zassert_equal(test_start(request, sizeof(request)), SECURITY_KEY_CTAP_STEP_RESPOND);

	test_assert_status_only(SECURITY_KEY_CTAP_STATUS_INVALID_LENGTH);
}

/** @verifies FR-14 */
ZTEST(security_key_ctap, test_selection_without_user_presence_is_refused)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_SELECTION};
	static const struct {
		enum security_key_ctap_presence presence;
		enum security_key_ctap_status status;
	} cases[] = {
		{SECURITY_KEY_CTAP_PRESENCE_REJECTED, SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED},
		{SECURITY_KEY_CTAP_PRESENCE_TIMED_OUT,
		 SECURITY_KEY_CTAP_STATUS_USER_ACTION_TIMEOUT},
		{SECURITY_KEY_CTAP_PRESENCE_CANCELLED, SECURITY_KEY_CTAP_STATUS_OPERATION_DENIED},
		{SECURITY_KEY_CTAP_PRESENCE_BUSY, SECURITY_KEY_CTAP_STATUS_CHANNEL_BUSY},
		{SECURITY_KEY_CTAP_PRESENCE_HOST_CANCELLED,
		 SECURITY_KEY_CTAP_STATUS_KEEPALIVE_CANCEL},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(cases); index++) {
		zassert_equal(test_start(request, sizeof(request)),
			      SECURITY_KEY_CTAP_STEP_USER_PRESENCE);
		security_key_ctap_continue(&test_context, cases[index].presence, test_response,
					   sizeof(test_response), &test_response_length);
		test_assert_status_only(cases[index].status);
	}
}

ZTEST(security_key_ctap, test_outcome_without_a_waiting_command_is_an_error)
{
	static const uint8_t request[] = {SECURITY_KEY_CTAP_COMMAND_GET_INFO};

	/* A command answered at once leaves nothing waiting. */
	(void)test_start(request, sizeof(request));

	security_key_ctap_continue(&test_context, SECURITY_KEY_CTAP_PRESENCE_CONFIRMED,
				   test_response, sizeof(test_response), &test_response_length);

	test_assert_status_only(SECURITY_KEY_CTAP_STATUS_OTHER);
}

ZTEST(security_key_ctap, test_aaguid_is_the_uuid_of_the_model)
{
	static const uint8_t expected[] = {0x34, 0x49, 0xf6, 0x0f, 0x17, 0xe0, 0x4d, 0x2c,
					   0x81, 0xf0, 0xf5, 0xbe, 0xff, 0x1b, 0x22, 0x1f};

	zassert_mem_equal(security_key_ctap_aaguid(), expected, sizeof(expected));
}
