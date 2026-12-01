/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token commands of the management interface (group 103), on a fake of the
 * token service. Shared support in management_test.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_common.h>
#include <zcbor_encode.h>

#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/token.h>

#include "management_test.h"
#include "usb_transport_management.h"

/* PINs of the tests. */
#define USB_TRANSPORT_TEST_USER_PIN      "123456"
#define USB_TRANSPORT_TEST_ADMIN_PIN     "admin-pin"
#define USB_TRANSPORT_TEST_RESETTING_PIN "reset-pin"

/* PINs given to the fake of token_request_setup(), copied by the fake. */
static char usb_transport_test_user_pin[TOKEN_PIN_SIZE_MAX + 1U];
static char usb_transport_test_admin_pin[TOKEN_PIN_SIZE_MAX + 1U];
static char usb_transport_test_resetting_code[TOKEN_PIN_SIZE_MAX + 1U];

/* The fake of token_request_setup() was given no resetting code. */
static bool usb_transport_test_without_resetting_code;

/* Result and invalid PIN of the fake of token_request_setup(). */
static int usb_transport_test_setup_result;
static enum token_pin usb_transport_test_invalid_pin;

/* State returned by the fake of token_read_setup(). */
static struct token_setup_state usb_transport_test_setup_state;

/**
 * @brief Copy a PIN given to the fake as a C string.
 *
 * @param[out] copy Copy, TOKEN_PIN_SIZE_MAX + 1 bytes.
 * @param value PIN.
 * @param length Length of the PIN.
 */
static void usb_transport_test_copy_pin(char *copy, const uint8_t *value, size_t length)
{
	zassert_true(length <= TOKEN_PIN_SIZE_MAX);
	if (length != 0U) {
		memcpy(copy, value, length);
	}
	copy[length] = '\0';
}

/**
 * @brief Fake of token_request_setup(): keep the PINs, give the result of the test.
 *
 * @param pins PINs.
 * @param[out] invalid_pin usb_transport_test_invalid_pin on -ERANGE.
 * @param timeout Unused.
 *
 * @return usb_transport_test_setup_result.
 */
static int usb_transport_test_request_setup(const struct token_setup_pins *pins,
					    enum token_pin *invalid_pin, k_timeout_t timeout)
{
	ARG_UNUSED(timeout);

	usb_transport_test_copy_pin(usb_transport_test_user_pin, pins->user_pin,
				    pins->user_pin_length);
	usb_transport_test_copy_pin(usb_transport_test_admin_pin, pins->admin_pin,
				    pins->admin_pin_length);
	usb_transport_test_copy_pin(usb_transport_test_resetting_code, pins->resetting_code,
				    pins->resetting_code_length);
	usb_transport_test_without_resetting_code =
		(pins->resetting_code == NULL) && (pins->resetting_code_length == 0U);

	if ((usb_transport_test_setup_result == -ERANGE) && (invalid_pin != NULL)) {
		*invalid_pin = usb_transport_test_invalid_pin;
	}

	return usb_transport_test_setup_result;
}

/**
 * @brief Fake of token_read_setup(): the state of the test.
 *
 * @param[out] state usb_transport_test_setup_state.
 * @param timeout Unused.
 *
 * @return 0.
 */
static int usb_transport_test_read_setup(struct token_setup_state *state, k_timeout_t timeout)
{
	ARG_UNUSED(timeout);

	*state = usb_transport_test_setup_state;

	return 0;
}

/**
 * @brief Send the setup command.
 *
 * @param user_pin "pw1", NULL to leave it out.
 * @param admin_pin "pw3", NULL to leave it out.
 * @param resetting_code "rc", NULL to leave it out.
 */
static void usb_transport_test_token_setup(const char *user_pin, const char *admin_pin,
					   const char *resetting_code)
{
	static uint8_t payload[USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX];
	zcbor_state_t states[2];
	bool encoded;

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	encoded = zcbor_map_start_encode(states, 3);
	if (user_pin != NULL) {
		encoded = encoded && zcbor_tstr_put_lit(states, "pw1") &&
			  zcbor_tstr_encode_ptr(states, user_pin, strlen(user_pin));
	}
	if (admin_pin != NULL) {
		encoded = encoded && zcbor_tstr_put_lit(states, "pw3") &&
			  zcbor_tstr_encode_ptr(states, admin_pin, strlen(admin_pin));
	}
	if (resetting_code != NULL) {
		encoded = encoded && zcbor_tstr_put_lit(states, "rc") &&
			  zcbor_tstr_encode_ptr(states, resetting_code, strlen(resetting_code));
	}
	encoded = encoded && zcbor_map_end_encode(states, 3);
	zassert_true(encoded, "request not encoded");

	usb_transport_test_command(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN,
				   USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_SETUP, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/** @brief Send the state command. */
static void usb_transport_test_token_state(void)
{
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN,
					 USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_STATE);
}

/**
 * @brief Check that the last response is an error of the token group.
 *
 * @param error Expected error.
 */
static void usb_transport_test_expect_token_error(enum usb_transport_management_token_error error)
{
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN,
					      (uint32_t)error);
}

/**
 * @brief Before each test: the shared fakes, then the token fakes of this file.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_token_before(void *fixture)
{
	usb_transport_test_before(fixture);
	token_request_setup_fake.custom_fake = usb_transport_test_request_setup;
	token_read_setup_fake.custom_fake = usb_transport_test_read_setup;
	usb_transport_test_setup_result = 0;
	usb_transport_test_invalid_pin = TOKEN_PIN_COUNT;
	usb_transport_test_setup_state = (struct token_setup_state){
		.factory = true,
		.status = TOKEN_SETUP_STATUS_NONE,
	};
}

ZTEST_SUITE(usb_transport_management_token, NULL, usb_transport_test_setup,
	    usb_transport_test_token_before, NULL, NULL);

/** @verifies REG-08 */
ZTEST(usb_transport_management_token, test_setup_gives_the_pins_to_the_token)
{
	usb_transport_test_token_setup(USB_TRANSPORT_TEST_USER_PIN, USB_TRANSPORT_TEST_ADMIN_PIN,
				       USB_TRANSPORT_TEST_RESETTING_PIN);

	usb_transport_test_expect_success();
	zassert_equal(token_request_setup_fake.call_count, 1);
	zassert_str_equal(usb_transport_test_user_pin, USB_TRANSPORT_TEST_USER_PIN);
	zassert_str_equal(usb_transport_test_admin_pin, USB_TRANSPORT_TEST_ADMIN_PIN);
	zassert_str_equal(usb_transport_test_resetting_code, USB_TRANSPORT_TEST_RESETTING_PIN);

	/* The resetting code is optional. */
	usb_transport_test_token_setup(USB_TRANSPORT_TEST_USER_PIN, USB_TRANSPORT_TEST_ADMIN_PIN,
				       NULL);
	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_without_resetting_code);
}

ZTEST(usb_transport_management_token, test_setup_needs_both_pins)
{
	usb_transport_test_token_setup(NULL, USB_TRANSPORT_TEST_ADMIN_PIN, NULL);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);
	usb_transport_test_token_setup(USB_TRANSPORT_TEST_USER_PIN, NULL,
				       USB_TRANSPORT_TEST_RESETTING_PIN);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	zassert_equal(token_request_setup_fake.call_count, 0);
}

/** @verifies REG-08 */
ZTEST(usb_transport_management_token, test_pin_out_of_range_is_named)
{
	static const struct {
		enum token_pin pin;
		const char *name;
	} pins[] = {
		{TOKEN_PIN_USER, "pw1"},
		{TOKEN_PIN_ADMIN, "pw3"},
		{TOKEN_PIN_RESETTING_CODE, "rc"},
	};

	usb_transport_test_setup_result = -ERANGE;

	for (size_t index = 0U; index < ARRAY_SIZE(pins); index++) {
		usb_transport_test_invalid_pin = pins[index].pin;
		usb_transport_test_token_setup("12345", USB_TRANSPORT_TEST_ADMIN_PIN, NULL);
		usb_transport_test_expect_token_error(
			USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_INVALID_PIN);
		zassert_true(usb_transport_test_response.has_pin);
		zassert_str_equal(usb_transport_test_response.pin, pins[index].name);
	}
}

ZTEST(usb_transport_management_token, test_errors_of_the_token_service)
{
	static const struct {
		int result;
		enum usb_transport_management_token_error error;
	} errors[] = {
		{-EBUSY, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_BUSY},
		{-EAGAIN, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_BUSY},
		{-ENODEV, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_UNAVAILABLE},
		{-ESHUTDOWN, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_UNAVAILABLE},
		{-EPERM, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_NOT_PAIRED},
		{-EIO, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_SECURE_ELEMENT},
		{-EALREADY, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_NOT_FACTORY},
		{-EBADMSG, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_INVALID_AREA},
		{-EINVAL, USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_UNKNOWN},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(errors); index++) {
		usb_transport_test_setup_result = errors[index].result;
		usb_transport_test_token_setup(USB_TRANSPORT_TEST_USER_PIN,
					       USB_TRANSPORT_TEST_ADMIN_PIN, NULL);
		usb_transport_test_expect_token_error(errors[index].error);
		zassert_false(usb_transport_test_response.has_pin);

		/* The state read reports the same errors. */
		token_read_setup_fake.custom_fake = NULL;
		token_read_setup_fake.return_val = errors[index].result;
		usb_transport_test_token_state();
		usb_transport_test_expect_token_error(errors[index].error);
		token_read_setup_fake.custom_fake = usb_transport_test_read_setup;
	}
}

/** @verifies REG-08 */
ZTEST(usb_transport_management_token, test_state_gives_the_factory_state_and_the_request)
{
	usb_transport_test_token_state();
	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_factory);
	zassert_true(usb_transport_test_response.factory);
	zassert_true(usb_transport_test_response.has_request_status);
	zassert_equal(usb_transport_test_response.request_status, TOKEN_SETUP_STATUS_NONE);

	usb_transport_test_setup_state = (struct token_setup_state){
		.factory = false,
		.status = TOKEN_SETUP_STATUS_DONE,
	};
	usb_transport_test_token_state();
	usb_transport_test_expect_success();
	zassert_false(usb_transport_test_response.factory);
	zassert_equal(usb_transport_test_response.request_status, TOKEN_SETUP_STATUS_DONE);
}

ZTEST(usb_transport_management_token, test_commands_need_run_and_their_operation)
{
	/* Each command has one operation. */
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN,
					 USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_STATE);
	usb_transport_test_expect_result(MGMT_ERR_ENOTSUP);
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN,
					 USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_SETUP);
	usb_transport_test_expect_result(MGMT_ERR_ENOTSUP);

	/* Refused outside Run. */
	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_ERROR);
	usb_transport_test_token_state();
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	usb_transport_test_token_setup(USB_TRANSPORT_TEST_USER_PIN, USB_TRANSPORT_TEST_ADMIN_PIN,
				       NULL);
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

	zassert_equal(token_request_setup_fake.call_count, 0);
	zassert_equal(token_read_setup_fake.call_count, 0);
}
