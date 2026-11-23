/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the password commands of the management interface (group 102), on a fake of the
 * password keyboard service. Shared support in management_test.h.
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
#include <tessera/password.h>

#include "management_test.h"
#include "usb_transport_management.h"

/** "Contraseña-1": 12 characters in 13 bytes. */
#define USB_TRANSPORT_TEST_PASSWORD "Contraseña-1"

/** Members of a password write request, each one present or not. */
struct usb_transport_test_password_request {
	/** "slot" is present. */
	bool has_slot;
	/** "slot". */
	uint32_t slot;
	/** "password" is present. */
	bool has_password;
	/** "password", as text, or as bytes with password_as_bytes. */
	const char *password;
	/** Size of the password. */
	size_t password_size;
	/** Send the password as a byte string instead of a text string. */
	bool password_as_bytes;
	/** "layout" is present. */
	bool has_layout;
	/** "layout". */
	uint32_t layout;
	/** "omitted" is present. */
	bool has_omitted;
	/** "omitted". */
	uint32_t omitted;
	/** "enter" is present. */
	bool has_enter;
	/** "enter". */
	bool enter;
};

/**
 * @brief A complete request: the test password in slot 2, Spanish (Spain), 3 left out, Enter.
 *
 * @return Request.
 */
static struct usb_transport_test_password_request usb_transport_test_password_request(void)
{
	return (struct usb_transport_test_password_request){
		.has_slot = true,
		.slot = 2U,
		.has_password = true,
		.password = USB_TRANSPORT_TEST_PASSWORD,
		.password_size = sizeof(USB_TRANSPORT_TEST_PASSWORD) - 1U,
		.has_layout = true,
		.layout = PASSWORD_LAYOUT_SPANISH_SPAIN,
		.has_omitted = true,
		.omitted = 3U,
		.has_enter = true,
		.enter = true,
	};
}

/**
 * @brief Send the password write command.
 *
 * @param request Members of the request.
 */
static void
usb_transport_test_password_write(const struct usb_transport_test_password_request *request)
{
	static uint8_t payload[USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX];
	zcbor_state_t states[2];
	bool encoded;

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	encoded = zcbor_map_start_encode(states, 5);
	if (request->has_slot) {
		encoded = encoded && zcbor_tstr_put_lit(states, "slot") &&
			  zcbor_uint32_put(states, request->slot);
	}
	if (request->has_password) {
		encoded = encoded && zcbor_tstr_put_lit(states, "password") &&
			  (request->password_as_bytes
				   ? zcbor_bstr_encode_ptr(states, request->password,
							   request->password_size)
				   : zcbor_tstr_encode_ptr(states, request->password,
							   request->password_size));
	}
	if (request->has_layout) {
		encoded = encoded && zcbor_tstr_put_lit(states, "layout") &&
			  zcbor_uint32_put(states, request->layout);
	}
	if (request->has_omitted) {
		encoded = encoded && zcbor_tstr_put_lit(states, "omitted") &&
			  zcbor_uint32_put(states, request->omitted);
	}
	if (request->has_enter) {
		encoded = encoded && zcbor_tstr_put_lit(states, "enter") &&
			  zcbor_bool_put(states, request->enter);
	}
	encoded = encoded && zcbor_map_end_encode(states, 5);
	zassert_true(encoded, "request not encoded");

	usb_transport_test_command(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
				   USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_PASSWORD, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/**
 * @brief Send the clear command.
 *
 * @param has_slot The request has a "slot".
 * @param slot "slot".
 */
static void usb_transport_test_password_clear(bool has_slot, uint32_t slot)
{
	uint8_t payload[16];
	zcbor_state_t states[2];
	bool encoded;

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	encoded = zcbor_map_start_encode(states, 1);
	if (has_slot) {
		encoded = encoded && zcbor_tstr_put_lit(states, "slot") &&
			  zcbor_uint32_put(states, slot);
	}
	encoded = encoded && zcbor_map_end_encode(states, 1);
	zassert_true(encoded, "request not encoded");

	usb_transport_test_command(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
				   USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/** @brief Send the slots command. */
static void usb_transport_test_password_slots(void)
{
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
					 USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_SLOTS);
}

/** @brief Send the clear-all command. */
static void usb_transport_test_password_clear_all(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
					 USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR_ALL);
}

/**
 * @brief Check that the last response is an error of the password group.
 *
 * @param error Expected error.
 */
static void
usb_transport_test_expect_password_error(enum usb_transport_management_password_error error)
{
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
					      (uint32_t)error);
}

/* Error returned by usb_transport_test_refuse_a_character(). */
static int usb_transport_test_refusal;

/**
 * @brief Fake of password_write(): refuse the character at position 4.
 *
 * @param slot Unused.
 * @param password Unused.
 * @param size Unused.
 * @param settings Unused.
 * @param[out] error_position 4.
 * @param timeout Unused.
 *
 * @return The error of usb_transport_test_refusal.
 */
static int usb_transport_test_refuse_a_character(uint8_t slot, const uint8_t *password, size_t size,
						 struct password_slot_settings settings,
						 size_t *error_position, k_timeout_t timeout)
{
	ARG_UNUSED(slot);
	ARG_UNUSED(password);
	ARG_UNUSED(size);
	ARG_UNUSED(settings);
	ARG_UNUSED(timeout);

	*error_position = 4U;
	return usb_transport_test_refusal;
}

ZTEST_SUITE(usb_transport_management_password, NULL, usb_transport_test_setup,
	    usb_transport_test_before, NULL, NULL);

/** @verifies FR-15 */
ZTEST(usb_transport_management_password, test_slots_give_the_settings_and_never_a_password)
{
	usb_transport_test_stored_slots[1] = (struct password_slot_status){
		.stored = true,
		.settings = {.layout = PASSWORD_LAYOUT_ENGLISH_UNITED_STATES,
			     .omitted_count = 2U,
			     .enter = true},
	};
	usb_transport_test_stored_slots[3] = (struct password_slot_status){
		.stored = true,
		.settings = {.layout = PASSWORD_LAYOUT_SPANISH_SPAIN, .omitted_count = 0U},
	};

	usb_transport_test_password_slots();

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_slots);
	zassert_equal(usb_transport_test_response.slot_count, PASSWORD_SLOT_COUNT);
	zassert_false(usb_transport_test_response.slots[0].stored);
	zassert_true(usb_transport_test_response.slots[1].stored);
	zassert_equal(usb_transport_test_response.slots[1].layout,
		      PASSWORD_LAYOUT_ENGLISH_UNITED_STATES);
	zassert_equal(usb_transport_test_response.slots[1].omitted, 2U);
	zassert_true(usb_transport_test_response.slots[1].enter);
	zassert_false(usb_transport_test_response.slots[2].stored);
	zassert_true(usb_transport_test_response.slots[3].stored);
	zassert_equal(usb_transport_test_response.slots[3].layout, PASSWORD_LAYOUT_SPANISH_SPAIN);
	zassert_equal(usb_transport_test_response.slots[3].omitted, 0U);
	zassert_false(usb_transport_test_response.slots[3].enter);
}

/** @verifies FR-15 */
ZTEST(usb_transport_management_password, test_no_command_reads_a_password)
{
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
					 USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_PASSWORD);
	usb_transport_test_expect_result(MGMT_ERR_ENOTSUP);
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
					 USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR);
	usb_transport_test_expect_result(MGMT_ERR_ENOTSUP);
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
					 USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR_ALL);
	usb_transport_test_expect_result(MGMT_ERR_ENOTSUP);
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
					 USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_SLOTS);
	usb_transport_test_expect_result(MGMT_ERR_ENOTSUP);

	zassert_equal(password_write_fake.call_count, 0);
	zassert_equal(password_list_fake.call_count, 0);
}

/** @verifies FR-15 */
ZTEST(usb_transport_management_password, test_password_write_passes_the_password_and_settings)
{
	struct usb_transport_test_password_request request = usb_transport_test_password_request();

	usb_transport_test_password_write(&request);

	usb_transport_test_expect_success();
	zassert_equal(password_write_fake.call_count, 1);
	zassert_equal(password_write_fake.arg0_val, 2U);
	zassert_equal(usb_transport_test_written_password_size, request.password_size);
	zassert_mem_equal(usb_transport_test_written_password, request.password,
			  request.password_size);
	zassert_equal(password_write_fake.arg3_val.layout, PASSWORD_LAYOUT_SPANISH_SPAIN);
	zassert_equal(password_write_fake.arg3_val.omitted_count, 3U);
	zassert_true(password_write_fake.arg3_val.enter);

	/* Enter is optional: without it, no Enter. */
	request.has_enter = false;
	request.layout = PASSWORD_LAYOUT_ENGLISH_UNITED_STATES;
	usb_transport_test_password_write(&request);

	usb_transport_test_expect_success();
	zassert_equal(password_write_fake.arg3_val.layout, PASSWORD_LAYOUT_ENGLISH_UNITED_STATES);
	zassert_false(password_write_fake.arg3_val.enter);
}

ZTEST(usb_transport_management_password, test_password_write_needs_every_member_but_enter)
{
	struct usb_transport_test_password_request request;

	request = usb_transport_test_password_request();
	request.has_slot = false;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	request = usb_transport_test_password_request();
	request.has_password = false;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	request = usb_transport_test_password_request();
	request.has_layout = false;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	request = usb_transport_test_password_request();
	request.has_omitted = false;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	/* The password is text, not bytes. */
	request = usb_transport_test_password_request();
	request.password_as_bytes = true;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	zassert_equal(password_write_fake.call_count, 0);
}

ZTEST(usb_transport_management_password, test_password_write_checks_its_members)
{
	static char too_long[PASSWORD_SIZE_MAX + 1U];
	struct usb_transport_test_password_request request;

	request = usb_transport_test_password_request();
	request.slot = PASSWORD_SLOT_COUNT;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_password_error(
		USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_SLOT);

	request = usb_transport_test_password_request();
	request.layout = PASSWORD_LAYOUT_COUNT;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_password_error(
		USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_LAYOUT);

	request = usb_transport_test_password_request();
	request.omitted = 256U;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_password_error(
		USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_MANY_OMITTED);

	memset(too_long, 'a', sizeof(too_long));
	request = usb_transport_test_password_request();
	request.password = too_long;
	request.password_size = sizeof(too_long);
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_password_error(USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_LONG);

	zassert_equal(password_write_fake.call_count, 0);
}

ZTEST(usb_transport_management_password, test_password_write_reports_a_refused_character)
{
	struct usb_transport_test_password_request request = usb_transport_test_password_request();

	password_write_fake.custom_fake = usb_transport_test_refuse_a_character;

	usb_transport_test_refusal = -ENOTSUP;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_password_error(
		USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_CHARACTER_NOT_TYPED);
	zassert_true(usb_transport_test_response.has_position);
	zassert_equal(usb_transport_test_response.position, 4U);

	usb_transport_test_refusal = -EILSEQ;
	usb_transport_test_password_write(&request);
	usb_transport_test_expect_password_error(USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_UTF8);
	zassert_true(usb_transport_test_response.has_position);
	zassert_equal(usb_transport_test_response.position, 4U);
}

ZTEST(usb_transport_management_password, test_password_write_reports_the_service_errors)
{
	static const struct {
		int service_error;
		enum usb_transport_management_password_error error;
	} cases[] = {
		{-ENODATA, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_EMPTY},
		{-EMSGSIZE, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_LONG},
		{-ERANGE, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_TOO_MANY_OMITTED},
		{-EBUSY, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_BUSY},
		{-EAGAIN, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_BUSY},
		{-ENODEV, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_UNAVAILABLE},
		{-ESHUTDOWN, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_UNAVAILABLE},
		{-EPERM, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_PAIRED},
		{-EIO, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_SECURE_ELEMENT},
		{-EBADMSG, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_AREA},
		{-EINVAL, USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_UNKNOWN},
	};
	const struct usb_transport_test_password_request request =
		usb_transport_test_password_request();

	password_write_fake.custom_fake = NULL;

	ARRAY_FOR_EACH(cases, index) {
		password_write_fake.return_val = cases[index].service_error;

		usb_transport_test_password_write(&request);

		usb_transport_test_expect_password_error(cases[index].error);
		zassert_false(usb_transport_test_response.has_position, "case %zu", index);
	}
}

/** @verifies FR-15 */
ZTEST(usb_transport_management_password, test_clear_erases_one_slot)
{
	usb_transport_test_password_clear(true, 3U);
	usb_transport_test_expect_success();
	zassert_equal(password_clear_fake.call_count, 1);
	zassert_equal(password_clear_fake.arg0_val, 3U);

	usb_transport_test_password_clear(true, PASSWORD_SLOT_COUNT);
	usb_transport_test_expect_password_error(
		USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_SLOT);
	usb_transport_test_password_clear(false, 0U);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);
	zassert_equal(password_clear_fake.call_count, 1);

	password_clear_fake.return_val = -EPERM;
	usb_transport_test_password_clear(true, 0U);
	usb_transport_test_expect_password_error(
		USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_NOT_PAIRED);
}

/** @verifies FR-15 */
ZTEST(usb_transport_management_password, test_clear_all_erases_every_slot)
{
	usb_transport_test_password_clear_all();
	usb_transport_test_expect_success();
	zassert_equal(password_clear_all_fake.call_count, 1);

	password_clear_all_fake.return_val = -EIO;
	usb_transport_test_password_clear_all();
	usb_transport_test_expect_password_error(
		USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_SECURE_ELEMENT);
}

ZTEST(usb_transport_management_password, test_slots_report_the_service_errors)
{
	password_list_fake.custom_fake = NULL;
	password_list_fake.return_val = -EBADMSG;

	usb_transport_test_password_slots();

	usb_transport_test_expect_password_error(
		USB_TRANSPORT_MANAGEMENT_PASSWORD_ERROR_INVALID_AREA);
	zassert_false(usb_transport_test_response.has_slots);
}

ZTEST(usb_transport_management_password, test_password_commands_run_only_in_run)
{
	static const enum application_lifecycle_state states[] = {
		APPLICATION_LIFECYCLE_STATE_INIT,
		APPLICATION_LIFECYCLE_STATE_ERROR,
		APPLICATION_LIFECYCLE_STATE_REVERT,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
		APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
		APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
	};
	const struct usb_transport_test_password_request request =
		usb_transport_test_password_request();

	ARRAY_FOR_EACH(states, index) {
		usb_transport_test_set_state(states[index]);

		usb_transport_test_password_slots();
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
		usb_transport_test_password_write(&request);
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
		usb_transport_test_password_clear(true, 0U);
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
		usb_transport_test_password_clear_all();
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	}

	zassert_equal(password_list_fake.call_count, 0);
	zassert_equal(password_write_fake.call_count, 0);
	zassert_equal(password_clear_fake.call_count, 0);
	zassert_equal(password_clear_all_fake.call_count, 0);
}
