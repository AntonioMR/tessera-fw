/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the commands of the management interface: the command policy in each state of
 * the application, the reset and bootloader requests handed to the application, and the vCard
 * commands. Shared support in management_test.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/grp/os_mgmt/os_mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/nfc.h>
#include <tessera/usb_transport.h>

#include "management_test.h"
#include "usb_transport_management.h"

ZTEST_SUITE(usb_transport_management, NULL, usb_transport_test_setup, usb_transport_test_before,
	    NULL, NULL);

ZTEST(usb_transport_management, test_echo_answers_the_message)
{
	usb_transport_test_echo();

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_echo);
	zassert_str_equal(usb_transport_test_response.echo, USB_TRANSPORT_TEST_ECHO);
}

ZTEST(usb_transport_management, test_parameters_give_the_buffer_size)
{
	usb_transport_test_command_empty(MGMT_OP_READ, MGMT_GROUP_ID_OS, OS_MGMT_ID_MCUMGR_PARAMS);

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_buffer_size);
	zassert_equal(usb_transport_test_response.buffer_size, CONFIG_MCUMGR_TRANSPORT_NETBUF_SIZE);
}

ZTEST(usb_transport_management, test_reset_is_handed_to_the_application)
{
	const uint32_t sent = k_uptime_get_32();

	usb_transport_test_reset();

	usb_transport_test_expect_success();
	usb_transport_test_expect_request(MANAGEMENT_REQUEST_REBOOT);
	zassert_true((uint32_t)atomic_get(&usb_transport_test_last_request_time) - sent >=
			     CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS,
		     "request before the delay");

	/*
	 * MCUmgr itself would reboot CONFIG_MCUMGR_GRP_OS_RESET_MS after the command: on native_sim
	 * the test process would end here, and the remaining tests would not run.
	 */
	k_sleep(K_MSEC(CONFIG_MCUMGR_GRP_OS_RESET_MS + 100));
	zassert_equal(atomic_get(&usb_transport_test_request_count), 1);
}

ZTEST(usb_transport_management, test_bootloader_is_handed_to_the_application)
{
	const uint32_t sent = k_uptime_get_32();

	usb_transport_test_bootloader();

	usb_transport_test_expect_success();
	usb_transport_test_expect_request(MANAGEMENT_REQUEST_ENTER_BOOTLOADER);
	zassert_true((uint32_t)atomic_get(&usb_transport_test_last_request_time) - sent >=
			     CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS,
		     "request before the delay");
}

ZTEST(usb_transport_management, test_a_later_request_replaces_the_pending_one)
{
	usb_transport_test_bootloader();
	usb_transport_test_reset();

	usb_transport_test_expect_request(MANAGEMENT_REQUEST_REBOOT);
	usb_transport_test_expect_no_request();
	zassert_equal(atomic_get(&usb_transport_test_request_count), 1);
}

/** @verifies FR-03 */
ZTEST(usb_transport_management, test_vcard_write_stores_the_vcard)
{
	usb_transport_test_write(usb_transport_test_vcard, sizeof(usb_transport_test_vcard) - 1U);

	usb_transport_test_expect_success();
	zassert_equal(nfc_write_vcard_fake.call_count, 1);
	zassert_equal(usb_transport_test_written_length, sizeof(usb_transport_test_vcard) - 1U);
	zassert_mem_equal(usb_transport_test_written_vcard, usb_transport_test_vcard,
			  sizeof(usb_transport_test_vcard) - 1U);
}

/** @verifies FR-03 */
ZTEST(usb_transport_management, test_vcard_write_takes_the_largest_vcard)
{
	static uint8_t vcard[NFC_VCARD_SIZE_MAX];

	for (size_t index = 0; index < sizeof(vcard); index++) {
		vcard[index] = (uint8_t)('A' + (index % 26U));
	}

	usb_transport_test_write(vcard, sizeof(vcard));

	usb_transport_test_expect_success();
	zassert_equal(usb_transport_test_written_length, sizeof(vcard));
	zassert_mem_equal(usb_transport_test_written_vcard, vcard, sizeof(vcard));
}

ZTEST(usb_transport_management, test_vcard_write_of_nothing_erases_the_vcard)
{
	usb_transport_test_write(NULL, 0U);

	usb_transport_test_expect_success();
	zassert_equal(nfc_write_vcard_fake.call_count, 1);
	zassert_true(usb_transport_test_written_null);
	zassert_equal(usb_transport_test_written_length, 0U);
}

ZTEST(usb_transport_management, test_vcard_write_refuses_a_vcard_too_large)
{
	static uint8_t vcard[NFC_VCARD_SIZE_MAX + 1U];

	memset(vcard, 'A', sizeof(vcard));

	usb_transport_test_write(vcard, sizeof(vcard));

	usb_transport_test_expect_vcard_error(USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TOO_LARGE);
	zassert_equal(nfc_write_vcard_fake.call_count, 0);
}

ZTEST(usb_transport_management, test_vcard_write_without_vcard_is_invalid)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_VCARD,
					 USB_TRANSPORT_MANAGEMENT_VCARD_COMMAND_VCARD);

	usb_transport_test_expect_result(MGMT_ERR_EINVAL);
	zassert_equal(nfc_write_vcard_fake.call_count, 0);
}

ZTEST(usb_transport_management, test_vcard_write_reports_the_service_errors)
{
	static const struct {
		int service_error;
		enum usb_transport_management_vcard_error error;
	} cases[] = {
		{-EMSGSIZE, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TOO_LARGE},
		{-EBUSY, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_BUSY},
		{-EAGAIN, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_BUSY},
		{-ENODEV, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNAVAILABLE},
		{-ESHUTDOWN, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNAVAILABLE},
		{-EACCES, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TAG},
		{-EIO, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TAG},
		{-EPERM, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNKNOWN},
	};

	nfc_write_vcard_fake.custom_fake = NULL;

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		nfc_write_vcard_fake.return_val = cases[index].service_error;

		usb_transport_test_write(usb_transport_test_vcard,
					 sizeof(usb_transport_test_vcard) - 1U);

		usb_transport_test_expect_vcard_error(cases[index].error);
	}
}

/** @verifies FR-03 */
ZTEST(usb_transport_management, test_vcard_read_gives_the_vcard)
{
	usb_transport_test_read();

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_vcard);
	zassert_equal(usb_transport_test_response.vcard_length,
		      sizeof(usb_transport_test_vcard) - 1U);
	zassert_mem_equal(usb_transport_test_response.vcard, usb_transport_test_vcard,
			  sizeof(usb_transport_test_vcard) - 1U);
}

ZTEST(usb_transport_management, test_vcard_read_gives_the_largest_vcard)
{
	static uint8_t vcard[NFC_VCARD_SIZE_MAX];

	memset(vcard, 'Z', sizeof(vcard));
	usb_transport_test_stored_vcard = vcard;
	usb_transport_test_stored_length = sizeof(vcard);

	usb_transport_test_read();

	usb_transport_test_expect_success();
	zassert_equal(usb_transport_test_response.vcard_length, sizeof(vcard));
	zassert_mem_equal(usb_transport_test_response.vcard, vcard, sizeof(vcard));
}

ZTEST(usb_transport_management, test_vcard_read_of_an_erased_vcard_is_empty)
{
	usb_transport_test_stored_length = 0U;

	usb_transport_test_read();

	usb_transport_test_expect_success();
	zassert_true(usb_transport_test_response.has_vcard);
	zassert_equal(usb_transport_test_response.vcard_length, 0U);
}

ZTEST(usb_transport_management, test_vcard_read_reports_the_service_errors)
{
	static const struct {
		int service_error;
		enum usb_transport_management_vcard_error error;
	} cases[] = {
		{-ENODATA, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_NO_CONTENT},
		{-EBADMSG, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_FOREIGN_CONTENT},
		{-EBUSY, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_BUSY},
		{-ENODEV, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_UNAVAILABLE},
		{-EIO, USB_TRANSPORT_MANAGEMENT_VCARD_ERROR_TAG},
	};

	nfc_read_vcard_fake.custom_fake = NULL;

	for (size_t index = 0; index < ARRAY_SIZE(cases); index++) {
		nfc_read_vcard_fake.return_val = cases[index].service_error;

		usb_transport_test_read();

		usb_transport_test_expect_vcard_error(cases[index].error);
		zassert_false(usb_transport_test_response.has_vcard);
	}
}

/** @verifies FW-23 */
ZTEST(usb_transport_management, test_error_state_allows_the_recovery_commands)
{
	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_ERROR);

	usb_transport_test_echo();
	usb_transport_test_expect_success();
	zassert_str_equal(usb_transport_test_response.echo, USB_TRANSPORT_TEST_ECHO);

	usb_transport_test_bootloader();
	usb_transport_test_expect_success();
	usb_transport_test_expect_request(MANAGEMENT_REQUEST_ENTER_BOOTLOADER);

	usb_transport_test_reset();
	usb_transport_test_expect_success();
	usb_transport_test_expect_request(MANAGEMENT_REQUEST_REBOOT);
}

ZTEST(usb_transport_management, test_error_and_init_states_refuse_the_vcard_commands)
{
	static const enum application_lifecycle_state states[] = {
		APPLICATION_LIFECYCLE_STATE_ERROR,
		APPLICATION_LIFECYCLE_STATE_INIT,
	};

	for (size_t index = 0; index < ARRAY_SIZE(states); index++) {
		usb_transport_test_set_state(states[index]);

		usb_transport_test_read();
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

		usb_transport_test_write(usb_transport_test_vcard,
					 sizeof(usb_transport_test_vcard) - 1U);
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	}

	zassert_equal(nfc_read_vcard_fake.call_count, 0);
	zassert_equal(nfc_write_vcard_fake.call_count, 0);
}

ZTEST(usb_transport_management, test_shutdown_states_allow_only_the_commands_that_change_nothing)
{
	static const enum application_lifecycle_state states[] = {
		APPLICATION_LIFECYCLE_STATE_ERASE,
		APPLICATION_LIFECYCLE_STATE_REVERT,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
		APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
		APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
	};

	for (size_t index = 0; index < ARRAY_SIZE(states); index++) {
		usb_transport_test_set_state(states[index]);

		usb_transport_test_echo();
		usb_transport_test_expect_success();

		usb_transport_test_command_empty(MGMT_OP_READ, MGMT_GROUP_ID_OS,
						 OS_MGMT_ID_MCUMGR_PARAMS);
		usb_transport_test_expect_success();

		usb_transport_test_reset();
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

		usb_transport_test_bootloader();
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

		usb_transport_test_read();
		usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	}

	usb_transport_test_expect_no_request();
	zassert_equal(nfc_read_vcard_fake.call_count, 0);
}

ZTEST(usb_transport_management, test_command_missing_from_the_policy_is_refused)
{
	/* OS information: a command that this build registers and that the policy does not list. */
	usb_transport_test_command_empty(MGMT_OP_READ, MGMT_GROUP_ID_OS, OS_MGMT_ID_INFO);

	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
}
