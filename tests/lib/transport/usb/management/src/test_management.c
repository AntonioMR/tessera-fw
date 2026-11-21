/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the commands of the management interface: the command policy in each state of
 * the application, the reset and bootloader requests handed to the application, and the vCard
 * commands.
 *
 * The SMP server of MCUmgr is real, on its dummy transport: the tests frame each request as an
 * SMP client does and read the response. The USB transport module runs on the virtual device
 * controller, for its queue, which publishes the requests. The NFC content service is a fake.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>
#include <zcbor_encode.h>

#include <zephyr/fff.h>
#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/grp/os_mgmt/os_mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/mgmt/mcumgr/transport/smp_dummy.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>
#include <tessera/usb_transport.h>

#include "usb_transport_management.h"

FAKE_VALUE_FUNC(int, nfc_write_vcard, const uint8_t *, size_t, k_timeout_t);
FAKE_VALUE_FUNC(int, nfc_read_vcard, uint8_t *, size_t, size_t *, k_timeout_t);

MODULE_RUNTIME_DECLARE(usb_transport);

/** Size of the SMP header. */
#define USB_TRANSPORT_TEST_HEADER_SIZE 8U

/** Version field of the SMP header for the SMP version 2 protocol, in the operation byte. */
#define USB_TRANSPORT_TEST_SMP_VERSION_2 (1U << 3)

/** Largest CBOR payload of a request in these tests. */
#define USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX 600U

/** Longest wait for a response, in seconds. */
#define USB_TRANSPORT_TEST_RESPONSE_WAIT_SECONDS 2U

/**
 * Wait after the first line of a response: the dummy transport signals the end of a line, and
 * the server then sends the next lines.
 */
#define USB_TRANSPORT_TEST_RESPONSE_SETTLE K_MSEC(50)

/** Longest wait for a request published for the application. */
#define USB_TRANSPORT_TEST_REQUEST_WAIT                                                            \
	K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS + 500)

/** Message of the echo tests. */
#define USB_TRANSPORT_TEST_ECHO "tessera"

/** A small vCard. */
static const uint8_t usb_transport_test_vcard[] = "BEGIN:VCARD\r\nVERSION:3.0\r\n"
						  "FN:Ada Lovelace\r\nEND:VCARD\r\n";

/** Response to a command, as decoded by the test client. */
struct usb_transport_test_response {
	/** Operation of the response header. */
	uint8_t operation;
	/** Group of the response header. */
	uint16_t group;
	/** Command of the response header. */
	uint8_t command;
	/** The response has a generic MCUmgr error ("rc"). */
	bool has_result;
	/** Generic MCUmgr error. */
	int32_t result;
	/** The response has a group error ("err"). */
	bool has_group_error;
	/** Group of the group error. */
	uint32_t error_group;
	/** Group error. */
	uint32_t error;
	/** The response has a vCard ("vcard"). */
	bool has_vcard;
	/** vCard. */
	uint8_t vcard[NFC_VCARD_SIZE_MAX];
	/** Length of the vCard. */
	size_t vcard_length;
	/** The response has an echo ("r"). */
	bool has_echo;
	/** Echo, NUL-terminated. */
	char echo[32];
	/** The response has the buffer size of MCUmgr ("buf_size"). */
	bool has_buffer_size;
	/** Buffer size of MCUmgr. */
	uint32_t buffer_size;
};

/** Group error of a response, decoded from the "err" map. */
struct usb_transport_test_group_error {
	/** Group. */
	uint32_t group;
	/** Error of the group. */
	uint32_t error;
};

/* Response of the last command. Static: it holds a whole vCard. */
static struct usb_transport_test_response usb_transport_test_response;

/* Sequence number of the next request. */
static uint8_t usb_transport_test_sequence;

/* Requests published on management_request_channel. */
static K_SEM_DEFINE(usb_transport_test_request_published, 0, 10);
static atomic_t usb_transport_test_request_count;
static atomic_t usb_transport_test_last_request;
static atomic_t usb_transport_test_last_request_time;

/* vCard written through the fake of nfc_write_vcard(). */
static uint8_t usb_transport_test_written_vcard[NFC_VCARD_SIZE_MAX];
static size_t usb_transport_test_written_length;
static bool usb_transport_test_written_null;

/* vCard returned by the fake of nfc_read_vcard(). */
static const uint8_t *usb_transport_test_stored_vcard;
static size_t usb_transport_test_stored_length;

/**
 * @brief Record the requests for the application. Synchronous listener.
 *
 * @param channel management_request_channel.
 */
static void usb_transport_test_on_request(const struct zbus_channel *channel)
{
	const struct management_request_message *message = zbus_chan_const_msg(channel);

	(void)atomic_set(&usb_transport_test_last_request, (atomic_val_t)message->request);
	(void)atomic_set(&usb_transport_test_last_request_time, (atomic_val_t)k_uptime_get_32());
	(void)atomic_inc(&usb_transport_test_request_count);
	k_sem_give(&usb_transport_test_request_published);
}

ZBUS_LISTENER_DEFINE(usb_transport_test_request_listener, usb_transport_test_on_request);
ZBUS_CHAN_ADD_OBS(management_request_channel, usb_transport_test_request_listener, 1);

/**
 * @brief Fake of nfc_write_vcard(): record the vCard.
 *
 * @param vcard vCard, or NULL.
 * @param length Length of the vCard.
 * @param timeout Unused.
 *
 * @return 0.
 */
static int usb_transport_test_write_vcard(const uint8_t *vcard, size_t length, k_timeout_t timeout)
{
	ARG_UNUSED(timeout);

	usb_transport_test_written_null = (vcard == NULL);
	usb_transport_test_written_length = length;
	if ((vcard != NULL) && (length <= sizeof(usb_transport_test_written_vcard))) {
		memcpy(usb_transport_test_written_vcard, vcard, length);
	}

	return 0;
}

/**
 * @brief Fake of nfc_read_vcard(): copy the stored vCard.
 *
 * @param[out] buffer vCard.
 * @param size Size of the buffer.
 * @param[out] length Length of the vCard.
 * @param timeout Unused.
 *
 * @retval 0        Success.
 * @retval -ENOBUFS The buffer is too small.
 */
static int usb_transport_test_read_vcard(uint8_t *buffer, size_t size, size_t *length,
					 k_timeout_t timeout)
{
	ARG_UNUSED(timeout);

	*length = usb_transport_test_stored_length;
	if (usb_transport_test_stored_length > size) {
		return -ENOBUFS;
	}

	memcpy(buffer, usb_transport_test_stored_vcard, usb_transport_test_stored_length);

	return 0;
}

/**
 * @brief Publish the lifecycle state of the application.
 *
 * @param state Lifecycle state.
 */
static void usb_transport_test_set_state(enum application_lifecycle_state state)
{
	const struct application_state_message message = {
		.lifecycle_state = state,
		.run_substate = (state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_BATTERY
					: APPLICATION_RUN_SUBSTATE_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Decode the group error map of a response. zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state Decoder state, at the map.
 * @param result struct usb_transport_test_group_error.
 *
 * @retval true  Decoded.
 * @retval false Not a group error map.
 */
static bool usb_transport_test_decode_group_error(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_group_error *error = result;
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("group", zcbor_uint32_decode, &error->group),
		ZCBOR_MAP_DECODE_KEY_DECODER("rc", zcbor_uint32_decode, &error->error),
	};

	return zcbor_map_decode_bulk(state, map, ARRAY_SIZE(map), &decoded) == 0;
}

/**
 * @brief Decode a response into usb_transport_test_response.
 *
 * @param packet SMP response: header and CBOR map.
 * @param length Length of the response.
 */
static void usb_transport_test_decode(const uint8_t *packet, size_t length)
{
	struct usb_transport_test_response *response = &usb_transport_test_response;
	struct usb_transport_test_group_error group_error = {0};
	struct zcbor_string vcard = {0};
	struct zcbor_string echo = {0};
	zcbor_state_t states[4];
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("rc", zcbor_int32_decode, &response->result),
		ZCBOR_MAP_DECODE_KEY_DECODER("err", usb_transport_test_decode_group_error,
					     &group_error),
		ZCBOR_MAP_DECODE_KEY_DECODER("vcard", zcbor_bstr_decode, &vcard),
		ZCBOR_MAP_DECODE_KEY_DECODER("r", zcbor_tstr_decode, &echo),
		ZCBOR_MAP_DECODE_KEY_DECODER("buf_size", zcbor_uint32_decode,
					     &response->buffer_size),
	};

	zassert_true(length >= USB_TRANSPORT_TEST_HEADER_SIZE, "response without header");

	response->operation = packet[0] & 0x07U;
	response->group = sys_get_be16(&packet[4]);
	response->command = packet[7];

	zcbor_new_decode_state(states, ARRAY_SIZE(states), &packet[USB_TRANSPORT_TEST_HEADER_SIZE],
			       length - USB_TRANSPORT_TEST_HEADER_SIZE, 1, NULL, 0);
	zassert_ok(zcbor_map_decode_bulk(states, map, ARRAY_SIZE(map), &decoded),
		   "response not a CBOR map");

	response->has_result = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "rc");
	response->has_group_error = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "err");
	response->error_group = group_error.group;
	response->error = group_error.error;
	response->has_vcard = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "vcard");
	if (response->has_vcard) {
		zassert_true(vcard.len <= sizeof(response->vcard), "vCard too long");
		memcpy(response->vcard, vcard.value, vcard.len);
		response->vcard_length = vcard.len;
	}
	response->has_echo = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "r");
	if (response->has_echo) {
		zassert_true(echo.len < sizeof(response->echo), "echo too long");
		memcpy(response->echo, echo.value, echo.len);
		response->echo[echo.len] = '\0';
	}
	response->has_buffer_size =
		zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "buf_size");
}

/**
 * @brief Send a command as an SMP client (SMP version 2) and decode its response.
 *
 * @param operation MGMT_OP_READ or MGMT_OP_WRITE.
 * @param group Command group.
 * @param command Command in the group.
 * @param payload CBOR map of the request.
 * @param payload_length Length of the map.
 */
static void usb_transport_test_command(uint8_t operation, uint16_t group, uint8_t command,
				       const uint8_t *payload, size_t payload_length)
{
	static uint8_t packet[USB_TRANSPORT_TEST_HEADER_SIZE + USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX];
	struct net_buf *response;

	zassert_true(payload_length <= USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX, "payload too long");

	packet[0] = operation | USB_TRANSPORT_TEST_SMP_VERSION_2;
	packet[1] = 0U;
	sys_put_be16((uint16_t)payload_length, &packet[2]);
	sys_put_be16(group, &packet[4]);
	packet[6] = usb_transport_test_sequence++;
	packet[7] = command;
	memcpy(&packet[USB_TRANSPORT_TEST_HEADER_SIZE], payload, payload_length);

	memset(&usb_transport_test_response, 0, sizeof(usb_transport_test_response));
	smp_dummy_clear_state();
	zassert_ok(
		smp_dummy_tx_pkt(packet, (int)(USB_TRANSPORT_TEST_HEADER_SIZE + payload_length)));
	smp_dummy_add_data();
	zassert_true(smp_dummy_wait_for_data(USB_TRANSPORT_TEST_RESPONSE_WAIT_SECONDS),
		     "no response");
	k_sleep(USB_TRANSPORT_TEST_RESPONSE_SETTLE);

	response = smp_dummy_get_outgoing();
	zassert_not_null(response, "response not decoded");
	usb_transport_test_decode(response->data, response->len);
	net_buf_unref(response);

	zassert_equal(usb_transport_test_response.operation, operation + 1U,
		      "not the response operation");
	zassert_equal(usb_transport_test_response.group, group, "not the request group");
	zassert_equal(usb_transport_test_response.command, command, "not the request command");
}

/**
 * @brief Send a command with an empty map.
 *
 * @param operation MGMT_OP_READ or MGMT_OP_WRITE.
 * @param group Command group.
 * @param command Command in the group.
 */
static void usb_transport_test_command_empty(uint8_t operation, uint16_t group, uint8_t command)
{
	uint8_t payload[8];
	zcbor_state_t states[2];

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	zassert_true(zcbor_map_start_encode(states, 0) && zcbor_map_end_encode(states, 0));

	usb_transport_test_command(operation, group, command, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/** @brief Send the echo command of the OS group with USB_TRANSPORT_TEST_ECHO. */
static void usb_transport_test_echo(void)
{
	uint8_t payload[32];
	zcbor_state_t states[2];

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	zassert_true(zcbor_map_start_encode(states, 1) && zcbor_tstr_put_lit(states, "d") &&
		     zcbor_tstr_put_lit(states, USB_TRANSPORT_TEST_ECHO) &&
		     zcbor_map_end_encode(states, 1));

	usb_transport_test_command(MGMT_OP_WRITE, MGMT_GROUP_ID_OS, OS_MGMT_ID_ECHO, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/**
 * @brief Send the vCard write command.
 *
 * @param vcard vCard.
 * @param length Length of the vCard, 0 to erase it.
 */
static void usb_transport_test_write(const uint8_t *vcard, size_t length)
{
	static uint8_t payload[USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX];
	zcbor_state_t states[2];

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	zassert_true(zcbor_map_start_encode(states, 1) && zcbor_tstr_put_lit(states, "vcard") &&
		     zcbor_bstr_encode_ptr(states, (const char *)vcard, length) &&
		     zcbor_map_end_encode(states, 1));

	usb_transport_test_command(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_VCARD,
				   USB_TRANSPORT_MANAGEMENT_VCARD_COMMAND_VCARD, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/** @brief Send the vCard read command. */
static void usb_transport_test_read(void)
{
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_VCARD,
					 USB_TRANSPORT_MANAGEMENT_VCARD_COMMAND_VCARD);
}

/** @brief Send the bootloader command of the system group. */
static void usb_transport_test_bootloader(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_BOOTLOADER);
}

/** @brief Send the reset command of the OS group. */
static void usb_transport_test_reset(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, MGMT_GROUP_ID_OS, OS_MGMT_ID_RESET);
}

/** @brief Check that the last response is a success: no error of any kind. */
static void usb_transport_test_expect_success(void)
{
	zassert_false(usb_transport_test_response.has_result, "error %d",
		      usb_transport_test_response.result);
	zassert_false(usb_transport_test_response.has_group_error, "group error %u/%u",
		      usb_transport_test_response.error_group, usb_transport_test_response.error);
}

/**
 * @brief Check that the last response is a generic MCUmgr error.
 *
 * @param result Expected error.
 */
static void usb_transport_test_expect_result(int32_t result)
{
	zassert_true(usb_transport_test_response.has_result, "no error in the response");
	zassert_equal(usb_transport_test_response.result, result, "error %d",
		      usb_transport_test_response.result);
}

/**
 * @brief Check that the last response is an error of the vCard group.
 *
 * @param error Expected error.
 */
static void usb_transport_test_expect_vcard_error(enum usb_transport_management_vcard_error error)
{
	zassert_true(usb_transport_test_response.has_group_error, "no group error");
	zassert_equal(usb_transport_test_response.error_group,
		      USB_TRANSPORT_MANAGEMENT_GROUP_VCARD);
	zassert_equal(usb_transport_test_response.error, error, "group error %u",
		      usb_transport_test_response.error);
}

/**
 * @brief Wait for one request for the application.
 *
 * @param request Expected request.
 */
static void usb_transport_test_expect_request(enum management_request request)
{
	zassert_ok(
		k_sem_take(&usb_transport_test_request_published, USB_TRANSPORT_TEST_REQUEST_WAIT),
		"no request for the application");
	zassert_equal(atomic_get(&usb_transport_test_last_request), (atomic_val_t)request,
		      "request %ld", atomic_get(&usb_transport_test_last_request));
}

/** @brief Check that no request for the application is published. */
static void usb_transport_test_expect_no_request(void)
{
	zassert_equal(
		k_sem_take(&usb_transport_test_request_published, USB_TRANSPORT_TEST_REQUEST_WAIT),
		-EAGAIN, "unexpected request %ld", atomic_get(&usb_transport_test_last_request));
}

/**
 * @brief Suite setup: start the USB transport module, for its queue, and the dummy transport.
 *
 * @return No fixture.
 */
static void *usb_transport_test_setup(void)
{
	int result;

	result = module_runtime_prepare(MODULE_RUNTIME_GET(usb_transport));
	__ASSERT(result == 0, "module not prepared (%d)", result);

	result = module_runtime_start(MODULE_RUNTIME_GET(usb_transport), K_SECONDS(1));
	__ASSERT(result == 0, "module not started (%d)", result);

	smp_dummy_enable();

	return NULL;
}

/**
 * @brief Before each test: application in Run, fakes and records cleared.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	RESET_FAKE(nfc_write_vcard);
	RESET_FAKE(nfc_read_vcard);
	nfc_write_vcard_fake.custom_fake = usb_transport_test_write_vcard;
	nfc_read_vcard_fake.custom_fake = usb_transport_test_read_vcard;
	usb_transport_test_written_length = 0U;
	usb_transport_test_written_null = false;
	usb_transport_test_stored_vcard = usb_transport_test_vcard;
	usb_transport_test_stored_length = sizeof(usb_transport_test_vcard) - 1U;

	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_RUN);

	k_sem_reset(&usb_transport_test_request_published);
	(void)atomic_set(&usb_transport_test_request_count, 0);
}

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
