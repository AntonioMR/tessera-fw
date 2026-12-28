/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the commands of the management interface: shared test support. See
 * management_test.h.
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
#include <tessera/password.h>
#include <tessera/usb_transport.h>

#include "management_test.h"
#include "usb_transport_management.h"

DEFINE_FAKE_VALUE_FUNC(int, nfc_write_vcard, const uint8_t *, size_t, k_timeout_t);
DEFINE_FAKE_VALUE_FUNC(int, nfc_read_vcard, uint8_t *, size_t, size_t *, k_timeout_t);
DEFINE_FAKE_VALUE_FUNC(int, password_write, uint8_t, const uint8_t *, size_t,
		       struct password_slot_settings, size_t *, k_timeout_t);
DEFINE_FAKE_VALUE_FUNC(int, password_clear, uint8_t, k_timeout_t);
DEFINE_FAKE_VALUE_FUNC(int, password_clear_all, k_timeout_t);
DEFINE_FAKE_VALUE_FUNC(int, password_list, struct password_slot_status *, k_timeout_t);
DEFINE_FAKE_VALUE_FUNC(int, token_request_setup, const struct token_setup_pins *, enum token_pin *,
		       k_timeout_t);
DEFINE_FAKE_VALUE_FUNC(int, token_read_setup, struct token_setup_state *, k_timeout_t);

MODULE_RUNTIME_DECLARE(usb_transport);

const uint8_t usb_transport_test_vcard[USB_TRANSPORT_TEST_VCARD_LENGTH + 1U] =
	"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada Lovelace\r\nEND:VCARD\r\n";

BUILD_ASSERT(sizeof("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada Lovelace\r\nEND:VCARD\r\n") ==
		     USB_TRANSPORT_TEST_VCARD_LENGTH + 1U,
	     "USB_TRANSPORT_TEST_VCARD_LENGTH does not match the vCard");

/** Group error of a response, decoded from the "err" map. */
struct usb_transport_test_group_error {
	/** Group. */
	uint32_t group;
	/** Error of the group. */
	uint32_t error;
};

struct usb_transport_test_response usb_transport_test_response;

/* Sequence number of the next request. */
static uint8_t usb_transport_test_sequence;

/* Requests published on management_request_channel. */
static K_SEM_DEFINE(usb_transport_test_request_published, 0, 10);
atomic_t usb_transport_test_request_count;
atomic_t usb_transport_test_last_request;
atomic_t usb_transport_test_last_request_time;

uint8_t usb_transport_test_written_vcard[NFC_VCARD_SIZE_MAX];
size_t usb_transport_test_written_length;
bool usb_transport_test_written_null;

const uint8_t *usb_transport_test_stored_vcard;
size_t usb_transport_test_stored_length;

uint8_t usb_transport_test_written_password[PASSWORD_SIZE_MAX];
size_t usb_transport_test_written_password_size;

struct password_slot_status usb_transport_test_stored_slots[PASSWORD_SLOT_COUNT];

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
 * @brief Fake of password_write(): record the password.
 *
 * @param slot Unused, in the history of the fake.
 * @param password Password.
 * @param size Size of the password.
 * @param settings Unused, in the history of the fake.
 * @param error_position Unused.
 * @param timeout Unused.
 *
 * @return 0.
 */
static int usb_transport_test_write_password(uint8_t slot, const uint8_t *password, size_t size,
					     struct password_slot_settings settings,
					     size_t *error_position, k_timeout_t timeout)
{
	ARG_UNUSED(slot);
	ARG_UNUSED(settings);
	ARG_UNUSED(error_position);
	ARG_UNUSED(timeout);

	usb_transport_test_written_password_size = size;
	if (size <= sizeof(usb_transport_test_written_password)) {
		memcpy(usb_transport_test_written_password, password, size);
	}

	return 0;
}

/**
 * @brief Fake of password_list(): copy the stored slots.
 *
 * @param[out] statuses Slots.
 * @param timeout Unused.
 *
 * @return 0.
 */
static int usb_transport_test_list_passwords(struct password_slot_status *statuses,
					     k_timeout_t timeout)
{
	ARG_UNUSED(timeout);

	memcpy(statuses, usb_transport_test_stored_slots, sizeof(usb_transport_test_stored_slots));

	return 0;
}

/**
 * @brief Publish the lifecycle state of the application.
 *
 * @param state Lifecycle state.
 */
void usb_transport_test_set_state(enum application_lifecycle_state state)
{
	const struct application_state_message message = {
		.lifecycle_state = state,
		.run_substate = (state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_BATTERY
					: APPLICATION_RUN_SUBSTATE_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

void usb_transport_test_set_access_state(enum application_confirmation_request request,
					 bool access_open)
{
	const struct application_state_message message = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_RUN,
		.run_substate = APPLICATION_RUN_SUBSTATE_USB_POWERED,
		.confirmation_requester =
			(request == APPLICATION_CONFIRMATION_REQUEST_NONE)
				? APPLICATION_CONFIRMATION_REQUESTER_NONE
				: APPLICATION_CONFIRMATION_REQUESTER_USB_TRANSPORT,
		.confirmation_request = request,
		.management_access_open = access_open,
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
 * @brief Decode the list of password slots of a response. zcbor decoder for
 * zcbor_map_decode_bulk().
 *
 * @param state Decoder state, at the list.
 * @param result struct usb_transport_test_response, which gets the slots.
 *
 * @retval true  Decoded.
 * @retval false Not a list of slot maps.
 */
static bool usb_transport_test_decode_slots(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_response *response = result;

	if (!zcbor_list_start_decode(state)) {
		return false;
	}
	while (!zcbor_array_at_end(state)) {
		struct usb_transport_test_slot slot = {0};
		size_t decoded = 0U;
		struct zcbor_map_decode_key_val map[] = {
			ZCBOR_MAP_DECODE_KEY_DECODER("stored", zcbor_bool_decode, &slot.stored),
			ZCBOR_MAP_DECODE_KEY_DECODER("layout", zcbor_uint32_decode, &slot.layout),
			ZCBOR_MAP_DECODE_KEY_DECODER("omitted", zcbor_uint32_decode, &slot.omitted),
			ZCBOR_MAP_DECODE_KEY_DECODER("enter", zcbor_bool_decode, &slot.enter),
		};

		if ((zcbor_map_decode_bulk(state, map, ARRAY_SIZE(map), &decoded) != 0) ||
		    (decoded != ARRAY_SIZE(map))) {
			return false;
		}
		if (response->slot_count < ARRAY_SIZE(response->slots)) {
			response->slots[response->slot_count] = slot;
		}
		response->slot_count++;
	}

	return zcbor_list_end_decode(state);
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
	struct zcbor_string pin = {0};
	zcbor_state_t states[6];
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("rc", zcbor_int32_decode, &response->result),
		ZCBOR_MAP_DECODE_KEY_DECODER("err", usb_transport_test_decode_group_error,
					     &group_error),
		ZCBOR_MAP_DECODE_KEY_DECODER("vcard", zcbor_bstr_decode, &vcard),
		ZCBOR_MAP_DECODE_KEY_DECODER("r", zcbor_tstr_decode, &echo),
		ZCBOR_MAP_DECODE_KEY_DECODER("buf_size", zcbor_uint32_decode,
					     &response->buffer_size),
		ZCBOR_MAP_DECODE_KEY_DECODER("slots", usb_transport_test_decode_slots, response),
		ZCBOR_MAP_DECODE_KEY_DECODER("position", zcbor_uint32_decode, &response->position),
		ZCBOR_MAP_DECODE_KEY_DECODER("open", zcbor_bool_decode, &response->open),
		ZCBOR_MAP_DECODE_KEY_DECODER("request", zcbor_uint32_decode,
					     &response->request_status),
		ZCBOR_MAP_DECODE_KEY_DECODER("off", zcbor_uint32_decode, &response->offset),
		ZCBOR_MAP_DECODE_KEY_DECODER("factory", zcbor_bool_decode, &response->factory),
		ZCBOR_MAP_DECODE_KEY_DECODER("pin", zcbor_tstr_decode, &pin),
	};

	zassert_true(length >= USB_TRANSPORT_TEST_HEADER_SIZE, "response without header");

	response->operation = packet[0] & 0x07U;
	response->group = sys_get_be16(&packet[4]);
	response->command = packet[7];

	response->payload_length = length - USB_TRANSPORT_TEST_HEADER_SIZE;
	zassert_true(response->payload_length <= sizeof(response->payload), "response too long");
	memcpy(response->payload, &packet[USB_TRANSPORT_TEST_HEADER_SIZE],
	       response->payload_length);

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
	response->has_slots = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "slots");
	response->has_position = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "position");
	response->has_open = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "open");
	response->has_request_status =
		zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "request");
	response->has_offset = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "off");
	response->has_factory = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "factory");
	response->has_pin = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "pin");
	if (response->has_pin) {
		zassert_true(pin.len < sizeof(response->pin), "PIN name too long");
		memcpy(response->pin, pin.value, pin.len);
		response->pin[pin.len] = '\0';
	}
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
void usb_transport_test_command(uint8_t operation, uint16_t group, uint8_t command,
				const uint8_t *payload, size_t payload_length)
{
	usb_transport_test_command_in_version(USB_TRANSPORT_TEST_SMP_VERSION_2, operation, group,
					      command, payload, payload_length);
}

/**
 * @brief Send a command in a version of SMP and decode its response.
 *
 * @param version USB_TRANSPORT_TEST_SMP_VERSION_2, or USB_TRANSPORT_TEST_SMP_ORIGINAL.
 * @param operation MGMT_OP_READ or MGMT_OP_WRITE.
 * @param group Command group.
 * @param command Command in the group.
 * @param payload CBOR map of the request.
 * @param payload_length Length of the map.
 */
void usb_transport_test_command_in_version(uint8_t version, uint8_t operation, uint16_t group,
					   uint8_t command, const uint8_t *payload,
					   size_t payload_length)
{
	static uint8_t packet[USB_TRANSPORT_TEST_HEADER_SIZE + USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX];
	struct net_buf *response;

	zassert_true(payload_length <= USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX, "payload too long");

	packet[0] = operation | version;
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
void usb_transport_test_command_empty(uint8_t operation, uint16_t group, uint8_t command)
{
	uint8_t payload[8];
	zcbor_state_t states[2];

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	zassert_true(zcbor_map_start_encode(states, 0) && zcbor_map_end_encode(states, 0));

	usb_transport_test_command(operation, group, command, payload,
				   (size_t)(states[0].payload_mut - payload));
}

/** @brief Send the echo command of the OS group with USB_TRANSPORT_TEST_ECHO. */
void usb_transport_test_echo(void)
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
void usb_transport_test_write(const uint8_t *vcard, size_t length)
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
void usb_transport_test_read(void)
{
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_VCARD,
					 USB_TRANSPORT_MANAGEMENT_VCARD_COMMAND_VCARD);
}

/** @brief Send the bootloader command of the system group. */
void usb_transport_test_bootloader(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
					 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_BOOTLOADER);
}

/** @brief Send the reset command of the OS group. */
void usb_transport_test_reset(void)
{
	usb_transport_test_command_empty(MGMT_OP_WRITE, MGMT_GROUP_ID_OS, OS_MGMT_ID_RESET);
}

/** @brief Check that the last response is a success: no error of any kind. */
void usb_transport_test_expect_success(void)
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
void usb_transport_test_expect_result(int32_t result)
{
	zassert_true(usb_transport_test_response.has_result, "no error in the response");
	zassert_equal(usb_transport_test_response.result, result, "error %d",
		      usb_transport_test_response.result);
}

void usb_transport_test_expect_group_error(uint16_t group, uint32_t error)
{
	zassert_true(usb_transport_test_response.has_group_error, "no group error");
	zassert_equal(usb_transport_test_response.error_group, group, "group %u",
		      usb_transport_test_response.error_group);
	zassert_equal(usb_transport_test_response.error, error, "group error %u",
		      usb_transport_test_response.error);
}

void usb_transport_test_expect_vcard_error(enum usb_transport_management_vcard_error error)
{
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_VCARD,
					      (uint32_t)error);
}

/**
 * @brief Wait for one request for the application.
 *
 * @param request Expected request.
 */
void usb_transport_test_expect_request(enum management_request request)
{
	zassert_ok(
		k_sem_take(&usb_transport_test_request_published, USB_TRANSPORT_TEST_REQUEST_WAIT),
		"no request for the application");
	zassert_equal(atomic_get(&usb_transport_test_last_request), (atomic_val_t)request,
		      "request %ld", atomic_get(&usb_transport_test_last_request));
}

/** @brief Check that no request for the application is published. */
void usb_transport_test_expect_no_request(void)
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
void *usb_transport_test_setup(void)
{
	static bool started;
	int result;

	/* Once for every suite. */
	if (started) {
		return NULL;
	}
	started = true;

	result = module_runtime_prepare(MODULE_RUNTIME_GET(usb_transport));
	__ASSERT(result == 0, "module not prepared (%d)", result);

	result = module_runtime_start(MODULE_RUNTIME_GET(usb_transport), K_SECONDS(1));
	__ASSERT(result == 0, "module not started (%d)", result);

	smp_dummy_enable();

	return NULL;
}

void usb_transport_test_start_module(const struct module_runtime_module *module)
{
	struct module_runtime_status status;

	module_runtime_status_get(module, &status);
	if (status.initialised) {
		return;
	}

	zassert_ok(module_runtime_prepare(module));
	zassert_ok(module_runtime_start(module, K_SECONDS(1)));
}

/**
 * @brief Before each test: application in Run, fakes and records cleared.
 *
 * @param fixture Unused.
 */
void usb_transport_test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	RESET_FAKE(nfc_write_vcard);
	RESET_FAKE(nfc_read_vcard);
	nfc_write_vcard_fake.custom_fake = usb_transport_test_write_vcard;
	nfc_read_vcard_fake.custom_fake = usb_transport_test_read_vcard;
	RESET_FAKE(password_write);
	RESET_FAKE(password_clear);
	RESET_FAKE(password_clear_all);
	RESET_FAKE(password_list);
	password_write_fake.custom_fake = usb_transport_test_write_password;
	password_list_fake.custom_fake = usb_transport_test_list_passwords;
	RESET_FAKE(token_request_setup);
	RESET_FAKE(token_read_setup);
	usb_transport_test_written_password_size = 0U;
	memset(usb_transport_test_written_password, 0, sizeof(usb_transport_test_written_password));
	memset(usb_transport_test_stored_slots, 0, sizeof(usb_transport_test_stored_slots));
	usb_transport_test_written_length = 0U;
	usb_transport_test_written_null = false;
	usb_transport_test_stored_vcard = usb_transport_test_vcard;
	usb_transport_test_stored_length = USB_TRANSPORT_TEST_VCARD_LENGTH;

	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_RUN);

	k_sem_reset(&usb_transport_test_request_published);
	(void)atomic_set(&usb_transport_test_request_count, 0);
}

bool usb_transport_test_wait_for_announcement(enum application_confirmation_request request)
{
	struct usb_transport_state_message state;
	int64_t deadline = k_uptime_get() + USB_TRANSPORT_TEST_ANNOUNCE_WAIT_MS;

	do {
		zassert_ok(zbus_chan_read(&usb_transport_state_channel, &state, K_MSEC(100)));
		if (state.confirmation_request == request) {
			return true;
		}
		k_sleep(USB_TRANSPORT_TEST_ANNOUNCE_STEP);
	} while (k_uptime_get() < deadline);

	return false;
}
