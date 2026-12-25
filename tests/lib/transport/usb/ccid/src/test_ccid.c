/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the CCID interface of the USB transport: the USB host stack of Zephyr, on
 * the virtual host controller, talks to the reader as the CCID driver of a computer does. It
 * sends the command messages on the bulk OUT endpoint, without a zero-length packet after a
 * message of whole packets, reads the responses on the bulk IN endpoint in one transfer each,
 * and reads the changes of the slot on the interrupt IN endpoint. The token is the fake of the
 * tests. A listener records the commands announced on usb_transport_event_channel.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/usb/usb_ch9.h>
#include <zephyr/usb/usbh.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/module_runtime.h>
#include <tessera/token.h>
#include <tessera/usb_transport.h>

#include "fake_token.h"
#include "usb_transport_ccid_protocol.h"
#include "usbh_ch9.h"
#include "usbh_device.h"

MODULE_RUNTIME_DECLARE(usb_transport);

/* Longest wait for the host to configure the device, or for a state, in milliseconds. */
#define TEST_STATE_TIMEOUT_MS 2000

/* Poll interval of a state, in milliseconds. */
#define TEST_POLL_INTERVAL_MS 10

/* Longest wait for the device mutex of the host stack. */
#define TEST_MUTEX_TIMEOUT K_MSEC(200)

/* Longest wait for a transfer. */
#define TEST_TRANSFER_TIMEOUT K_MSEC(2000)

/* Wait that shows that no notification comes: several polling intervals of the endpoint. */
#define TEST_SILENCE K_MSEC(150)

/* Language ID of US English, the only language of the strings. */
#define TEST_LANGUAGE_US_ENGLISH 0x0409U

/* Size of the buffer of a string request: the largest descriptor. */
#define TEST_STRING_DESCRIPTOR_SIZE UINT8_MAX

/* Longest string read by the tests, in characters, with its NUL. */
#define TEST_STRING_SIZE 64

/* Size of the buffer of a response: larger than every response, so that it ends the transfer. */
#define TEST_RESPONSE_BUFFER_SIZE 512U

/* Size of the buffer of a command message, longer than the reader takes. */
#define TEST_COMMAND_BUFFER_SIZE 512U

/* Size of the buffer of a notification: the packet size of the interrupt IN endpoint. */
#define TEST_NOTIFICATION_BUFFER_SIZE 8U

/* Interface class of a smart card device (CCID). */
#define TEST_INTERFACE_CLASS_CCID 0x0BU

/* Interface number of the reader: after the two interfaces of the management interface. */
#define TEST_READER_INTERFACE 2U

/* Polling interval of the interrupt IN endpoint, in milliseconds. */
#define TEST_INTERRUPT_INTERVAL_MS 32U

/* Packet size of the interrupt IN endpoint. */
#define TEST_INTERRUPT_PACKET_SIZE 8U

/* Class requests of CCID: ABORT, GET_CLOCK_FREQUENCIES and GET_DATA_RATES. */
#define TEST_REQUEST_ABORT                 0x01U
#define TEST_REQUEST_GET_CLOCK_FREQUENCIES 0x02U
#define TEST_REQUEST_GET_DATA_RATES        0x03U

/* bmRequestType of a class request to an interface, to the device and to the host. */
#define TEST_REQUEST_TYPE_CLASS_TO_DEVICE 0x21U
#define TEST_REQUEST_TYPE_CLASS_TO_HOST   0xA1U

/* Latency of the token for the commands that take long: more than three time extensions. */
#define TEST_LONG_LATENCY K_MSEC(3 * CONFIG_TESSERA_USB_TRANSPORT_CCID_TIME_EXTENSION_MS + 100)

/* Latency of the token that outlives a test. */
#define TEST_ENDLESS_LATENCY K_SECONDS(30)

/* Commands of a burst, sent within one interval of the announcements. */
#define TEST_BURST_COMMANDS 3

/*
 * Usual channel timeout of the USB transport, in milliseconds: a command whose announcement waited
 * for a busy channel would take at least as long.
 */
#define TEST_CHANNEL_TIMEOUT_MS 100

/* The reader as the host sees it. */
struct test_reader {
	/* Enumerated device. */
	struct usb_device *device;
	/* Interface descriptor of the reader. */
	struct usb_if_descriptor interface;
	/* CCID class descriptor of the reader. */
	struct usb_transport_ccid_descriptor ccid;
	/* The CCID class descriptor follows the interface descriptor. */
	bool ccid_found;
	/* Bulk OUT endpoint of the reader. */
	struct usb_ep_descriptor bulk_out;
	/* Bulk IN endpoint of the reader. */
	struct usb_ep_descriptor bulk_in;
	/* Interrupt IN endpoint of the reader. */
	struct usb_ep_descriptor interrupt_in;
	/* Interfaces of the configuration. */
	unsigned int interfaces;
	/* IN endpoints of the configuration. */
	unsigned int in_endpoints;
	/* OUT endpoints of the configuration. */
	unsigned int out_endpoints;
};

/* Host context of the USB host stack, on the virtual host controller. */
USBH_CONTROLLER_DEFINE(test_host, DEVICE_DT_GET(DT_NODELABEL(zephyr_uhc0)));

static const struct device *const test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/* SELECT of the OpenPGP application by its DF name. */
static const uint8_t test_select[] = {0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2,
				      0x76, 0x00, 0x01, 0x24, 0x01, 0x00};

/* Protocol parameters of T=1 that the reader announces. */
static const uint8_t test_parameters_t1[USB_TRANSPORT_CCID_PARAMETERS_T1_SIZE] = {
	0x11, 0x10, 0x00, 0x45, 0x00, 0xFE, 0x00};

/* Ended transfer. */
static K_SEM_DEFINE(test_transfer_done, 0, 1);

/* The reader. */
static struct test_reader test_reader;

/* Sequence number of the next command. */
static uint8_t test_sequence;

/* The last response, or the last notification. */
static uint8_t test_response[TEST_RESPONSE_BUFFER_SIZE];

/* Time extensions received before the last response. */
static unsigned int test_time_extensions;

/* Events announced on usb_transport_event_channel since test_wait_for_event_interval(). */
static atomic_t test_events;

/* Event of the last announcement: enum usb_transport_event. */
static atomic_t test_last_event;

/**
 * @brief Record the events announced on usb_transport_event_channel. Synchronous listener: it
 * runs before the response of the command leaves.
 *
 * @param channel The event channel.
 */
static void test_on_event(const struct zbus_channel *channel)
{
	const struct usb_transport_event_message *message = zbus_chan_const_msg(channel);

	(void)atomic_inc(&test_events);
	(void)atomic_set(&test_last_event, (atomic_val_t)message->event);
}

ZBUS_LISTENER_DEFINE(test_event_listener, test_on_event);
ZBUS_CHAN_ADD_OBS(usb_transport_event_channel, test_event_listener, 1);

/**
 * @brief Read the state of the device from usb_transport_state_channel.
 *
 * @return State of the device.
 */
static enum usb_transport_state test_read_state(void)
{
	struct usb_transport_state_message message = {0};

	zassert_ok(zbus_chan_read(&usb_transport_state_channel, &message, K_MSEC(100)));

	return message.state;
}

/**
 * @brief Wait until the USB transport publishes a state.
 *
 * @param state State to wait for.
 */
static void test_wait_for_state(enum usb_transport_state state)
{
	for (int elapsed = 0; elapsed < TEST_STATE_TIMEOUT_MS; elapsed += TEST_POLL_INTERVAL_MS) {
		if (test_read_state() == state) {
			return;
		}
		k_msleep(TEST_POLL_INTERVAL_MS);
	}

	zassert_unreachable("State %d not reached, state %d", (int)state, (int)test_read_state());
}

/**
 * @brief Wait until the host has configured the device, and return the device the host sees.
 *
 * @return The enumerated device.
 */
static struct usb_device *test_wait_for_configuration(void)
{
	struct usb_device *device = NULL;

	for (int elapsed = 0; elapsed < TEST_STATE_TIMEOUT_MS; elapsed += TEST_POLL_INTERVAL_MS) {
		device = usbh_device_get_any(&test_host);
		if ((device != NULL) && (device->state == USB_STATE_CONFIGURED)) {
			break;
		}
		k_msleep(TEST_POLL_INTERVAL_MS);
	}

	zassert_not_null(device, "the host found no device");
	zassert_equal(device->state, USB_STATE_CONFIGURED, "the host did not configure the device");
	test_wait_for_state(USB_TRANSPORT_STATE_CONFIGURED);

	return device;
}

/**
 * @brief Record an endpoint of the configuration, and the endpoints of the reader.
 *
 * @param endpoint  Endpoint descriptor.
 * @param in_reader The endpoint belongs to the reader.
 */
static void test_record_endpoint(const struct usb_ep_descriptor *endpoint, bool in_reader)
{
	const bool in = (endpoint->bEndpointAddress & USB_EP_DIR_MASK) == USB_EP_DIR_IN;
	const uint8_t type = endpoint->bmAttributes & USB_EP_TRANSFER_TYPE_MASK;

	if (in) {
		test_reader.in_endpoints++;
	} else {
		test_reader.out_endpoints++;
	}

	if (!in_reader) {
		return;
	}

	if (type == USB_EP_TYPE_INTERRUPT) {
		test_reader.interrupt_in = *endpoint;
	} else if (in) {
		test_reader.bulk_in = *endpoint;
	} else {
		test_reader.bulk_out = *endpoint;
	}
}

/**
 * @brief Find the reader in the configuration descriptor that the host read.
 *
 * @param device Enumerated device.
 */
static void test_find_reader(struct usb_device *device)
{
	const uint8_t *bytes = device->cfg_desc;
	const struct usb_cfg_descriptor *configuration = (const void *)bytes;
	bool in_reader = false;
	size_t offset;

	zassert_not_null(bytes, "the host holds no configuration descriptor");

	(void)memset(&test_reader, 0, sizeof(test_reader));
	test_reader.device = device;
	test_reader.interfaces = configuration->bNumInterfaces;

	for (offset = configuration->bLength; offset < configuration->wTotalLength;) {
		const struct usb_desc_header *header = (const void *)&bytes[offset];

		zassert_true(header->bLength >= sizeof(*header), "invalid descriptor length");

		if (header->bDescriptorType == USB_DESC_INTERFACE) {
			const struct usb_if_descriptor *interface = (const void *)header;

			in_reader = (interface->bInterfaceClass == TEST_INTERFACE_CLASS_CCID);
			if (in_reader) {
				test_reader.interface = *interface;
			}
		} else if ((header->bDescriptorType == USB_TRANSPORT_CCID_DESCRIPTOR_TYPE) &&
			   in_reader) {
			zassert_equal(header->bLength, USB_TRANSPORT_CCID_DESCRIPTOR_SIZE);
			(void)memcpy(&test_reader.ccid, header, sizeof(test_reader.ccid));
			test_reader.ccid_found = true;
		} else if (header->bDescriptorType == USB_DESC_ENDPOINT) {
			test_record_endpoint((const void *)header, in_reader);
		} else {
			/* Other descriptors: not checked. */
		}

		offset += header->bLength;
	}
}

/**
 * @brief Callback of a transfer of the host: the transfer has ended.
 *
 * @param device   Unused.
 * @param transfer Unused.
 *
 * @return 0.
 */
static int test_on_transfer(struct usb_device *const device, struct uhc_transfer *const transfer)
{
	ARG_UNUSED(device);
	ARG_UNUSED(transfer);

	k_sem_give(&test_transfer_done);

	return 0;
}

/**
 * @brief Run a transfer of the host on an endpoint of the reader and wait for its end.
 *
 * @param endpoint Address of the endpoint.
 * @param buffer   Buffer of the transfer: the data of an OUT transfer, the room of an IN one.
 * @param timeout  Longest wait.
 *
 * @return 0, -ETIMEDOUT, or the error of the transfer.
 */
static int test_transfer(uint8_t endpoint, struct net_buf *buffer, k_timeout_t timeout)
{
	struct usb_device *device = test_reader.device;
	struct uhc_transfer *transfer;
	int result;

	k_sem_reset(&test_transfer_done);
	transfer = usbh_xfer_alloc(device, endpoint, test_on_transfer, NULL);
	zassert_not_null(transfer, "no transfer");
	zassert_ok(usbh_xfer_buf_add(device, transfer, buffer));
	zassert_ok(usbh_xfer_enqueue(device, transfer));

	if (k_sem_take(&test_transfer_done, timeout) == 0) {
		result = transfer->err;
	} else {
		(void)usbh_xfer_dequeue(device, transfer);
		(void)k_sem_take(&test_transfer_done, K_MSEC(100));
		result = -ETIMEDOUT;
	}

	zassert_ok(usbh_xfer_free(device, transfer));

	return result;
}

/**
 * @brief Send bytes on the bulk OUT endpoint of the reader, in one transfer.
 *
 * @param data   Bytes.
 * @param length Number of bytes.
 */
static void test_send(const uint8_t *data, size_t length)
{
	struct net_buf *buffer = usbh_xfer_buf_alloc(test_reader.device, length);

	zassert_not_null(buffer, "no transfer buffer");
	net_buf_add_mem(buffer, data, length);
	zassert_ok(test_transfer(test_reader.bulk_out.bEndpointAddress, buffer,
				 TEST_TRANSFER_TIMEOUT));
	usbh_xfer_buf_free(test_reader.device, buffer);
}

/**
 * @brief Read one transfer of an IN endpoint of the reader into test_response.
 *
 * @param endpoint Address of the endpoint.
 * @param size     Room of the transfer.
 * @param timeout  Longest wait.
 *
 * @return Length read, or a negative error such as -ETIMEDOUT.
 */
static int test_receive(uint8_t endpoint, size_t size, k_timeout_t timeout)
{
	struct net_buf *buffer = usbh_xfer_buf_alloc(test_reader.device, size);
	int result;

	zassert_not_null(buffer, "no transfer buffer");
	result = test_transfer(endpoint, buffer, timeout);
	if (result == 0) {
		(void)memcpy(test_response, buffer->data, buffer->len);
		result = buffer->len;
	}
	usbh_xfer_buf_free(test_reader.device, buffer);

	return result;
}

/**
 * @brief Write a command message.
 *
 * @param message   Buffer of the message.
 * @param type      Message type.
 * @param slot      Slot.
 * @param data      Data of the message, or NULL.
 * @param length    Length of the data, also written as dwLength.
 * @param parameter Byte at offset 7: bPowerSelect, bBWI or bProtocolNum.
 * @param level     Bytes at offsets 8 and 9: wLevelParameter of XfrBlock.
 *
 * @return Length of the message.
 */
static size_t test_write_command(uint8_t *message, uint8_t type, uint8_t slot, const uint8_t *data,
				 size_t length, uint8_t parameter, uint16_t level)
{
	message[USB_TRANSPORT_CCID_OFFSET_TYPE] = type;
	sys_put_le32((uint32_t)length, &message[USB_TRANSPORT_CCID_OFFSET_LENGTH]);
	message[USB_TRANSPORT_CCID_OFFSET_SLOT] = slot;
	message[USB_TRANSPORT_CCID_OFFSET_SEQUENCE] = test_sequence;
	message[USB_TRANSPORT_CCID_OFFSET_STATUS] = parameter;
	sys_put_le16(level, &message[USB_TRANSPORT_CCID_OFFSET_LEVEL]);
	if (length > 0U) {
		(void)memcpy(&message[USB_TRANSPORT_CCID_HEADER_SIZE], data, length);
	}

	return USB_TRANSPORT_CCID_HEADER_SIZE + length;
}

/**
 * @brief Read the response to the last command into test_response, after its time extensions.
 *
 * Each message must carry the sequence number of the command and the length of its data. The
 * time extensions are counted in test_time_extensions.
 *
 * @return Length of the response.
 */
static size_t test_read_response(void)
{
	while (true) {
		const int length = test_receive(test_reader.bulk_in.bEndpointAddress,
						TEST_RESPONSE_BUFFER_SIZE, TEST_TRANSFER_TIMEOUT);

		zassert_true(length >= (int)USB_TRANSPORT_CCID_HEADER_SIZE, "no response (%d)",
			     length);
		zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_SEQUENCE], test_sequence);
		zassert_equal(usb_transport_ccid_data_length(test_response) +
				      USB_TRANSPORT_CCID_HEADER_SIZE,
			      (uint32_t)length, "dwLength does not match the response");

		if ((test_response[USB_TRANSPORT_CCID_OFFSET_STATUS] &
		     USB_TRANSPORT_CCID_COMMAND_TIME_EXTENSION) == 0U) {
			test_sequence++;
			return (size_t)length;
		}

		/* A data block without data, with the multiplier in bError. */
		zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_TYPE],
			      USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK);
		zassert_equal(length, USB_TRANSPORT_CCID_HEADER_SIZE);
		zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_ERROR],
			      USB_TRANSPORT_CCID_TIME_EXTENSION_MULTIPLIER);
		test_time_extensions++;
	}
}

/**
 * @brief Send a command to a slot and read its response.
 *
 * @param type      Message type.
 * @param slot      Slot.
 * @param data      Data of the message, or NULL.
 * @param length    Length of the data.
 * @param parameter Byte at offset 7.
 * @param level     wLevelParameter.
 *
 * @return Length of the response, in test_response.
 */
static size_t test_exchange_with(uint8_t type, uint8_t slot, const uint8_t *data, size_t length,
				 uint8_t parameter, uint16_t level)
{
	static uint8_t message[TEST_COMMAND_BUFFER_SIZE];

	test_send(message, test_write_command(message, type, slot, data, length, parameter, level));

	return test_read_response();
}

/**
 * @brief Send a command to slot 0 and read its response.
 *
 * @param type   Message type.
 * @param data   Data of the message, or NULL.
 * @param length Length of the data.
 *
 * @return Length of the response, in test_response.
 */
static size_t test_exchange(uint8_t type, const uint8_t *data, size_t length)
{
	return test_exchange_with(type, 0U, data, length, 0U, 0U);
}

/**
 * @brief Check the header of the response.
 *
 * @param type   Expected message type.
 * @param status Expected bStatus.
 * @param error  Expected bError.
 */
static void test_assert_response(uint8_t type, uint8_t status, uint8_t error)
{
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_TYPE], type, "type 0x%02x",
		      test_response[USB_TRANSPORT_CCID_OFFSET_TYPE]);
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_SLOT], 0U);
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_STATUS], status, "status 0x%02x",
		      test_response[USB_TRANSPORT_CCID_OFFSET_STATUS]);
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_ERROR], error, "error 0x%02x",
		      test_response[USB_TRANSPORT_CCID_OFFSET_ERROR]);
}

/** @brief Power the card on, with success. */
static void test_power_on(void)
{
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U);
}

/**
 * @brief Read a notification of the interrupt IN endpoint into test_response.
 *
 * @param timeout Longest wait.
 *
 * @return Length read, or -ETIMEDOUT without a notification.
 */
static int test_read_notification(k_timeout_t timeout)
{
	return test_receive(test_reader.interrupt_in.bEndpointAddress,
			    TEST_NOTIFICATION_BUFFER_SIZE, timeout);
}

/** @brief Read the notifications that wait, until none comes. */
static void test_drain_notifications(void)
{
	while (test_read_notification(TEST_SILENCE) > 0) {
	}
}

/**
 * @brief Read the next notification and check it.
 *
 * @param present The notification tells that the card is present.
 */
static void test_assert_notification(bool present)
{
	zassert_equal(test_read_notification(TEST_TRANSFER_TIMEOUT),
		      USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE_SIZE, "no notification");
	zassert_equal(test_response[0], USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE);
	zassert_equal(test_response[1],
		      USB_TRANSPORT_CCID_SLOT_CHANGED |
			      (present ? USB_TRANSPORT_CCID_SLOT_PRESENT : 0U),
		      "notification %02x %02x", test_response[0], test_response[1]);
}

/**
 * @brief Read a string of the device in US English and convert it to ASCII.
 *
 * @param index    String index, not 0.
 * @param[out] text The string, ended by NUL.
 * @param size     Size of text.
 */
static void test_read_string(uint8_t index, char *text, size_t size)
{
	struct usb_device *device = test_reader.device;
	struct net_buf *buffer;
	size_t characters;
	int result;

	zassert_not_equal(index, 0, "the device has no such string");

	buffer = usbh_xfer_buf_alloc(device, TEST_STRING_DESCRIPTOR_SIZE);
	zassert_not_null(buffer, "no transfer buffer");
	zassert_ok(k_mutex_lock(&device->mutex, TEST_MUTEX_TIMEOUT));
	result = usbh_req_desc(device, USB_DESC_STRING, index, TEST_LANGUAGE_US_ENGLISH,
			       TEST_STRING_DESCRIPTOR_SIZE, buffer);
	(void)k_mutex_unlock(&device->mutex);
	zassert_ok(result, "string %u not read (%d)", index, result);

	(void)net_buf_pull_u8(buffer);
	zassert_equal(net_buf_pull_u8(buffer), USB_DESC_STRING);
	characters = buffer->len / 2U;
	zassert_true(characters < size, "string too long for the test");
	for (size_t position = 0; position < characters; position++) {
		text[position] = (char)net_buf_pull_le16(buffer);
	}
	text[characters] = '\0';

	usbh_xfer_buf_free(device, buffer);
}

/**
 * @brief Send a class request to the interface of the reader.
 *
 * @param type    bmRequestType.
 * @param request bRequest.
 * @param value   wValue.
 * @param length  wLength: the room for the data to the host, 0 without data.
 *
 * @return Result of the request: -EPIPE when the device stalls it.
 */
static int test_class_request(uint8_t type, uint8_t request, uint16_t value, uint16_t length)
{
	struct usb_device *device = test_reader.device;
	struct net_buf *buffer = NULL;
	int result;

	if (length > 0U) {
		buffer = usbh_xfer_buf_alloc(device, length);
		zassert_not_null(buffer, "no transfer buffer");
	}

	zassert_ok(k_mutex_lock(&device->mutex, TEST_MUTEX_TIMEOUT));
	result = usbh_req_setup(device, type, request, value,
				test_reader.interface.bInterfaceNumber, length, buffer);
	(void)k_mutex_unlock(&device->mutex);

	if (buffer != NULL) {
		usbh_xfer_buf_free(device, buffer);
	}

	return result;
}

/**
 * @brief Set the configuration of the device, as a host does.
 *
 * @param configuration Configuration value, 0 to unconfigure the device.
 */
static void test_set_configuration(uint8_t configuration)
{
	struct usb_device *device = test_reader.device;
	int result;

	zassert_ok(k_mutex_lock(&device->mutex, TEST_MUTEX_TIMEOUT));
	result = usbh_req_set_cfg(device, configuration);
	(void)k_mutex_unlock(&device->mutex);
	zassert_ok(result, "configuration %u not set (%d)", configuration, result);
}

/**
 * @brief Wait until the next command is announced, then clear the record of the events.
 *
 * The commands of the setup of the test were announced less than an interval ago.
 */
static void test_wait_for_event_interval(void)
{
	k_msleep(CONFIG_TESSERA_USB_TRANSPORT_CCID_EVENT_INTERVAL_MS);
	(void)atomic_clear(&test_events);
	(void)atomic_set(&test_last_event, -1);
}

/**
 * @brief Suite setup: a token available, the host enabled, then the USB transport started, and
 * the reader found.
 *
 * @return No fixture.
 */
static void *test_setup(void)
{
	int result;

	provisioning_data_emulated_erase(test_provisioning_data);
	fake_token_reset();
	fake_token_set_available(true);

	result = usbh_init(&test_host);
	__ASSERT(result == 0, "host not initialised (%d)", result);

	result = usbh_enable(&test_host);
	__ASSERT(result == 0, "host not enabled (%d)", result);

	result = module_runtime_prepare(MODULE_RUNTIME_GET(usb_transport));
	__ASSERT(result == 0, "module not prepared (%d)", result);

	result = module_runtime_start(MODULE_RUNTIME_GET(usb_transport), K_SECONDS(1));
	__ASSERT(result == 0, "module not started (%d)", result);

	test_find_reader(test_wait_for_configuration());

	return NULL;
}

/**
 * @brief Before each test: a token available, the card not powered, and a clean record.
 *
 * @param fixture Unused.
 */
static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_token_reset();
	fake_token_set_available(true);
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_OFF, NULL, 0U);
	test_wait_for_state(USB_TRANSPORT_STATE_CONFIGURED);
	fake_token_reset();
	test_time_extensions = 0U;
}

ZTEST_SUITE(usb_transport_ccid, NULL, test_setup, test_before, NULL, NULL);

/** @verifies COM-04 */
ZTEST(usb_transport_ccid, test_reader_is_a_ccid_interface_of_three_endpoints)
{
	zassert_equal(test_reader.interface.bInterfaceClass, TEST_INTERFACE_CLASS_CCID);
	zassert_equal(test_reader.interface.bInterfaceSubClass, 0U);
	zassert_equal(test_reader.interface.bInterfaceProtocol, 0U);
	zassert_equal(test_reader.interface.bNumEndpoints, 3U);

	zassert_equal(test_reader.bulk_out.bmAttributes, USB_EP_TYPE_BULK);
	zassert_equal(test_reader.bulk_out.wMaxPacketSize, USB_TRANSPORT_CCID_BULK_PACKET_SIZE);
	zassert_equal(test_reader.bulk_in.bmAttributes, USB_EP_TYPE_BULK);
	zassert_equal(test_reader.bulk_in.wMaxPacketSize, USB_TRANSPORT_CCID_BULK_PACKET_SIZE);
	zassert_equal(test_reader.interrupt_in.bmAttributes, USB_EP_TYPE_INTERRUPT);
	zassert_equal(test_reader.interrupt_in.wMaxPacketSize, TEST_INTERRUPT_PACKET_SIZE);
	zassert_equal(test_reader.interrupt_in.bInterval, TEST_INTERRUPT_INTERVAL_MS);
}

/** @verifies COM-04 */
ZTEST(usb_transport_ccid, test_reader_exchanges_short_apdus_over_t1)
{
	const struct usb_transport_ccid_descriptor *ccid = &test_reader.ccid;

	zassert_true(test_reader.ccid_found, "no CCID class descriptor after the interface");
	zassert_equal(sys_le16_to_cpu(ccid->bcdCCID), 0x0110U);
	zassert_equal(ccid->bMaxSlotIndex, 0U);
	zassert_equal(sys_le32_to_cpu(ccid->dwProtocols), BIT(USB_TRANSPORT_CCID_PROTOCOL_T1));
	zassert_equal(sys_le32_to_cpu(ccid->dwDefaultClock), 4000U);
	zassert_equal(sys_le32_to_cpu(ccid->dwMaximumClock), 4000U);
	zassert_equal(ccid->bNumClockSupported, 0U);
	zassert_equal(sys_le32_to_cpu(ccid->dwDataRate), 10752U);
	zassert_equal(ccid->bNumDataRatesSupported, 0U);
	zassert_equal(sys_le32_to_cpu(ccid->dwMaxIFSD), 254U);
	zassert_equal(sys_le32_to_cpu(ccid->dwFeatures), 0x0002007EU);
	zassert_equal(sys_le32_to_cpu(ccid->dwMaxCCIDMessageLength),
		      USB_TRANSPORT_CCID_HEADER_SIZE + TOKEN_COMMAND_SIZE_MAX);
	zassert_equal(ccid->bClassGetResponse, 0xFFU);
	zassert_equal(ccid->bClassEnvelope, 0xFFU);
	zassert_equal(ccid->bPINSupport, 0U);
	zassert_equal(ccid->bMaxCCIDBusySlots, 1U);
}

/** @verifies COM-04 */
ZTEST(usb_transport_ccid, test_reader_follows_the_management_interface)
{
	zassert_equal(test_reader.interfaces, 3U);
	zassert_equal(test_reader.interface.bInterfaceNumber, TEST_READER_INTERFACE);
	/* CDC ACM: interrupt IN, bulk IN and bulk OUT; CCID: bulk IN, interrupt IN and bulk OUT. */
	zassert_equal(test_reader.in_endpoints, 4U);
	zassert_equal(test_reader.out_endpoints, 2U);
}

ZTEST(usb_transport_ccid, test_reader_has_its_name)
{
	char text[TEST_STRING_SIZE];

	test_read_string(test_reader.interface.iInterface, text, sizeof(text));

	zassert_str_equal(text, "Tessera Token");
}

ZTEST(usb_transport_ccid, test_clock_and_data_rate_requests_are_stalled)
{
	zassert_equal(test_class_request(TEST_REQUEST_TYPE_CLASS_TO_HOST,
					 TEST_REQUEST_GET_CLOCK_FREQUENCIES, 0U, 4U),
		      -EPIPE);
	zassert_equal(test_class_request(TEST_REQUEST_TYPE_CLASS_TO_HOST,
					 TEST_REQUEST_GET_DATA_RATES, 0U, 4U),
		      -EPIPE);
}

ZTEST(usb_transport_ccid, test_abort_is_accepted)
{
	zassert_ok(test_class_request(TEST_REQUEST_TYPE_CLASS_TO_DEVICE, TEST_REQUEST_ABORT,
				      (uint16_t)test_sequence << 8, 0U));

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_ABORT, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);
}

/** @verifies COM-04 */
ZTEST(usb_transport_ccid, test_card_is_present_and_not_powered)
{
	zassert_equal(test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U),
		      USB_TRANSPORT_CCID_HEADER_SIZE);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);
	/* bClockStatus: the clock runs. */
	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_SPECIFIC], 0U);
}

/** @verifies COM-04 */
ZTEST(usb_transport_ccid, test_power_on_answers_the_atr_and_opens_a_session)
{
	const size_t length = test_exchange(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON, NULL, 0U);

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U);
	zassert_equal(length, USB_TRANSPORT_CCID_HEADER_SIZE + fake_token_answer_to_reset_length);
	zassert_mem_equal(&test_response[USB_TRANSPORT_CCID_HEADER_SIZE],
			  fake_token_answer_to_reset, fake_token_answer_to_reset_length);
	zassert_equal(fake_token_record()->operation, TOKEN_OPERATION_POWER_ON);
	test_wait_for_state(USB_TRANSPORT_STATE_SESSION_OPEN);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_OFF, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);
	zassert_equal(fake_token_record()->operation, TOKEN_OPERATION_POWER_OFF);
	test_wait_for_state(USB_TRANSPORT_STATE_CONFIGURED);
}

/** @verifies SW-06 */
ZTEST(usb_transport_ccid, test_command_apdu_reaches_the_token_and_its_answer_the_host)
{
	static const uint8_t answer[] = {0x6A, 0x82};

	test_power_on();
	fake_token_set_answer(TOKEN_OPERATION_COMMAND, 0, answer, sizeof(answer));

	zassert_equal(test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, test_select,
				    sizeof(test_select)),
		      USB_TRANSPORT_CCID_HEADER_SIZE + sizeof(answer));

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U);
	zassert_mem_equal(&test_response[USB_TRANSPORT_CCID_HEADER_SIZE], answer, sizeof(answer));
	zassert_equal(fake_token_record()->operation, TOKEN_OPERATION_COMMAND);
	zassert_equal(fake_token_record()->length, sizeof(test_select));
	zassert_mem_equal(fake_token_record()->command, test_select, sizeof(test_select));
}

ZTEST(usb_transport_ccid, test_command_before_power_on_is_mute)
{
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, test_select, sizeof(test_select));

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
	zassert_equal(fake_token_record()->attempts, 0U);
}

/** @verifies SW-06 */
ZTEST(usb_transport_ccid, test_longest_command_and_answer_cross_several_packets)
{
	static uint8_t command[TOKEN_COMMAND_SIZE_MAX];
	static uint8_t answer[TOKEN_ANSWER_SIZE_MAX];

	for (size_t index = 0U; index < sizeof(command); index++) {
		command[index] = (uint8_t)(index * 7U);
	}
	for (size_t index = 0U; index < sizeof(answer); index++) {
		answer[index] = (uint8_t)(index * 11U);
	}

	test_power_on();
	fake_token_set_answer(TOKEN_OPERATION_COMMAND, 0, answer, sizeof(answer));

	zassert_equal(test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, command, sizeof(command)),
		      USB_TRANSPORT_CCID_HEADER_SIZE + sizeof(answer));
	zassert_equal(fake_token_record()->length, sizeof(command));
	zassert_mem_equal(fake_token_record()->command, command, sizeof(command));
	zassert_mem_equal(&test_response[USB_TRANSPORT_CCID_HEADER_SIZE], answer, sizeof(answer));
}

ZTEST(usb_transport_ccid, test_response_of_whole_packets_ends_with_a_zero_length_packet)
{
	static uint8_t answer[2U * USB_TRANSPORT_CCID_BULK_PACKET_SIZE];

	test_power_on();

	/* One packet, then two: without the zero-length packet the host would wait for more. */
	for (size_t packets = 1U; packets <= 2U; packets++) {
		const size_t length = (packets * USB_TRANSPORT_CCID_BULK_PACKET_SIZE) -
				      USB_TRANSPORT_CCID_HEADER_SIZE;

		(void)memset(answer, (int)packets, length);
		fake_token_set_answer(TOKEN_OPERATION_COMMAND, 0, answer, length);

		zassert_equal(test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, test_select,
					    sizeof(test_select)),
			      packets * USB_TRANSPORT_CCID_BULK_PACKET_SIZE);
		zassert_mem_equal(&test_response[USB_TRANSPORT_CCID_HEADER_SIZE], answer, length);
	}
}

ZTEST(usb_transport_ccid, test_command_of_whole_packets_ends_with_its_length)
{
	static uint8_t command[2U * USB_TRANSPORT_CCID_BULK_PACKET_SIZE];

	test_power_on();

	/* The host sends no zero-length packet after them. */
	for (size_t packets = 1U; packets <= 2U; packets++) {
		const size_t length = (packets * USB_TRANSPORT_CCID_BULK_PACKET_SIZE) -
				      USB_TRANSPORT_CCID_HEADER_SIZE;

		(void)memset(command, (int)packets, length);
		(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, command, length);

		test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
				     USB_TRANSPORT_CCID_ICC_ACTIVE, 0U);
		zassert_equal(fake_token_record()->length, length);
	}
}

ZTEST(usb_transport_ccid, test_command_longer_than_the_reader_takes_is_refused)
{
	static uint8_t command[TOKEN_COMMAND_SIZE_MAX + 1U];

	test_power_on();

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, command, sizeof(command));
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_ACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_LENGTH);
	zassert_equal(fake_token_record()->operation, TOKEN_OPERATION_POWER_ON,
		      "the command reached the token");

	/* Drained: the next command is read from its start. */
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U);
}

ZTEST(usb_transport_ccid, test_command_cut_short_is_refused)
{
	static uint8_t message[TEST_COMMAND_BUFFER_SIZE];
	const size_t announced = 100U;
	const size_t sent = 30U;

	(void)test_write_command(message, USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, NULL, 0U, 0U,
				 0U);
	sys_put_le32((uint32_t)announced, &message[USB_TRANSPORT_CCID_OFFSET_LENGTH]);
	test_send(message, USB_TRANSPORT_CCID_HEADER_SIZE + sent);
	(void)test_read_response();

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_LENGTH);
}

ZTEST(usb_transport_ccid, test_command_to_another_slot_is_refused)
{
	(void)test_exchange_with(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, 1U, NULL, 0U, 0U, 0U);

	zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_SLOT], 1U);
	test_response[USB_TRANSPORT_CCID_OFFSET_SLOT] = 0U;
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_ABSENT | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_SLOT);
}

ZTEST(usb_transport_ccid, test_unsupported_commands_are_refused)
{
	static const uint8_t commands[][2] = {
		{USB_TRANSPORT_CCID_COMMAND_ESCAPE, USB_TRANSPORT_CCID_RESPONSE_ESCAPE},
		{USB_TRANSPORT_CCID_COMMAND_SECURE, USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK},
		{USB_TRANSPORT_CCID_COMMAND_ICC_CLOCK, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS},
		{USB_TRANSPORT_CCID_COMMAND_T0_APDU, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS},
		{USB_TRANSPORT_CCID_COMMAND_MECHANICAL, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS},
		{USB_TRANSPORT_CCID_COMMAND_SET_DATA_RATE, USB_TRANSPORT_CCID_RESPONSE_DATA_RATE},
		{0x99U, USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS},
	};

	for (size_t index = 0U; index < ARRAY_SIZE(commands); index++) {
		(void)test_exchange(commands[index][0], NULL, 0U);
		test_assert_response(commands[index][1],
				     USB_TRANSPORT_CCID_ICC_INACTIVE |
					     USB_TRANSPORT_CCID_COMMAND_FAILED,
				     USB_TRANSPORT_CCID_ERROR_NOT_SUPPORTED);
	}
}

ZTEST(usb_transport_ccid, test_parameters_are_those_of_t1)
{
	static const uint8_t commands[] = {USB_TRANSPORT_CCID_COMMAND_GET_PARAMETERS,
					   USB_TRANSPORT_CCID_COMMAND_RESET_PARAMETERS};

	for (size_t index = 0U; index < ARRAY_SIZE(commands); index++) {
		zassert_equal(test_exchange(commands[index], NULL, 0U),
			      USB_TRANSPORT_CCID_HEADER_SIZE + sizeof(test_parameters_t1));
		test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
				     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);
		zassert_equal(test_response[USB_TRANSPORT_CCID_OFFSET_SPECIFIC],
			      USB_TRANSPORT_CCID_PROTOCOL_T1);
		zassert_mem_equal(&test_response[USB_TRANSPORT_CCID_HEADER_SIZE],
				  test_parameters_t1, sizeof(test_parameters_t1));
	}

	/* T=1 whatever it asks for, since the parameters are fixed. */
	(void)test_exchange_with(USB_TRANSPORT_CCID_COMMAND_SET_PARAMETERS, 0U, test_parameters_t1,
				 sizeof(test_parameters_t1), USB_TRANSPORT_CCID_PROTOCOL_T1, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);

	/* T=0 is not offered. */
	(void)test_exchange_with(USB_TRANSPORT_CCID_COMMAND_SET_PARAMETERS, 0U, test_parameters_t1,
				 5U, 0U, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_PARAMETERS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_PROTOCOL);
}

ZTEST(usb_transport_ccid, test_chained_command_is_refused)
{
	test_power_on();

	(void)test_exchange_with(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U, test_select,
				 sizeof(test_select), 0U, 1U);

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_ACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_BAD_LEVEL);
	zassert_equal(fake_token_record()->operation, TOKEN_OPERATION_POWER_ON,
		      "the command reached the token");
}

/** @verifies SW-06 */
ZTEST(usb_transport_ccid, test_long_operation_keeps_the_host_waiting)
{
	test_power_on();
	fake_token_set_latency(TEST_LONG_LATENCY);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, test_select, sizeof(test_select));

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U);
	zassert_true(test_time_extensions >= 3U, "%u time extensions", test_time_extensions);
}

ZTEST(usb_transport_ccid, test_slow_power_on_gets_no_time_extension)
{
	/* The CCID driver of pcscd would take a time extension for the answer to reset. */
	fake_token_set_latency(TEST_LONG_LATENCY);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON, NULL, 0U);

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U);
	zassert_mem_equal(&test_response[USB_TRANSPORT_CCID_HEADER_SIZE],
			  fake_token_answer_to_reset, fake_token_answer_to_reset_length);
	zassert_equal(test_time_extensions, 0U, "%u time extensions", test_time_extensions);
}

ZTEST(usb_transport_ccid, test_busy_token_is_asked_again)
{
	test_power_on();
	fake_token_set_busy(1U);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, test_select, sizeof(test_select));

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK, USB_TRANSPORT_CCID_ICC_ACTIVE,
			     0U);
	/* The power on, the refused command and the command again. */
	zassert_equal(fake_token_record()->attempts, 3U);
	zassert_true(test_time_extensions >= 1U);
}

ZTEST(usb_transport_ccid, test_command_refused_by_the_token_leaves_the_card_mute)
{
	test_power_on();
	test_wait_for_state(USB_TRANSPORT_STATE_SESSION_OPEN);
	fake_token_set_answer(TOKEN_OPERATION_COMMAND, -EACCES, NULL, 0U);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, test_select, sizeof(test_select));

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
	test_wait_for_state(USB_TRANSPORT_STATE_CONFIGURED);
}

ZTEST(usb_transport_ccid, test_power_on_refused_by_the_token_is_mute)
{
	fake_token_set_answer(TOKEN_OPERATION_POWER_ON, -EIO, NULL, 0U);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON, NULL, 0U);

	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_INACTIVE | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
	zassert_equal(test_read_state(), USB_TRANSPORT_STATE_CONFIGURED);
}

/** @verifies FW-07 */
ZTEST(usb_transport_ccid, test_unavailable_token_removes_the_card)
{
	test_drain_notifications();

	fake_token_set_available(false);
	test_assert_notification(false);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS, USB_TRANSPORT_CCID_ICC_ABSENT,
			     0U);
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_ICC_POWER_ON, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_DATA_BLOCK,
			     USB_TRANSPORT_CCID_ICC_ABSENT | USB_TRANSPORT_CCID_COMMAND_FAILED,
			     USB_TRANSPORT_CCID_ERROR_ICC_MUTE);
	zassert_equal(fake_token_record()->attempts, 0U);

	fake_token_set_available(true);
	test_assert_notification(true);
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);
}

/** @verifies FW-07 */
ZTEST(usb_transport_ccid, test_unavailable_token_ends_the_session)
{
	test_power_on();
	test_wait_for_state(USB_TRANSPORT_STATE_SESSION_OPEN);

	fake_token_set_available(false);
	test_wait_for_state(USB_TRANSPORT_STATE_CONFIGURED);
	fake_token_set_available(true);

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);
}

ZTEST(usb_transport_ccid, test_changes_of_the_slot_are_notified_in_order)
{
	test_drain_notifications();

	/* The second change waits behind the first one, which the host has not read. */
	fake_token_set_available(false);
	k_msleep(20);
	fake_token_set_available(true);

	test_assert_notification(false);
	test_assert_notification(true);
	zassert_equal(test_read_notification(TEST_SILENCE), -ETIMEDOUT);
}

ZTEST(usb_transport_ccid, test_new_configuration_ends_the_session_and_drops_the_command)
{
	static uint8_t message[TEST_COMMAND_BUFFER_SIZE];

	test_drain_notifications();
	test_power_on();
	test_wait_for_state(USB_TRANSPORT_STATE_SESSION_OPEN);
	fake_token_set_latency(TEST_ENDLESS_LATENCY);
	test_send(message, test_write_command(message, USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, 0U,
					      test_select, sizeof(test_select), 0U, 0U));
	test_sequence++;

	test_set_configuration(0U);
	test_wait_for_state(USB_TRANSPORT_STATE_ATTACHED);
	test_set_configuration(1U);
	test_wait_for_state(USB_TRANSPORT_STATE_CONFIGURED);

	zassert_true(fake_token_record()->releases >= 1U, "the token session was not released");

	/* The response of the dropped command never comes: the next one answers the new command. */
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);

	/* The new configuration tells the host that the card is present. */
	test_assert_notification(true);
	zassert_equal(test_read_notification(TEST_SILENCE), -ETIMEDOUT);
}

/** @verifies SW-11 */
ZTEST(usb_transport_ccid, test_command_is_announced)
{
	test_wait_for_event_interval();

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);

	zassert_equal(atomic_get(&test_events), 1);
	zassert_equal(atomic_get(&test_last_event), USB_TRANSPORT_EVENT_CCID_COMMAND);
}

/** @verifies SW-11 */
ZTEST(usb_transport_ccid, test_commands_are_announced_at_most_once_per_interval)
{
	int64_t start_ms;

	test_wait_for_event_interval();
	start_ms = k_uptime_get();

	for (int command = 0; command < TEST_BURST_COMMANDS; command++) {
		(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);
	}

	zassert_true((k_uptime_get() - start_ms) <
			     CONFIG_TESSERA_USB_TRANSPORT_CCID_EVENT_INTERVAL_MS,
		     "the burst outlived the interval");
	zassert_equal(atomic_get(&test_events), 1);

	/* Once the interval is over, the next command is announced. */
	k_msleep(CONFIG_TESSERA_USB_TRANSPORT_CCID_EVENT_INTERVAL_MS);
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);

	zassert_equal(atomic_get(&test_events), 2);
}

/** @verifies SW-11 */
ZTEST(usb_transport_ccid, test_time_extensions_are_not_announced)
{
	test_power_on();
	fake_token_set_latency(TEST_LONG_LATENCY);
	test_wait_for_event_interval();

	/* A long operation of the token is one command, whatever the time extensions. */
	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_XFR_BLOCK, test_select, sizeof(test_select));

	zassert_true(test_time_extensions >= 3U, "%u time extensions", test_time_extensions);
	zassert_equal(atomic_get(&test_events), 1);
}

/** @verifies SW-11 */
ZTEST(usb_transport_ccid, test_busy_event_channel_does_not_delay_the_command)
{
	int64_t elapsed_ms;
	int result;

	test_wait_for_event_interval();
	zassert_ok(zbus_chan_claim(&usb_transport_event_channel, K_NO_WAIT));
	elapsed_ms = k_uptime_get();

	(void)test_exchange(USB_TRANSPORT_CCID_COMMAND_GET_SLOT_STATUS, NULL, 0U);

	elapsed_ms = k_uptime_get() - elapsed_ms;
	result = zbus_chan_finish(&usb_transport_event_channel);
	zassert_ok(result);
	test_assert_response(USB_TRANSPORT_CCID_RESPONSE_SLOT_STATUS,
			     USB_TRANSPORT_CCID_ICC_INACTIVE, 0U);
	zassert_true(elapsed_ms < TEST_CHANNEL_TIMEOUT_MS, "command answered after %lld ms",
		     (long long)elapsed_ms);
	/* The announcement is lost. */
	zassert_equal(atomic_get(&test_events), 0);
}
