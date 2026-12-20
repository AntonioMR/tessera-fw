/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the USB transport: the USB host stack of Zephyr, on the virtual host
 * controller, enumerates the USB device of the badge as a computer would, and the tests check
 * what the host sees: the device and configuration descriptors, the interfaces, the strings and
 * the serial number.
 *
 * The virtual device controller does not detect VBUS, so the module puts the device on the bus
 * at start-up. The host is enabled before the module starts, so that it sees the device arrive.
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
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/printk.h>
#include <zephyr/usb/class/usb_cdc.h>
#include <zephyr/usb/usb_ch9.h>
#include <zephyr/usb/usbh.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/module_runtime.h>
#include <tessera/usb_transport.h>
#include <tessera/version.h>

#include "usbh_ch9.h"
#include "usbh_device.h"

MODULE_RUNTIME_DECLARE(usb_transport);

/** Longest wait for the host to configure the device, in milliseconds. */
#define USB_TRANSPORT_TEST_ENUMERATION_TIMEOUT_MILLISECONDS 2000

/** Longest wait for the device mutex of the host stack. */
#define USB_TRANSPORT_TEST_MUTEX_TIMEOUT K_MSEC(200)

/** Language ID of US English, the only language of the strings. */
#define USB_TRANSPORT_TEST_LANGUAGE_US_ENGLISH 0x0409U

/** Size of the buffer of a string request: the largest descriptor. */
#define USB_TRANSPORT_TEST_STRING_DESCRIPTOR_SIZE UINT8_MAX

/** Longest string read by the tests, in characters, with its NUL. */
#define USB_TRANSPORT_TEST_STRING_SIZE 64

/** Interfaces recorded from the configuration descriptor. */
#define USB_TRANSPORT_TEST_INTERFACES_MAX 8

/** USB serial number of the unit without a product serial number: --device_id in hexadecimal. */
#define USB_TRANSPORT_TEST_DEVICE_ID_SERIAL_NUMBER "1A2B3C4D"

/** Largest current drawn from VBUS, in units of 2 mA: 100 mA. */
#define USB_TRANSPORT_TEST_MAX_POWER 50U

/** Endpoints of one interface, by transfer type and direction. */
struct usb_transport_test_interface {
	/** Interface descriptor. */
	struct usb_if_descriptor descriptor;
	/** Interrupt IN endpoints. */
	unsigned int interrupt_in_endpoints;
	/** Bulk IN endpoints. */
	unsigned int bulk_in_endpoints;
	/** Bulk OUT endpoints. */
	unsigned int bulk_out_endpoints;
};

/** What the configuration descriptor holds. */
struct usb_transport_test_configuration {
	/** Configuration descriptor. */
	struct usb_cfg_descriptor descriptor;
	/** Interface association descriptors. */
	unsigned int association_count;
	/** The first interface association descriptor. */
	struct usb_association_descriptor association;
	/** Interfaces, alternate settings included. */
	unsigned int interface_count;
	/** The first USB_TRANSPORT_TEST_INTERFACES_MAX interfaces. */
	struct usb_transport_test_interface interfaces[USB_TRANSPORT_TEST_INTERFACES_MAX];
	/** IN endpoints of every interface. */
	unsigned int in_endpoints;
	/** OUT endpoints of every interface. */
	unsigned int out_endpoints;
};

/* Host context of the USB host stack, on the virtual host controller. */
USBH_CONTROLLER_DEFINE(usb_transport_test_host, DEVICE_DT_GET(DT_NODELABEL(zephyr_uhc0)));

static const struct device *const usb_transport_test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/**
 * @brief Read the state of the device from usb_transport_state_channel.
 *
 * @return State of the device.
 */
static enum usb_transport_state usb_transport_test_read_state(void)
{
	struct usb_transport_state_message message = {0};

	zassert_ok(zbus_chan_read(&usb_transport_state_channel, &message, K_MSEC(100)));

	return message.state;
}

/**
 * @brief Wait until the host has configured the device, and return the device the host sees.
 *
 * @return The enumerated device.
 */
static struct usb_device *usb_transport_test_wait_for_configuration(void)
{
	const int64_t end = k_uptime_get() + USB_TRANSPORT_TEST_ENUMERATION_TIMEOUT_MILLISECONDS;
	struct usb_device *device = NULL;

	do {
		device = usbh_device_get_any(&usb_transport_test_host);
		if ((device != NULL) && (device->state == USB_STATE_CONFIGURED) &&
		    (usb_transport_test_read_state() == USB_TRANSPORT_STATE_CONFIGURED)) {
			break;
		}
		k_sleep(K_MSEC(10));
	} while (k_uptime_get() < end);

	zassert_not_null(device, "the host found no device");
	zassert_equal(device->state, USB_STATE_CONFIGURED, "the host did not configure the device");
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_CONFIGURED);

	return device;
}

/**
 * @brief Request a string descriptor from the device.
 *
 * @param device Enumerated device.
 * @param index String index.
 * @param language Language ID: 0 for the list of languages (string 0).
 *
 * @return Buffer with the descriptor. The caller frees it with usbh_xfer_buf_free().
 */
static struct net_buf *usb_transport_test_request_string(struct usb_device *device, uint8_t index,
							 uint16_t language)
{
	struct net_buf *buffer;
	int result;

	buffer = usbh_xfer_buf_alloc(device, USB_TRANSPORT_TEST_STRING_DESCRIPTOR_SIZE);
	zassert_not_null(buffer, "no transfer buffer");

	zassert_ok(k_mutex_lock(&device->mutex, USB_TRANSPORT_TEST_MUTEX_TIMEOUT));
	result = usbh_req_desc(device, USB_DESC_STRING, index, language,
			       USB_TRANSPORT_TEST_STRING_DESCRIPTOR_SIZE, buffer);
	(void)k_mutex_unlock(&device->mutex);
	zassert_ok(result, "string %u not read (%d)", index, result);

	return buffer;
}

/**
 * @brief Read a string of the device in US English and convert it to ASCII.
 *
 * @param device Enumerated device.
 * @param index String index, not 0.
 * @param[out] text The string, ended by NUL.
 * @param size Size of text.
 */
static void usb_transport_test_read_string(struct usb_device *device, uint8_t index, char *text,
					   size_t size)
{
	struct net_buf *buffer;
	size_t characters;
	uint8_t length;

	zassert_not_equal(index, 0, "the device has no such string");

	buffer = usb_transport_test_request_string(device, index,
						   USB_TRANSPORT_TEST_LANGUAGE_US_ENGLISH);

	length = net_buf_pull_u8(buffer);
	zassert_equal(net_buf_pull_u8(buffer), USB_DESC_STRING);
	zassert_equal(length, buffer->len + 2U, "bLength does not match the received length");

	characters = buffer->len / 2U;
	zassert_true(characters < size, "string too long for the test");

	for (size_t position = 0; position < characters; position++) {
		const uint16_t character = net_buf_pull_le16(buffer);

		zassert_true((character >= 0x20U) && (character < 0x7fU),
			     "not a printable ASCII character: 0x%04x", character);
		text[position] = (char)character;
	}
	text[characters] = '\0';

	usbh_xfer_buf_free(device, buffer);
}

/**
 * @brief Record an endpoint in its interface and in the totals.
 *
 * @param configuration Configuration being parsed.
 * @param interface Interface of the endpoint, or NULL before the first interface.
 * @param endpoint Endpoint descriptor.
 */
static void
usb_transport_test_record_endpoint(struct usb_transport_test_configuration *configuration,
				   struct usb_transport_test_interface *interface,
				   const struct usb_ep_descriptor *endpoint)
{
	const bool in = (endpoint->bEndpointAddress & USB_EP_DIR_MASK) == USB_EP_DIR_IN;
	const uint8_t type = endpoint->bmAttributes & USB_EP_TRANSFER_TYPE_MASK;

	if (in) {
		configuration->in_endpoints++;
	} else {
		configuration->out_endpoints++;
	}

	if (interface == NULL) {
		return;
	}

	if (type == USB_EP_TYPE_INTERRUPT) {
		if (in) {
			interface->interrupt_in_endpoints++;
		}
	} else if (type == USB_EP_TYPE_BULK) {
		if (in) {
			interface->bulk_in_endpoints++;
		} else {
			interface->bulk_out_endpoints++;
		}
	} else {
		/* Neither interrupt nor bulk: counted in the totals only. */
	}
}

/**
 * @brief Parse the configuration descriptor that the host read during the enumeration.
 *
 * @param device Enumerated device.
 * @param[out] configuration What the descriptor holds.
 */
static void
usb_transport_test_parse_configuration(const struct usb_device *device,
				       struct usb_transport_test_configuration *configuration)
{
	const uint8_t *bytes = device->cfg_desc;
	struct usb_transport_test_interface *interface = NULL;
	size_t total_length;
	size_t offset;

	zassert_not_null(bytes, "the host holds no configuration descriptor");

	(void)memset(configuration, 0, sizeof(*configuration));
	(void)memcpy(&configuration->descriptor, bytes, sizeof(configuration->descriptor));
	total_length = configuration->descriptor.wTotalLength;

	for (offset = configuration->descriptor.bLength; offset < total_length;) {
		const struct usb_desc_header *header = (const void *)&bytes[offset];

		zassert_true(header->bLength >= sizeof(*header), "invalid descriptor length");

		switch (header->bDescriptorType) {
		case USB_DESC_INTERFACE_ASSOC:
			if (configuration->association_count == 0U) {
				(void)memcpy(&configuration->association, header,
					     sizeof(configuration->association));
			}
			configuration->association_count++;
			break;
		case USB_DESC_INTERFACE:
			interface = NULL;
			if (configuration->interface_count < USB_TRANSPORT_TEST_INTERFACES_MAX) {
				interface =
					&configuration->interfaces[configuration->interface_count];
				(void)memcpy(&interface->descriptor, header,
					     sizeof(interface->descriptor));
			}
			configuration->interface_count++;
			break;
		case USB_DESC_ENDPOINT:
			usb_transport_test_record_endpoint(configuration, interface,
							   (const void *)header);
			break;
		default:
			/* Class-specific descriptors: not checked. */
			break;
		}

		offset += header->bLength;
	}

	zassert_equal(offset, total_length, "the descriptors overrun wTotalLength");
}

/**
 * @brief Suite setup: provision the unit, enable the host, then start the USB transport.
 *
 * @return No fixture.
 */
static void *usb_transport_test_setup(void)
{
	uint8_t serial_number[PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_SIZE];
	int result;

	provisioning_data_emulated_erase(usb_transport_test_provisioning_data);
	if (CONFIG_USB_TRANSPORT_TEST_PRODUCT_SERIAL_NUMBER != 0) {
		sys_put_be32(CONFIG_USB_TRANSPORT_TEST_PRODUCT_SERIAL_NUMBER, serial_number);
		result = provisioning_data_emulated_write(
			usb_transport_test_provisioning_data,
			PROVISIONING_DATA_ITEM_PRODUCT_SERIAL_NUMBER, serial_number,
			sizeof(serial_number));
		__ASSERT(result == 0, "product serial number not written (%d)", result);
	}

	result = usbh_init(&usb_transport_test_host);
	__ASSERT(result == 0, "host not initialised (%d)", result);

	result = usbh_enable(&usb_transport_test_host);
	__ASSERT(result == 0, "host not enabled (%d)", result);

	result = module_runtime_prepare(MODULE_RUNTIME_GET(usb_transport));
	__ASSERT(result == 0, "module not prepared (%d)", result);

	result = module_runtime_start(MODULE_RUNTIME_GET(usb_transport), K_SECONDS(1));
	__ASSERT(result == 0, "module not started (%d)", result);

	return NULL;
}

ZTEST_SUITE(usb_transport_enumeration, NULL, usb_transport_test_setup, NULL, NULL, NULL);

ZTEST(usb_transport_enumeration, test_host_configures_the_device_at_full_speed)
{
	struct usb_device *device = usb_transport_test_wait_for_configuration();

	zassert_equal(device->speed, USB_SPEED_SPEED_FS);
	zassert_equal(device->actual_cfg, 1);
}

/** @verifies COM-03, MU-04 */
ZTEST(usb_transport_enumeration, test_device_descriptor_identifies_a_composite_device)
{
	const struct usb_device *device = usb_transport_test_wait_for_configuration();
	const struct usb_device_descriptor *descriptor = &device->dev_desc;

	zassert_equal(descriptor->bcdUSB, USB_SRN_2_0);
	zassert_equal(descriptor->bDeviceClass, USB_BCC_MISCELLANEOUS);
	zassert_equal(descriptor->bDeviceSubClass, 0x02);
	zassert_equal(descriptor->bDeviceProtocol, 0x01);
	zassert_equal(descriptor->bMaxPacketSize0, 64);
	zassert_equal(descriptor->idVendor, CONFIG_TESSERA_USB_TRANSPORT_VENDOR_ID);
	zassert_equal(descriptor->idProduct, CONFIG_TESSERA_USB_TRANSPORT_PRODUCT_ID);
	zassert_equal(descriptor->bcdDevice, version_device_release(version_firmware()));
	zassert_not_equal(descriptor->iManufacturer, 0);
	zassert_not_equal(descriptor->iProduct, 0);
	zassert_not_equal(descriptor->iSerialNumber, 0);
	zassert_equal(descriptor->bNumConfigurations, 1);
}

ZTEST(usb_transport_enumeration, test_configuration_is_bus_powered_at_100_milliamperes)
{
	const struct usb_device *device = usb_transport_test_wait_for_configuration();
	struct usb_transport_test_configuration configuration;

	usb_transport_test_parse_configuration(device, &configuration);

	zassert_equal(configuration.descriptor.bConfigurationValue, 1);
	zassert_equal(configuration.descriptor.bmAttributes, USB_SCD_RESERVED,
		      "not bus-powered without remote wakeup: 0x%02x",
		      configuration.descriptor.bmAttributes);
	zassert_equal(configuration.descriptor.bMaxPower, USB_TRANSPORT_TEST_MAX_POWER);
}

/** @verifies COM-04 */
ZTEST(usb_transport_enumeration, test_management_interface_is_a_cdc_acm_function)
{
	const struct usb_device *device = usb_transport_test_wait_for_configuration();
	struct usb_transport_test_configuration configuration;
	const struct usb_transport_test_interface *control;
	const struct usb_transport_test_interface *data;

	usb_transport_test_parse_configuration(device, &configuration);

	zassert_equal(configuration.descriptor.bNumInterfaces, 2);
	zassert_equal(configuration.interface_count, 2);

	/* One function of two interfaces, grouped by an interface association descriptor. */
	zassert_equal(configuration.association_count, 1);
	zassert_equal(configuration.association.bFirstInterface, 0);
	zassert_equal(configuration.association.bInterfaceCount, 2);
	zassert_equal(configuration.association.bFunctionClass, USB_BCC_CDC_CONTROL);
	zassert_equal(configuration.association.bFunctionSubClass, ACM_SUBCLASS);

	/* Communication interface: notifications on an interrupt IN endpoint. */
	control = &configuration.interfaces[0];
	zassert_equal(control->descriptor.bInterfaceClass, USB_BCC_CDC_CONTROL);
	zassert_equal(control->descriptor.bInterfaceSubClass, ACM_SUBCLASS);
	zassert_equal(control->interrupt_in_endpoints, 1);

	/* Data interface: a bulk IN and a bulk OUT endpoint. */
	data = &configuration.interfaces[1];
	zassert_equal(data->descriptor.bInterfaceClass, USB_BCC_CDC_DATA);
	zassert_equal(data->bulk_in_endpoints, 1);
	zassert_equal(data->bulk_out_endpoints, 1);

	zassert_equal(configuration.in_endpoints, 2);
	zassert_equal(configuration.out_endpoints, 1);
}

ZTEST(usb_transport_enumeration, test_management_interface_has_its_name)
{
	struct usb_device *device = usb_transport_test_wait_for_configuration();
	struct usb_transport_test_configuration configuration;
	char text[USB_TRANSPORT_TEST_STRING_SIZE];

	usb_transport_test_parse_configuration(device, &configuration);
	usb_transport_test_read_string(device, configuration.interfaces[0].descriptor.iInterface,
				       text, sizeof(text));

	zassert_str_equal(text, "Tessera Management");
}

ZTEST(usb_transport_enumeration, test_strings_are_in_us_english)
{
	struct usb_device *device = usb_transport_test_wait_for_configuration();
	struct net_buf *buffer;

	buffer = usb_transport_test_request_string(device, 0, 0);

	zassert_equal(buffer->len, 4, "not a single language");
	zassert_equal(net_buf_pull_u8(buffer), 4);
	zassert_equal(net_buf_pull_u8(buffer), USB_DESC_STRING);
	zassert_equal(net_buf_pull_le16(buffer), USB_TRANSPORT_TEST_LANGUAGE_US_ENGLISH);

	usbh_xfer_buf_free(device, buffer);
}

ZTEST(usb_transport_enumeration, test_manufacturer_and_product_strings_name_the_badge)
{
	struct usb_device *device = usb_transport_test_wait_for_configuration();
	char text[USB_TRANSPORT_TEST_STRING_SIZE];

	usb_transport_test_read_string(device, device->dev_desc.iManufacturer, text, sizeof(text));
	zassert_str_equal(text, CONFIG_TESSERA_USB_TRANSPORT_MANUFACTURER);

	usb_transport_test_read_string(device, device->dev_desc.iProduct, text, sizeof(text));
	zassert_str_equal(text, CONFIG_TESSERA_USB_TRANSPORT_PRODUCT);
}

ZTEST(usb_transport_enumeration, test_serial_number_identifies_the_unit)
{
	struct usb_device *device = usb_transport_test_wait_for_configuration();
	char expected[USB_TRANSPORT_TEST_STRING_SIZE];
	char text[USB_TRANSPORT_TEST_STRING_SIZE];

	if (CONFIG_USB_TRANSPORT_TEST_PRODUCT_SERIAL_NUMBER != 0) {
		/* The product serial number, as 8 decimal digits with leading zeros. */
		(void)snprintk(expected, sizeof(expected), "%08u",
			       (unsigned int)CONFIG_USB_TRANSPORT_TEST_PRODUCT_SERIAL_NUMBER);
	} else {
		/* The device ID, in hexadecimal. */
		(void)snprintk(expected, sizeof(expected), "%s",
			       USB_TRANSPORT_TEST_DEVICE_ID_SERIAL_NUMBER);
	}

	usb_transport_test_read_string(device, device->dev_desc.iSerialNumber, text, sizeof(text));

	zassert_str_equal(text, expected);
}
