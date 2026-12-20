/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: the USB device of the badge as the host sees it.
 *
 * See usb_transport_device.h.
 *
 * - Device descriptor: USB 2.0, full speed, the vendor and product IDs of the Kconfig options,
 *   the device release from the version of the firmware (version_device_release()), and the
 *   class triple of a composite device whose functions are grouped by interface association
 *   descriptors.
 * - Strings: US English only, manufacturer, product and serial number.
 * - Serial number: the product serial number of the provisioning data, as 8 decimal digits. A
 *   unit without one (a development unit, or a unit before production) uses its device ID,
 *   read from HWINFO by the device stack: the FICR device ID on the nRF52840, 16 hexadecimal
 *   digits. The two forms have different lengths, so they never collide.
 * - One full-speed configuration, bus-powered, without remote wakeup, at most 100 mA: the
 *   charger draws from VBUS before the host configures the device, so the device never asks
 *   for more than the current allowed before configuration.
 * - Interfaces: every class instance of the image, in the devicetree under zephyr_udc0.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/usb/usb_ch9.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/version.h>

/* Also the API of the USB device stack, <zephyr/usb/usbd.h>. */
#include "usb_transport_device.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

/** Largest current drawn from VBUS, in milliamperes. */
#define USB_TRANSPORT_DEVICE_MAX_POWER_MILLIAMPERES 100U

/** Unit of bMaxPower in the configuration descriptor, in milliamperes. */
#define USB_TRANSPORT_DEVICE_MAX_POWER_UNIT_MILLIAMPERES 2U

/** Configuration attributes: bus-powered, without remote wakeup. */
#define USB_TRANSPORT_DEVICE_CONFIGURATION_ATTRIBUTES 0U

/** Value of the only configuration, which the host selects with SET_CONFIGURATION. */
#define USB_TRANSPORT_DEVICE_CONFIGURATION_VALUE 1U

/** Device subclass of a composite device with interface association descriptors: Common Class. */
#define USB_TRANSPORT_DEVICE_SUBCLASS 0x02U

/** Device protocol of a composite device with interface association descriptors: IAD. */
#define USB_TRANSPORT_DEVICE_PROTOCOL 0x01U

/** Radix of the digits of the product serial number. */
#define USB_TRANSPORT_DEVICE_DECIMAL_RADIX 10U

/** Provisioning data of the unit, or NULL on a board without provisioning data. */
#define USB_TRANSPORT_DEVICE_PROVISIONING_DATA                                                     \
	COND_CODE_1(DT_HAS_CHOSEN(tessera_provisioning_data),                                      \
		    (DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data))), (NULL))

/** Provisioning data of the unit, which holds the product serial number. */
static const struct device *const usb_transport_device_provisioning_data =
	USB_TRANSPORT_DEVICE_PROVISIONING_DATA;

/** Device context of the USB device stack, on the USB device controller of the board. */
USBD_DEVICE_DEFINE(usb_transport_device_context, DEVICE_DT_GET(DT_NODELABEL(zephyr_udc0)),
		   CONFIG_TESSERA_USB_TRANSPORT_VENDOR_ID, CONFIG_TESSERA_USB_TRANSPORT_PRODUCT_ID);

/** String descriptor 0: the languages of the strings, US English only. */
USBD_DESC_LANG_DEFINE(usb_transport_device_language);

/** String descriptor of the manufacturer. */
USBD_DESC_MANUFACTURER_DEFINE(usb_transport_device_manufacturer,
			      CONFIG_TESSERA_USB_TRANSPORT_MANUFACTURER);

/** String descriptor of the product. */
USBD_DESC_PRODUCT_DEFINE(usb_transport_device_product, CONFIG_TESSERA_USB_TRANSPORT_PRODUCT);

/**
 * Serial number of a unit without a product serial number: the device stack reads the device ID
 * from HWINFO on each request and sends it in hexadecimal.
 */
USBD_DESC_SERIAL_NUMBER_DEFINE(usb_transport_device_identifier_serial_number);

/** Serial number of a unit with a product serial number: its digits, ASCII, ended by NUL. */
static uint8_t usb_transport_device_product_serial_number
	[USB_TRANSPORT_DEVICE_PRODUCT_SERIAL_NUMBER_LENGTH + 1U];

/** String descriptor of the product serial number. The device stack converts it to UTF-16LE. */
static struct usbd_desc_node usb_transport_device_product_serial_number_descriptor = {
	.str.utype = USBD_DUT_STRING_SERIAL_NUMBER,
	.str.ascii7 = true,
	.str.use_hwinfo = false,
	.ptr = usb_transport_device_product_serial_number,
	.bLength = USB_STRING_DESCRIPTOR_LENGTH(usb_transport_device_product_serial_number),
	.bDescriptorType = USB_DESC_STRING,
};

/** The only configuration of the device, at full speed. */
USBD_CONFIGURATION_DEFINE(usb_transport_device_configuration,
			  USB_TRANSPORT_DEVICE_CONFIGURATION_ATTRIBUTES,
			  USB_TRANSPORT_DEVICE_MAX_POWER_MILLIAMPERES /
				  USB_TRANSPORT_DEVICE_MAX_POWER_UNIT_MILLIAMPERES,
			  NULL);

/**
 * @brief Read the product serial number from the provisioning data.
 *
 * @param[out] serial_number Product serial number.
 *
 * @retval 0       Success.
 * @retval -ENODEV The board has no provisioning data, or its device is not ready.
 * @retval -ENOENT Production has not written a product serial number.
 * @retval -ERANGE The value is 0 or has more than 8 decimal digits.
 * @retval <0      Other error from the provisioning data.
 */
static int usb_transport_device_read_product_serial_number(uint32_t *serial_number)
{
	uint8_t value[PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_SIZE];
	uint32_t number;
	int result;

	if ((usb_transport_device_provisioning_data == NULL) ||
	    !device_is_ready(usb_transport_device_provisioning_data)) {
		return -ENODEV;
	}

	result = provisioning_data_read(usb_transport_device_provisioning_data,
					PROVISIONING_DATA_ITEM_PRODUCT_SERIAL_NUMBER, value,
					sizeof(value));
	if (result != 0) {
		return result;
	}

	number = sys_get_be32(value);
	if ((number == 0U) || (number > PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_MAX)) {
		return -ERANGE;
	}

	*serial_number = number;

	return 0;
}

/**
 * @brief Write a product serial number as 8 decimal digits, with leading zeros.
 *
 * @param serial_number Product serial number, at most PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_MAX.
 */
static void usb_transport_device_format_product_serial_number(uint32_t serial_number)
{
	uint32_t remaining = serial_number;

	for (size_t index = USB_TRANSPORT_DEVICE_PRODUCT_SERIAL_NUMBER_LENGTH; index > 0U;
	     index--) {
		usb_transport_device_product_serial_number[index - 1U] =
			(uint8_t)((uint32_t)'0' + (remaining % USB_TRANSPORT_DEVICE_DECIMAL_RADIX));
		remaining /= USB_TRANSPORT_DEVICE_DECIMAL_RADIX;
	}

	usb_transport_device_product_serial_number
		[USB_TRANSPORT_DEVICE_PRODUCT_SERIAL_NUMBER_LENGTH] = (uint8_t)'\0';
}

/**
 * @brief Choose the serial number string: the product serial number, or else the device ID.
 *
 * @return Descriptor node of the serial number string.
 */
static struct usbd_desc_node *usb_transport_device_select_serial_number(void)
{
	struct usbd_desc_node *descriptor = &usb_transport_device_identifier_serial_number;
	uint32_t serial_number = 0U;
	int result;

	result = usb_transport_device_read_product_serial_number(&serial_number);

	switch (result) {
	case 0:
		usb_transport_device_format_product_serial_number(serial_number);
		descriptor = &usb_transport_device_product_serial_number_descriptor;
		LOG_INF("USB serial number: product serial number %s",
			(const char *)usb_transport_device_product_serial_number);
		break;
	case -ENODEV:
	case -ENOENT:
		LOG_INF("No product serial number: USB serial number from the device ID");
		break;
	default:
		LOG_ERR("Invalid product serial number (%d): USB serial number from the device ID",
			result);
		break;
	}

	return descriptor;
}

/**
 * @brief Set up the USB device and initialise the USB device controller.
 *
 * Adds the string descriptors (language, manufacturer, product, serial number), the full-speed
 * configuration and every class instance of the image, registers the message callback, and
 * initialises the device. The device stays off the bus until usb_transport_device_enable().
 *
 * @param callback Receives the messages of the USB device stack. Runs on the system work queue.
 *
 * @retval 0  Success.
 * @retval <0 Error from the USB device stack.
 *
 * @internal
 * The order matters: the strings and the configuration are added before the class instances, and
 * the message callback is registered before the controller is initialised, which may report VBUS
 * at once.
 * @endinternal
 */
int usb_transport_device_init(usbd_msg_cb_t callback)
{
	struct usbd_context *const context = &usb_transport_device_context;
	int result;

	result = usbd_add_descriptor(context, &usb_transport_device_language);
	if (result == 0) {
		result = usbd_add_descriptor(context, &usb_transport_device_manufacturer);
	}
	if (result == 0) {
		result = usbd_add_descriptor(context, &usb_transport_device_product);
	}
	if (result == 0) {
		result = usbd_add_descriptor(context, usb_transport_device_select_serial_number());
	}
	if (result == 0) {
		result = usbd_add_configuration(context, USBD_SPEED_FS,
						&usb_transport_device_configuration);
	}
	if (result == 0) {
		result = usbd_register_all_classes(context, USBD_SPEED_FS,
						   USB_TRANSPORT_DEVICE_CONFIGURATION_VALUE, NULL);
	}
	if (result == 0) {
		result = usbd_device_set_code_triple(context, USBD_SPEED_FS, USB_BCC_MISCELLANEOUS,
						     USB_TRANSPORT_DEVICE_SUBCLASS,
						     USB_TRANSPORT_DEVICE_PROTOCOL);
	}
	if (result == 0) {
		result = usbd_device_set_bcd_device(context,
						    version_device_release(version_firmware()));
	}
	if (result == 0) {
		result = usbd_msg_register_cb(context, callback);
	}
	if (result == 0) {
		result = usbd_init(context);
	}

	return result;
}

/**
 * @brief Put the device on the bus: the host sees it and enumerates it.
 *
 * @retval 0         Success.
 * @retval -EALREADY The device is already on the bus.
 * @retval <0        Error from usbd_enable().
 */
int usb_transport_device_enable(void)
{
	return usbd_enable(&usb_transport_device_context);
}

/**
 * @brief Take the device off the bus.
 *
 * @retval 0         Success.
 * @retval -EALREADY The device is already off the bus.
 * @retval <0        Error from usbd_disable().
 */
int usb_transport_device_disable(void)
{
	return usbd_disable(&usb_transport_device_context);
}

/**
 * @brief Tell whether the USB device controller detects the USB power (VBUS).
 *
 * @retval true  The controller reports VBUS: the device goes on the bus when VBUS is ready.
 * @retval false No VBUS detection: the device goes on the bus at start-up.
 */
bool usb_transport_device_can_detect_vbus(void)
{
	return usbd_can_detect_vbus(&usb_transport_device_context);
}
