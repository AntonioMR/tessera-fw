/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: the FIDO HID interface.
 *
 * See security_key_hid.h.
 *
 * The interface is the HID class instance with the node label security_key_hid, with one
 * interrupt IN and one interrupt OUT endpoint. Its report descriptor is the one of CTAP 2.1
 * (section 11.2.8.1): the FIDO Alliance usage page 0xF1D0, usage CTAPHID, and one 64-byte input
 * report and one 64-byte output report, without report IDs. The host finds a FIDO authenticator
 * by this usage page, whatever the vendor and product IDs. Every CTAPHID packet travels on the
 * interrupt endpoints: Get_Report and Set_Report are refused.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/sys/util.h>
#include <zephyr/usb/class/usbd_hid.h>

#include "security_key_ctaphid.h"
#include "security_key_hid.h"

/** The HID class instance of the security key. */
static const struct device *const security_key_hid_device =
	DEVICE_DT_GET(DT_NODELABEL(security_key_hid));

/**
 * Report descriptor of CTAP 2.1, section 11.2.8.1. The 64 of the report counts is
 * SECURITY_KEY_CTAPHID_REPORT_SIZE.
 */
static const uint8_t security_key_hid_report_descriptor[] = {
	0x06, 0xD0, 0xF1, /* Usage Page (FIDO Alliance) */
	0x09, 0x01,       /* Usage (CTAPHID) */
	0xA1, 0x01,       /* Collection (Application) */
	0x09, 0x20,       /*   Usage (Input Report Data) */
	0x15, 0x00,       /*   Logical Minimum (0) */
	0x26, 0xFF, 0x00, /*   Logical Maximum (255) */
	0x75, 0x08,       /*   Report Size (8 bits) */
	0x95, 0x40,       /*   Report Count (64) */
	0x81, 0x02,       /*   Input (Data, Variable, Absolute) */
	0x09, 0x21,       /*   Usage (Output Report Data) */
	0x15, 0x00,       /*   Logical Minimum (0) */
	0x26, 0xFF, 0x00, /*   Logical Maximum (255) */
	0x75, 0x08,       /*   Report Size (8 bits) */
	0x95, 0x40,       /*   Report Count (64) */
	0x91, 0x02,       /*   Output (Data, Variable, Absolute) */
	0xC0,             /* End Collection */
};

BUILD_ASSERT(SECURITY_KEY_CTAPHID_REPORT_SIZE == 0x40U, "Report count of the descriptor");

/** Callbacks of the module. */
static const struct security_key_hid_callbacks *security_key_hid_callbacks;

/**
 * @brief The interface became part of an active configuration, or left it.
 *
 * @param dev HID device.
 * @param ready The host configured the interface.
 */
static void security_key_hid_on_iface_ready(const struct device *dev, const bool ready)
{
	ARG_UNUSED(dev);

	security_key_hid_callbacks->ready(ready);
}

/**
 * @brief Refuse Get_Report: the packets travel on the interrupt IN endpoint only.
 *
 * The HID class requires the callback.
 *
 * @param dev HID device.
 * @param type Report type.
 * @param id Report ID.
 * @param length Length that the host reads.
 * @param[out] buffer Report.
 *
 * @return -ENOTSUP.
 */
static int security_key_hid_on_get_report(const struct device *dev, const uint8_t type,
					  const uint8_t id, const uint16_t length,
					  uint8_t *const buffer)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(type);
	ARG_UNUSED(id);
	ARG_UNUSED(length);
	ARG_UNUSED(buffer);

	return -ENOTSUP;
}

/**
 * @brief Refuse Set_Report: the packets travel on the interrupt OUT endpoint only.
 *
 * The HID class requires the callback of an interface with an OUT endpoint.
 *
 * @param dev HID device.
 * @param type Report type.
 * @param id Report ID.
 * @param length Length of the report.
 * @param buffer Report.
 *
 * @return -ENOTSUP.
 */
static int security_key_hid_on_set_report(const struct device *dev, const uint8_t type,
					  const uint8_t id, const uint16_t length,
					  const uint8_t *const buffer)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(type);
	ARG_UNUSED(id);
	ARG_UNUSED(length);
	ARG_UNUSED(buffer);

	return -ENOTSUP;
}

/**
 * @brief An output report arrived on the interrupt OUT endpoint.
 *
 * @param dev HID device.
 * @param length Length of the report.
 * @param buffer Report, valid during the call only.
 */
static void security_key_hid_on_output_report(const struct device *dev, const uint16_t length,
					      const uint8_t *const buffer)
{
	ARG_UNUSED(dev);

	security_key_hid_callbacks->report_received(buffer, length);
}

/**
 * @brief An input report left the device, or its transfer was cancelled.
 *
 * @param dev HID device.
 * @param report Report that was sent.
 */
static void security_key_hid_on_input_report_done(const struct device *dev,
						  const uint8_t *const report)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(report);

	security_key_hid_callbacks->report_done();
}

/** Callbacks of the HID class. */
static const struct hid_device_ops security_key_hid_operations = {
	.iface_ready = security_key_hid_on_iface_ready,
	.get_report = security_key_hid_on_get_report,
	.set_report = security_key_hid_on_set_report,
	.output_report = security_key_hid_on_output_report,
	.input_report_done = security_key_hid_on_input_report_done,
};

/**
 * @brief Register the interface with the USB device stack.
 *
 * Called by the init function of the module, before the USB transport initialises the USB device.
 *
 * @param callbacks Callbacks, kept by the interface.
 *
 * @retval 0       Success.
 * @retval -ENODEV The HID device is not ready.
 * @retval <0      Other error of the USB device stack.
 */
int security_key_hid_register(const struct security_key_hid_callbacks *callbacks)
{
	if (!device_is_ready(security_key_hid_device)) {
		return -ENODEV;
	}

	security_key_hid_callbacks = callbacks;

	return hid_device_register(security_key_hid_device, security_key_hid_report_descriptor,
				   sizeof(security_key_hid_report_descriptor),
				   &security_key_hid_operations);
}

/**
 * @brief Send an input report: a CTAPHID packet.
 *
 * The interface keeps a reference to the report: it must stay valid and unchanged until the
 * report_done callback.
 *
 * @param report Report, SECURITY_KEY_CTAPHID_REPORT_SIZE bytes, aligned on a pointer.
 *
 * @retval 0       The report is queued: report_done follows.
 * @retval -EACCES The interface is not configured.
 * @retval <0      Other error: the report is not queued and report_done does not follow.
 */
int security_key_hid_send(const uint8_t *report)
{
	return hid_device_submit_report(security_key_hid_device, SECURITY_KEY_CTAPHID_REPORT_SIZE,
					report);
}
