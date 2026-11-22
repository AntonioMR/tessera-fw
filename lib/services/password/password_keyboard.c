/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service: the USB HID boot keyboard.
 *
 * See password_keyboard.h.
 *
 * The keyboard is the HID class instance with the node label password_keyboard, a boot keyboard
 * (protocol code keyboard) with one interrupt IN endpoint. The host polls the endpoint for input
 * reports, and sets the LEDs with the Set_Report request on the control endpoint: there is no
 * interrupt OUT endpoint. The report descriptor is the boot keyboard of the HID specification, so
 * the reports are the same in the boot protocol, used by the BIOS and UEFI firmware, and in the
 * report protocol, used by the operating systems. Set_Idle and Get_Idle are answered by the HID
 * class: the keyboard sends a report only when a key changes.
 *
 * Reference: Device Class Definition for HID 1.11, sections 7.2 (class requests) and appendix B.1
 * (boot keyboard).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>
#include <zephyr/usb/class/hid.h>
#include <zephyr/usb/class/usbd_hid.h>

#include "password_keyboard.h"
#include "password_typing.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(password, CONFIG_TESSERA_PASSWORD_LOG_LEVEL);

/** Size of the output report of the boot keyboard: one byte of LED bits. */
#define PASSWORD_KEYBOARD_OUTPUT_REPORT_SIZE 1U

/** The HID class instance of the keyboard. */
static const struct device *const password_keyboard_device =
	DEVICE_DT_GET(DT_NODELABEL(password_keyboard));

/** Report descriptor: the boot keyboard of the HID specification, with its LED output report. */
static const uint8_t password_keyboard_report_descriptor[] = HID_KEYBOARD_REPORT_DESC();

/** Callbacks of the module. */
static const struct password_keyboard_callbacks *password_keyboard_callbacks;

/** LEDs last set by the host, returned by Get_Report of the output report. */
static uint8_t password_keyboard_leds;

/**
 * @brief The interface became part of an active configuration, or left it.
 *
 * @param dev Keyboard.
 * @param ready The host configured the interface.
 */
static void password_keyboard_on_iface_ready(const struct device *dev, const bool ready)
{
	ARG_UNUSED(dev);

	password_keyboard_callbacks->ready(ready);
}

/**
 * @brief Answer Get_Report: the input report holds no pressed key, the output report the LEDs.
 *
 * The host asks for a report this way at start-up; the keys of a password are only sent on the
 * interrupt IN endpoint.
 *
 * @param dev Keyboard.
 * @param type Report type: input, output or feature.
 * @param id Report ID, 0: the descriptor has none.
 * @param length Length that the host reads.
 * @param[out] buffer Report.
 *
 * @return Length of the report written, or -ENOTSUP for a feature report or a report ID.
 */
static int password_keyboard_on_get_report(const struct device *dev, const uint8_t type,
					   const uint8_t id, const uint16_t length,
					   uint8_t *const buffer)
{
	ARG_UNUSED(dev);

	if (id != 0U) {
		return -ENOTSUP;
	}

	switch (type) {
	case HID_REPORT_TYPE_INPUT: {
		size_t size = MIN((size_t)length, (size_t)PASSWORD_TYPING_REPORT_SIZE);

		memset(buffer, 0, size);
		return (int)size;
	}
	case HID_REPORT_TYPE_OUTPUT:
		if (length < PASSWORD_KEYBOARD_OUTPUT_REPORT_SIZE) {
			return -ENOTSUP;
		}
		buffer[0] = password_keyboard_leds;
		return PASSWORD_KEYBOARD_OUTPUT_REPORT_SIZE;
	default:
		return -ENOTSUP;
	}
}

/**
 * @brief Answer Set_Report: the host sets the LEDs with the output report.
 *
 * @param dev Keyboard.
 * @param type Report type: only the output report is accepted.
 * @param id Report ID, 0: the descriptor has none.
 * @param length Length of the report.
 * @param buffer Report.
 *
 * @retval 0        The LEDs are recorded.
 * @retval -ENOTSUP Another report type, a report ID, or an empty report.
 */
static int password_keyboard_on_set_report(const struct device *dev, const uint8_t type,
					   const uint8_t id, const uint16_t length,
					   const uint8_t *const buffer)
{
	ARG_UNUSED(dev);

	if ((type != HID_REPORT_TYPE_OUTPUT) || (id != 0U) ||
	    (length < PASSWORD_KEYBOARD_OUTPUT_REPORT_SIZE)) {
		return -ENOTSUP;
	}

	password_keyboard_leds = buffer[0];
	password_keyboard_callbacks->leds(buffer[0]);
	return 0;
}

/**
 * @brief The host switched between the boot and the report protocol.
 *
 * The reports are the same in both protocols: nothing changes. The HID class requires this
 * callback of a boot interface.
 *
 * @param dev Keyboard.
 * @param protocol HID_PROTOCOL_BOOT or HID_PROTOCOL_REPORT.
 */
static void password_keyboard_on_set_protocol(const struct device *dev, const uint8_t protocol)
{
	ARG_UNUSED(dev);

	LOG_DBG("Keyboard protocol: %s", (protocol == HID_PROTOCOL_BOOT) ? "boot" : "report");
}

/**
 * @brief An input report left the device, or its transfer was cancelled.
 *
 * @param dev Keyboard.
 * @param report Report that was sent.
 */
static void password_keyboard_on_input_report_done(const struct device *dev,
						   const uint8_t *const report)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(report);

	password_keyboard_callbacks->report_done();
}

/** Callbacks of the HID class. Set_Idle, Get_Idle and output reports on an OUT pipe: none. */
static const struct hid_device_ops password_keyboard_operations = {
	.iface_ready = password_keyboard_on_iface_ready,
	.get_report = password_keyboard_on_get_report,
	.set_report = password_keyboard_on_set_report,
	.set_protocol = password_keyboard_on_set_protocol,
	.input_report_done = password_keyboard_on_input_report_done,
};

/**
 * @brief Register the keyboard with the USB device stack.
 *
 * Called by the init function of the module, before the USB transport initialises the USB device.
 *
 * @param callbacks Callbacks, kept by the keyboard.
 *
 * @retval 0       Success.
 * @retval -ENODEV The keyboard device is not ready.
 * @retval <0      Other error of the USB device stack.
 */
int password_keyboard_register(const struct password_keyboard_callbacks *callbacks)
{
	if (!device_is_ready(password_keyboard_device)) {
		return -ENODEV;
	}

	password_keyboard_callbacks = callbacks;

	return hid_device_register(password_keyboard_device, password_keyboard_report_descriptor,
				   sizeof(password_keyboard_report_descriptor),
				   &password_keyboard_operations);
}

/**
 * @brief Send an input report of a boot keyboard.
 *
 * The keyboard keeps a reference to the report: it must stay valid and unchanged until the
 * report_done callback.
 *
 * @param report Report, PASSWORD_TYPING_REPORT_SIZE bytes, aligned on a pointer.
 *
 * @retval 0       The report is queued: report_done follows.
 * @retval -EACCES The interface is not configured.
 * @retval <0      Other error: the report is not queued and report_done does not follow.
 */
int password_keyboard_send(const uint8_t *report)
{
	return hid_device_submit_report(password_keyboard_device, PASSWORD_TYPING_REPORT_SIZE,
					report);
}
