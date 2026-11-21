/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport, module-internal: the USB device of the badge as the host sees it.
 *
 * It owns the device context of the USB device stack, the descriptors and the serial number.
 *
 * The files of the module include the API of the USB device stack through this header only, so
 * that its warning suppression (deviation D-5) stays in one place.
 */

#ifndef TESSERA_USB_TRANSPORT_DEVICE_H_
#define TESSERA_USB_TRANSPORT_DEVICE_H_

#include <stdbool.h>

/*
 * D-5: usbd_msg_type_string() in <zephyr/usb/usbd_msg.h> compares an enumeration with 0, which
 * the Arm compiler reports as always true (-Wtype-limits).
 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wtype-limits"
#include <zephyr/usb/usbd.h>
#pragma GCC diagnostic pop

/** Length of the serial number string of a unit with a product serial number: 8 digits. */
#define USB_TRANSPORT_DEVICE_PRODUCT_SERIAL_NUMBER_LENGTH 8U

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
 */
int usb_transport_device_init(usbd_msg_cb_t callback);

/**
 * @brief Put the device on the bus: the host sees it and enumerates it.
 *
 * @retval 0         Success.
 * @retval -EALREADY The device is already on the bus.
 * @retval <0        Error from usbd_enable().
 */
int usb_transport_device_enable(void);

/**
 * @brief Take the device off the bus.
 *
 * @retval 0         Success.
 * @retval -EALREADY The device is already off the bus.
 * @retval <0        Error from usbd_disable().
 */
int usb_transport_device_disable(void);

/**
 * @brief Tell whether the USB device controller detects the USB power (VBUS).
 *
 * @retval true  The controller reports VBUS: the device goes on the bus when VBUS is ready.
 * @retval false No VBUS detection: the device goes on the bus at start-up.
 */
bool usb_transport_device_can_detect_vbus(void);

#endif /* TESSERA_USB_TRANSPORT_DEVICE_H_ */
