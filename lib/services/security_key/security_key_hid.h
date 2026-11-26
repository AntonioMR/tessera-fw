/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the FIDO HID interface that the service answers on.
 *
 * The module calls these functions and receives the callbacks below. The image implements them
 * with the HID class instance of the devicetree (security_key_hid.c); the integration tests of the
 * service implement them with a fake interface.
 */

#ifndef TESSERA_SECURITY_KEY_HID_H_
#define TESSERA_SECURITY_KEY_HID_H_

#include <stdbool.h>
#include <stdint.h>

/**
 * Callbacks of the interface. They may run in the context of the USB device stack: they copy what
 * they receive and queue work, nothing more.
 */
struct security_key_hid_callbacks {
	/**
	 * The host configured the interface (true), or the interface is no longer part of an
	 * active configuration (false): reset, detach or a new configuration.
	 */
	void (*ready)(bool ready);
	/**
	 * The host sent an output report: a CTAPHID packet. The report is valid during the call
	 * only.
	 *
	 * @param report Report.
	 * @param length Length of the report, SECURITY_KEY_CTAPHID_REPORT_SIZE from a host that
	 *               follows the report descriptor.
	 */
	void (*report_received)(const uint8_t *report, uint16_t length);
	/**
	 * A report given to security_key_hid_send() left the device, or its transfer was
	 * cancelled. Called once for each report that security_key_hid_send() accepted.
	 */
	void (*report_done)(void);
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
int security_key_hid_register(const struct security_key_hid_callbacks *callbacks);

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
int security_key_hid_send(const uint8_t *report);

#endif /* TESSERA_SECURITY_KEY_HID_H_ */
