/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake FIDO HID interface of the integration tests of the security key service: it plays the
 * host side of the interrupt endpoints.
 */

#ifndef FAKE_SECURITY_KEY_HID_H_
#define FAKE_SECURITY_KEY_HID_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>

/**
 * @brief Configure or unconfigure the interface, as the host does.
 *
 * @param ready The host configured the interface.
 */
void fake_security_key_hid_set_ready(bool ready);

/**
 * @brief Send an output report to the module, as the host does.
 *
 * @param report Report, SECURITY_KEY_CTAPHID_REPORT_SIZE bytes.
 */
void fake_security_key_hid_host_send(const uint8_t *report);

/**
 * @brief Take the next input report that the module sent.
 *
 * @param[out] report Report, SECURITY_KEY_CTAPHID_REPORT_SIZE bytes.
 * @param timeout Longest wait.
 *
 * @retval 0       A report.
 * @retval -EAGAIN None within the timeout.
 */
int fake_security_key_hid_host_take(uint8_t *report, k_timeout_t timeout);

/**
 * @brief Hold the input reports: report_done is not called until they are released, as on a
 * suspended bus.
 *
 * @param hold Hold the reports.
 */
void fake_security_key_hid_hold(bool hold);

/**
 * @brief Call report_done for every report held.
 *
 * @return Number of reports released.
 */
size_t fake_security_key_hid_release_held(void);

/**
 * @brief Drop the reports not taken and release the held ones.
 */
void fake_security_key_hid_reset(void);

#endif /* FAKE_SECURITY_KEY_HID_H_ */
