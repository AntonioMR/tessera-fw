/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake keyboard of the integration tests of the password keyboard service: it implements
 * password_keyboard.h, records the reports, and lets the tests act as the host.
 */

#ifndef FAKE_PASSWORD_KEYBOARD_H_
#define FAKE_PASSWORD_KEYBOARD_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "password_typing.h"

/** Most reports recorded. */
#define FAKE_PASSWORD_KEYBOARD_REPORTS_MAX 320U

/**
 * @brief Forget the recorded reports and the held ones, send each report at once again, and
 * accept the reports again.
 */
void fake_password_keyboard_reset(void);

/**
 * @brief Act as the host configuring the keyboard interface, or releasing it.
 *
 * @param ready The interface is configured.
 */
void fake_password_keyboard_set_ready(bool ready);

/**
 * @brief Act as the host setting the keyboard LEDs.
 *
 * @param leds HID_KBD_LED_* bits.
 */
void fake_password_keyboard_set_leds(uint8_t leds);

/**
 * @brief Hold the reports instead of sending each one at once, as a host that does not poll.
 *
 * @param hold Hold the next reports.
 */
void fake_password_keyboard_hold(bool hold);

/**
 * @brief Make password_keyboard_send() fail, as a USB stack that cannot queue the report.
 *
 * @param result Error returned by the next sends, or 0 to accept them again.
 */
void fake_password_keyboard_fail_sends(int result);

/**
 * @brief Send the held reports: one report_done callback each.
 *
 * @return Number of reports sent.
 */
size_t fake_password_keyboard_send_held(void);

/**
 * @brief Number of reports recorded since the last reset.
 *
 * @return Reports accepted by password_keyboard_send().
 */
size_t fake_password_keyboard_report_count(void);

/**
 * @brief A recorded report.
 *
 * @param index Index of the report, from 0.
 *
 * @return The report, PASSWORD_TYPING_REPORT_SIZE bytes.
 */
const uint8_t *fake_password_keyboard_report(size_t index);

#endif /* FAKE_PASSWORD_KEYBOARD_H_ */
