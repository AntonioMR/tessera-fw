/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake keyboard of the integration tests of the password keyboard service.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "fake_password_keyboard.h"
#include "password_keyboard.h"
#include "password_typing.h"

/* Callbacks of the module. */
static const struct password_keyboard_callbacks *fake_password_keyboard_callbacks;

/* The host configured the interface. */
static bool fake_password_keyboard_ready;

/* Reports are held until fake_password_keyboard_send_held(). */
static bool fake_password_keyboard_holding;

/* Error returned by password_keyboard_send(), or 0. */
static int fake_password_keyboard_send_result;

/* Reports accepted and held. */
static size_t fake_password_keyboard_held_count;

/* Reports accepted since the last reset. */
static uint8_t fake_password_keyboard_reports[FAKE_PASSWORD_KEYBOARD_REPORTS_MAX]
					     [PASSWORD_TYPING_REPORT_SIZE];
static size_t fake_password_keyboard_count;

int password_keyboard_register(const struct password_keyboard_callbacks *callbacks)
{
	fake_password_keyboard_callbacks = callbacks;
	return 0;
}

int password_keyboard_send(const uint8_t *report)
{
	if (!fake_password_keyboard_ready) {
		return -EACCES;
	}
	if (fake_password_keyboard_send_result != 0) {
		return fake_password_keyboard_send_result;
	}

	zassert_true(fake_password_keyboard_count < FAKE_PASSWORD_KEYBOARD_REPORTS_MAX);
	memcpy(fake_password_keyboard_reports[fake_password_keyboard_count], report,
	       PASSWORD_TYPING_REPORT_SIZE);
	fake_password_keyboard_count++;

	if (fake_password_keyboard_holding) {
		fake_password_keyboard_held_count++;
	} else {
		fake_password_keyboard_callbacks->report_done();
	}

	return 0;
}

void fake_password_keyboard_reset(void)
{
	fake_password_keyboard_holding = false;
	fake_password_keyboard_send_result = 0;
	(void)fake_password_keyboard_send_held();
	fake_password_keyboard_count = 0U;
}

void fake_password_keyboard_set_ready(bool ready)
{
	fake_password_keyboard_ready = ready;
	fake_password_keyboard_callbacks->ready(ready);
}

void fake_password_keyboard_set_leds(uint8_t leds)
{
	fake_password_keyboard_callbacks->leds(leds);
}

void fake_password_keyboard_hold(bool hold)
{
	fake_password_keyboard_holding = hold;
}

void fake_password_keyboard_fail_sends(int result)
{
	fake_password_keyboard_send_result = result;
}

size_t fake_password_keyboard_send_held(void)
{
	size_t count = fake_password_keyboard_held_count;

	fake_password_keyboard_held_count = 0U;
	for (size_t index = 0U; index < count; index++) {
		fake_password_keyboard_callbacks->report_done();
	}

	return count;
}

size_t fake_password_keyboard_report_count(void)
{
	return fake_password_keyboard_count;
}

const uint8_t *fake_password_keyboard_report(size_t index)
{
	zassert_true(index < fake_password_keyboard_count);
	return fake_password_keyboard_reports[index];
}
