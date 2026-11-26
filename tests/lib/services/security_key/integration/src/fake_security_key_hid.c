/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake FIDO HID interface of the integration tests of the security key service.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "fake_security_key_hid.h"
#include "security_key_ctaphid.h"
#include "security_key_hid.h"

/* Input reports sent by the module and not taken by the test yet. */
K_MSGQ_DEFINE(fake_security_key_hid_sent, SECURITY_KEY_CTAPHID_REPORT_SIZE, 160, sizeof(uint32_t));

/* Callbacks of the module. */
static const struct security_key_hid_callbacks *fake_security_key_hid_callbacks;

/* The host configured the interface. */
static bool fake_security_key_hid_ready;

/* Reports are held until fake_security_key_hid_release_held(). */
static bool fake_security_key_hid_holding;

/* Reports accepted and held. */
static size_t fake_security_key_hid_held_count;

int security_key_hid_register(const struct security_key_hid_callbacks *callbacks)
{
	fake_security_key_hid_callbacks = callbacks;
	return 0;
}

int security_key_hid_send(const uint8_t *report)
{
	/* Read first: the test thread may take the report and change it as soon as it is put. */
	const bool holding = fake_security_key_hid_holding;

	if (!fake_security_key_hid_ready) {
		return -EACCES;
	}

	zassert_ok(k_msgq_put(&fake_security_key_hid_sent, report, K_NO_WAIT), "too many reports");

	if (holding) {
		fake_security_key_hid_held_count++;
	} else {
		fake_security_key_hid_callbacks->report_done();
	}

	return 0;
}

void fake_security_key_hid_set_ready(bool ready)
{
	fake_security_key_hid_ready = ready;
	fake_security_key_hid_callbacks->ready(ready);
}

void fake_security_key_hid_host_send(const uint8_t *report)
{
	fake_security_key_hid_callbacks->report_received(report, SECURITY_KEY_CTAPHID_REPORT_SIZE);
}

int fake_security_key_hid_host_take(uint8_t *report, k_timeout_t timeout)
{
	return (k_msgq_get(&fake_security_key_hid_sent, report, timeout) == 0) ? 0 : -EAGAIN;
}

void fake_security_key_hid_hold(bool hold)
{
	fake_security_key_hid_holding = hold;
}

size_t fake_security_key_hid_release_held(void)
{
	const size_t count = fake_security_key_hid_held_count;

	fake_security_key_hid_held_count = 0U;
	for (size_t index = 0U; index < count; index++) {
		fake_security_key_hid_callbacks->report_done();
	}

	return count;
}

void fake_security_key_hid_reset(void)
{
	fake_security_key_hid_holding = false;
	(void)fake_security_key_hid_release_held();
	k_msgq_purge(&fake_security_key_hid_sent);
}
