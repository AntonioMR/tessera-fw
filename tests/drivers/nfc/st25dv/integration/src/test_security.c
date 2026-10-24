/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the ST25DV driver: I2C security session and I2C password.
 */

#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>

#include "st25dv_test.h"

/* Maximum write time of one row (tW), in milliseconds. */
#define ST25DV_TEST_WRITE_TIME_MS 5

/* A password that is neither the factory one nor the unit one. */
static const uint8_t st25dv_test_wrong_password[ST25DV_PASSWORD_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
};

/* The password that the driver presents second when it closes a session. */
static const uint8_t st25dv_test_all_ones_password[ST25DV_PASSWORD_SIZE] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

ZTEST(st25dv_security, test_factory_password_opens_the_session_of_a_new_device)
{
	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_true(st25dv_emulator_is_session_open(st25dv_test_emulator));

	zassert_ok(st25dv_close_session(st25dv_test_device));
	zassert_false(st25dv_emulator_is_session_open(st25dv_test_emulator));
}

ZTEST(st25dv_security, test_unit_password_opens_the_session)
{
	st25dv_emulator_set_password(st25dv_test_emulator, st25dv_test_unit_password);

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_unit_password));
	zassert_true(st25dv_emulator_is_session_open(st25dv_test_emulator));
}

ZTEST(st25dv_security, test_wrong_password_is_refused)
{
	st25dv_emulator_set_password(st25dv_test_emulator, st25dv_test_unit_password);

	zassert_equal(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password),
		      -EACCES);
	zassert_false(st25dv_emulator_is_session_open(st25dv_test_emulator));
}

ZTEST(st25dv_security, test_wrong_password_closes_an_open_session)
{
	st25dv_emulator_set_password(st25dv_test_emulator, st25dv_test_unit_password);
	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_unit_password));

	zassert_equal(st25dv_open_session(st25dv_test_device, st25dv_test_wrong_password), -EACCES);

	zassert_false(st25dv_emulator_is_session_open(st25dv_test_emulator));
	if (IS_ENABLED(CONFIG_PM_DEVICE_RUNTIME)) {
		zassert_true(st25dv_emulator_is_low_power_down(st25dv_test_emulator),
			     "the closed session still holds the device powered");
	}
}

ZTEST(st25dv_security, test_session_closes_whatever_the_password)
{
	const uint8_t *passwords[] = {
		st25dv_test_factory_password,
		st25dv_test_all_ones_password,
		st25dv_test_unit_password,
	};

	for (size_t index = 0; index < ARRAY_SIZE(passwords); index++) {
		st25dv_emulator_set_password(st25dv_test_emulator, passwords[index]);
		zassert_ok(st25dv_open_session(st25dv_test_device, passwords[index]), "case %zu",
			   index);

		zassert_ok(st25dv_close_session(st25dv_test_device), "case %zu", index);
		zassert_false(st25dv_emulator_is_session_open(st25dv_test_emulator), "case %zu",
			      index);
	}
}

ZTEST(st25dv_security, test_closing_a_closed_session_leaves_it_closed)
{
	zassert_ok(st25dv_close_session(st25dv_test_device));

	zassert_false(st25dv_emulator_is_session_open(st25dv_test_emulator));
}

ZTEST(st25dv_security, test_open_session_keeps_the_device_powered)
{
	uint8_t byte;

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));
	zassert_ok(st25dv_read(st25dv_test_device, 0, &byte, sizeof(byte)));
	zassert_false(st25dv_emulator_is_low_power_down(st25dv_test_emulator));
	zassert_true(st25dv_emulator_is_session_open(st25dv_test_emulator),
		     "the session must survive between calls");

	zassert_ok(st25dv_close_session(st25dv_test_device));
	zassert_true(st25dv_emulator_is_low_power_down(st25dv_test_emulator));
}

ZTEST(st25dv_security, test_password_change_needs_the_session)
{
	zassert_equal(st25dv_change_password(st25dv_test_device, st25dv_test_unit_password),
		      -EACCES);

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password),
		   "the password must not have changed");
}

ZTEST(st25dv_security, test_changed_password_replaces_the_old_one)
{
	struct st25dv_emulator_statistics statistics;
	int64_t start;

	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	start = k_uptime_get();
	zassert_ok(st25dv_change_password(st25dv_test_device, st25dv_test_unit_password));
	zassert_true(k_uptime_get() - start >= ST25DV_TEST_WRITE_TIME_MS,
		     "returned before the end of the write cycle");
	zassert_true(st25dv_emulator_is_session_open(st25dv_test_emulator));
	st25dv_emulator_get_statistics(st25dv_test_emulator, &statistics);
	zassert_equal(statistics.programmed_rows, 1);

	zassert_ok(st25dv_close_session(st25dv_test_device));
	zassert_equal(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password),
		      -EACCES);
	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_unit_password));
}

ZTEST(st25dv_security, test_session_needs_an_answering_device)
{
	/* Identified first, while the device answers. */
	zassert_ok(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password));

	st25dv_emulator_set_rf_busy(st25dv_test_emulator, true);
	zassert_equal(st25dv_open_session(st25dv_test_device, st25dv_test_factory_password),
		      -EBUSY);
	zassert_equal(st25dv_close_session(st25dv_test_device), -EBUSY);

	st25dv_emulator_set_rf_busy(st25dv_test_emulator, false);
	zassert_ok(st25dv_close_session(st25dv_test_device), "close must be repeatable");
	zassert_false(st25dv_emulator_is_session_open(st25dv_test_emulator));
}

ZTEST_SUITE(st25dv_security, NULL, NULL, st25dv_test_reset, st25dv_test_close_session, NULL);
