/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC content service: reaction to the application state.
 */

#include <errno.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/nfc.h>

#include "nfc_test.h"

/* Longest wait for the service to react to an application state. */
#define NFC_TEST_REACTION_TIMEOUT_MS 1000

/**
 * @brief Publish an application lifecycle state, as the application does.
 *
 * @param lifecycle_state Lifecycle state.
 */
static void nfc_test_publish_application_state(enum application_lifecycle_state lifecycle_state)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_BATTERY
					: APPLICATION_RUN_SUBSTATE_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

/**
 * @brief Wait until the service reports a quiesce state.
 *
 * @param quiesced Quiesce state expected.
 *
 * @retval true  The service reports it.
 * @retval false It does not, within NFC_TEST_REACTION_TIMEOUT_MS.
 */
static bool nfc_test_wait_for_quiesced(bool quiesced)
{
	for (int elapsed = 0; elapsed < NFC_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		if (nfc_test_read_state().quiesced == quiesced) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

/**
 * @brief Suite teardown after each test: the application back in Run.
 *
 * @param fixture Unused.
 */
static void nfc_test_after_state(void *fixture)
{
	ARG_UNUSED(fixture);

	nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
	zassert_true(nfc_test_wait_for_quiesced(false));
}

ZTEST_SUITE(nfc_state, NULL, nfc_test_start_module, nfc_test_reset, nfc_test_after_state, NULL);

/** @verifies FW-09 */
ZTEST(nfc_state, test_every_transient_state_quiesces_the_service)
{
	static const enum application_lifecycle_state transient_states[] = {
		APPLICATION_LIFECYCLE_STATE_REVERT,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
		APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
		APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
	};

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	for (size_t index = 0; index < ARRAY_SIZE(transient_states); index++) {
		nfc_test_publish_application_state(transient_states[index]);
		zassert_true(nfc_test_wait_for_quiesced(true), "state %d", transient_states[index]);

		/* Quiesced: no I2C security session open, the tag in low power down. */
		zassert_false(st25dv_emulator_is_session_open(nfc_test_emulator));
		zassert_true(st25dv_emulator_is_low_power_down(nfc_test_emulator));

		nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_RUN);
		zassert_true(nfc_test_wait_for_quiesced(false));
	}
}

/** @verifies FW-09 */
ZTEST(nfc_state, test_quiesced_tag_signals_an_rf_field_on_the_gpo)
{
	struct st25dv_emulator_statistics statistics;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF);
	zassert_true(nfc_test_wait_for_quiesced(true));

	/* A phone approaches the badge in System OFF. */
	st25dv_emulator_set_rf_field(nfc_test_emulator, true);
	st25dv_emulator_set_rf_field(nfc_test_emulator, false);

	st25dv_emulator_get_statistics(nfc_test_emulator, &statistics);
	zassert_true(statistics.gpo_pulses > 0);
}

ZTEST(nfc_state, test_quiesced_service_refuses_to_write_the_tag)
{
	size_t length;

	nfc_test_publish_application_state(APPLICATION_LIFECYCLE_STATE_REBOOT);
	zassert_true(nfc_test_wait_for_quiesced(true));

	zassert_equal(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT),
		      -ESHUTDOWN);
	zassert_equal(nfc_configure_tag(NFC_TEST_TIMEOUT), -ESHUTDOWN);
	zassert_equal(nfc_test_programmed_rows(), 0);

	/* Reading stays possible. */
	zassert_equal(nfc_read_vcard(NULL, 0, &length, NFC_TEST_TIMEOUT), -ENODATA);
}
