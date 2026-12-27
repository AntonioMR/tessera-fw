/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC content service: shared test support.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/kernel.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/application.h>
#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>

#include "nfc_test.h"

MODULE_RUNTIME_DECLARE(nfc);

const uint8_t nfc_test_unit_password[ST25DV_PASSWORD_SIZE] = {
	0x3c, 0x9a, 0x51, 0xe7, 0x08, 0xd4, 0x6b, 0x22,
};

const uint8_t nfc_test_other_password[ST25DV_PASSWORD_SIZE] = {
	0x91, 0x0e, 0xc5, 0x37, 0xfa, 0x62, 0x1b, 0x84,
};

const uint8_t nfc_test_vcard[] = "BEGIN:VCARD\r\n"
				 "VERSION:3.0\r\n"
				 "N:Doe;Jane;;;\r\n"
				 "FN:Jane Doe\r\n"
				 "TEL;TYPE=CELL:+34600000000\r\n"
				 "URL:https://www.linkedin.com/in/jane-doe\r\n"
				 "END:VCARD\r\n";

const size_t nfc_test_vcard_length = sizeof(nfc_test_vcard) - 1U;

const struct emul *const nfc_test_emulator = EMUL_DT_GET(DT_NODELABEL(st25dv));

const struct device *const nfc_test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

void *nfc_test_start_module(void)
{
	static bool started;
	int result;

	if (!started) {
		started = true;

		result = module_runtime_prepare(MODULE_RUNTIME_GET(nfc));
		__ASSERT(result == 0, "module not prepared (%d)", result);

		result = module_runtime_start(MODULE_RUNTIME_GET(nfc), K_SECONDS(1));
		__ASSERT(result == 0, "module not started (%d)", result);
	}

	return NULL;
}

void nfc_test_reset(void *fixture)
{
	ARG_UNUSED(fixture);

	st25dv_emulator_reset(nfc_test_emulator, ST25DV_EMULATOR_VARIANT_64KC);
	provisioning_data_emulated_erase(nfc_test_provisioning_data);

	/* The service checks the tag again: not configured, without a password. */
	zassert_equal(nfc_configure_tag(NFC_TEST_TIMEOUT), -ENOENT);
	zassert_false(nfc_test_read_state().configured);
}

void nfc_test_provision(const uint8_t *provisioned_password, const uint8_t *tag_password)
{
	zassert_ok(provisioning_data_emulated_write(nfc_test_provisioning_data,
						    PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
						    provisioned_password, ST25DV_PASSWORD_SIZE));
	st25dv_emulator_set_password(nfc_test_emulator, tag_password);
}

struct nfc_state_message nfc_test_read_state(void)
{
	struct nfc_state_message state = {0};

	zassert_ok(zbus_chan_read(&nfc_state_channel, &state, K_MSEC(100)));

	return state;
}

void nfc_test_publish_application_state(enum application_lifecycle_state lifecycle_state)
{
	const struct application_state_message message = {
		.lifecycle_state = lifecycle_state,
		.run_substate = (lifecycle_state == APPLICATION_LIFECYCLE_STATE_RUN)
					? APPLICATION_RUN_SUBSTATE_BATTERY
					: APPLICATION_RUN_SUBSTATE_NONE,
	};

	zassert_ok(zbus_chan_pub(&application_state_channel, &message, K_MSEC(100)));
}

bool nfc_test_wait_for_quiesced(bool quiesced)
{
	for (int elapsed = 0; elapsed < NFC_TEST_REACTION_TIMEOUT_MS; elapsed++) {
		if (nfc_test_read_state().quiesced == quiesced) {
			return true;
		}
		k_sleep(K_MSEC(1));
	}

	return false;
}

void nfc_test_check_retry_time_over(int64_t start_ms)
{
	const int64_t elapsed_ms = k_uptime_get() - start_ms;
	const int64_t latest_ms =
		CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS + NFC_TEST_RETRY_END_MARGIN_MS;

	zassert_true(elapsed_ms >= CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS, "ended after %lld ms",
		     (long long)elapsed_ms);
	zassert_true(elapsed_ms <= latest_ms, "ended after %lld ms", (long long)elapsed_ms);
}

uint8_t nfc_test_read_register(uint16_t address)
{
	uint8_t value = 0;

	zassert_ok(st25dv_read_configuration(DEVICE_DT_GET(DT_NODELABEL(st25dv)), address, &value));

	return value;
}

unsigned int nfc_test_programmed_rows(void)
{
	struct st25dv_emulator_statistics statistics;

	st25dv_emulator_get_statistics(nfc_test_emulator, &statistics);

	return statistics.programmed_rows;
}

void nfc_test_fill_pattern(uint8_t *buffer, size_t length, uint8_t seed)
{
	for (size_t index = 0; index < length; index++) {
		buffer[index] = (uint8_t)(0x20U + (((index * 7U) + seed) % 0x5fU));
	}
}
