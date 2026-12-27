/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC content service: tag configuration.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/nfc.h>

#include "nfc_test.h"

/* Area end of the ST25DV64KC: one area up to the last byte. */
#define NFC_TEST_LAST_AREA_END_64KC ST25DV_AREA_END(ST25DV_MEMORY_SIZE_64KC - 1)

/**
 * @brief Check that every register of the tag configuration holds its configured value.
 *
 * @param last_area_end Area end of the last byte of the user memory.
 */
static void nfc_test_check_configuration(uint8_t last_area_end)
{
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_GPO1),
		      ST25DV_GPO1_GPO_EN | ST25DV_GPO1_FIELD_CHANGE_EN);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_EH_MODE), 0);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_RF_MNGT), 0);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_RFA1SS), ST25DV_RFASS_WRITE_FORBIDDEN);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_ENDA1), last_area_end);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_ENDA2), last_area_end);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_ENDA3), last_area_end);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_LOCK_CCFILE), 0);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_LOCK_CFG), ST25DV_LOCK_CFG_LOCKED);
}

ZTEST_SUITE(nfc_configuration, NULL, nfc_test_start_module, nfc_test_reset, NULL, NULL);

/** @verifies SW-08 */
ZTEST(nfc_configuration, test_provisioned_password_configures_a_factory_tag)
{
	struct nfc_state_message state;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);

	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	nfc_test_check_configuration(NFC_TEST_LAST_AREA_END_64KC);
	zassert_false(st25dv_emulator_is_session_open(nfc_test_emulator));

	state = nfc_test_read_state();
	zassert_true(state.configured);
	zassert_true(state.healthy);
}

ZTEST(nfc_configuration, test_configured_tag_is_not_written_again)
{
	unsigned int programmed_rows;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	programmed_rows = nfc_test_programmed_rows();

	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	zassert_equal(nfc_test_programmed_rows(), programmed_rows);
}

ZTEST(nfc_configuration, test_configured_tag_needs_no_password)
{
	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	/* The provisioning data is lost: the configuration in the tag is enough. */
	provisioning_data_emulated_erase(nfc_test_provisioning_data);

	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	zassert_true(nfc_test_read_state().configured);
}

ZTEST(nfc_configuration, test_tag_without_provisioned_password_is_left_as_it_is)
{
	struct nfc_state_message state;

	zassert_equal(nfc_configure_tag(NFC_TEST_TIMEOUT), -ENOENT);

	zassert_equal(nfc_test_programmed_rows(), 0);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_RFA1SS), 0);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_LOCK_CFG), 0);

	state = nfc_test_read_state();
	zassert_false(state.configured);
	zassert_true(state.healthy);
}

ZTEST(nfc_configuration, test_wrong_password_leaves_the_tag_unconfigured)
{
	struct nfc_state_message state;

	nfc_test_provision(nfc_test_other_password, nfc_test_unit_password);

	zassert_equal(nfc_configure_tag(NFC_TEST_TIMEOUT), -EACCES);

	zassert_equal(nfc_test_programmed_rows(), 0);
	zassert_false(st25dv_emulator_is_session_open(nfc_test_emulator));

	state = nfc_test_read_state();
	zassert_false(state.configured);
	zassert_true(state.healthy);
}

/** @verifies SW-08 */
ZTEST(nfc_configuration, test_rf_reader_cannot_change_a_configured_tag)
{
	static const uint8_t rf_data[4] = {0x11, 0x22, 0x33, 0x44};
	/* Offsets of RF blocks: in the vCard, and beyond the tag content. */
	static const uint16_t offsets[] = {20, ST25DV_MEMORY_SIZE_64KC - 4};
	uint8_t before[sizeof(rf_data)];
	uint8_t after[sizeof(rf_data)];

	/* A factory tag accepts RF writes. */
	st25dv_emulator_set_rf_field(nfc_test_emulator, true);
	zassert_ok(
		st25dv_emulator_rf_write(nfc_test_emulator, offsets[0], rf_data, sizeof(rf_data)));
	st25dv_emulator_set_rf_field(nfc_test_emulator, false);

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));

	st25dv_emulator_set_rf_field(nfc_test_emulator, true);
	for (size_t index = 0; index < ARRAY_SIZE(offsets); index++) {
		zassert_ok(st25dv_emulator_read_memory(nfc_test_emulator, offsets[index], before,
						       sizeof(before)));
		zassert_equal(st25dv_emulator_rf_write(nfc_test_emulator, offsets[index], rf_data,
						       sizeof(rf_data)),
			      -EACCES, "offset %u", offsets[index]);
		zassert_ok(st25dv_emulator_read_memory(nfc_test_emulator, offsets[index], after,
						       sizeof(after)));
		zassert_mem_equal(after, before, sizeof(after), "offset %u", offsets[index]);
	}
	st25dv_emulator_set_rf_field(nfc_test_emulator, false);
}

ZTEST(nfc_configuration, test_split_memory_is_merged_into_one_area)
{
	/* Before the configuration, an RF reader could split the memory to escape RFA1SS. */
	zassert_ok(
		st25dv_emulator_set_static_register(nfc_test_emulator, ST25DV_REGISTER_ENDA1, 0));
	zassert_ok(
		st25dv_emulator_set_static_register(nfc_test_emulator, ST25DV_REGISTER_ENDA2, 1));

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	nfc_test_check_configuration(NFC_TEST_LAST_AREA_END_64KC);
}

ZTEST(nfc_configuration, test_every_variant_is_configured_as_one_area)
{
	static const struct {
		enum st25dv_emulator_variant variant;
		uint16_t memory_size;
	} variants[] = {
		{ST25DV_EMULATOR_VARIANT_04KC, ST25DV_MEMORY_SIZE_04KC},
		{ST25DV_EMULATOR_VARIANT_16KC, ST25DV_MEMORY_SIZE_16KC},
		{ST25DV_EMULATOR_VARIANT_64KC, ST25DV_MEMORY_SIZE_64KC},
	};
	uint8_t vcard[NFC_VCARD_SIZE_MAX];
	size_t length;

	for (size_t index = 0; index < ARRAY_SIZE(variants); index++) {
		st25dv_emulator_reset(nfc_test_emulator, variants[index].variant);
		nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);

		zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT), "variant %zu", index);
		nfc_test_check_configuration(ST25DV_AREA_END(variants[index].memory_size - 1U));

		zassert_ok(
			nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));
		zassert_ok(nfc_read_vcard(vcard, sizeof(vcard), &length, NFC_TEST_TIMEOUT));
		zassert_equal(length, nfc_test_vcard_length);
		zassert_mem_equal(vcard, nfc_test_vcard, length);
	}
}

ZTEST(nfc_configuration, test_capability_container_lock_is_cleared)
{
	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	/* An RF reader locks blocks 0 and 1, which LOCK_CFG does not prevent. */
	zassert_ok(st25dv_emulator_set_static_register(
		nfc_test_emulator, ST25DV_REGISTER_LOCK_CCFILE,
		ST25DV_LOCK_CCFILE_BLOCK0 | ST25DV_LOCK_CCFILE_BLOCK1));

	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_LOCK_CCFILE), 0);
}

/** @verifies SW-08 */
ZTEST(nfc_configuration, test_busy_rf_interface_postpones_the_configuration)
{
	struct nfc_state_message state;
	int64_t start_ms;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	st25dv_emulator_set_rf_busy(nfc_test_emulator, true);

	start_ms = k_uptime_get();
	zassert_equal(nfc_configure_tag(NFC_TEST_TIMEOUT), -EBUSY);

	/* Reported once the retry time is over. */
	nfc_test_check_retry_time_over(start_ms);

	state = nfc_test_read_state();
	zassert_false(state.configured);
	zassert_true(state.healthy);

	/* The next write applies the configuration. */
	st25dv_emulator_set_rf_busy(nfc_test_emulator, false);
	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));

	nfc_test_check_configuration(NFC_TEST_LAST_AREA_END_64KC);
	zassert_true(nfc_test_read_state().configured);
}

ZTEST(nfc_configuration, test_unknown_device_marks_the_service_unhealthy)
{
	zassert_ok(st25dv_emulator_set_static_register(nfc_test_emulator, ST25DV_REGISTER_IC_REF,
						       0x00));

	zassert_equal(nfc_configure_tag(NFC_TEST_TIMEOUT), -ENODEV);
	zassert_false(nfc_test_read_state().healthy);

	/* A successful operation clears the fault. */
	st25dv_emulator_reset(nfc_test_emulator, ST25DV_EMULATOR_VARIANT_64KC);
	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	zassert_true(nfc_test_read_state().healthy);
}
