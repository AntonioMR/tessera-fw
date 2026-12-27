/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC content service: operations while an RF reader keeps the tag busy.
 */

#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/nfc.h>

#include "nfc_test.h"

/** Time after the start of a request when the reader frees the RF interface. */
#define NFC_TEST_RF_FREE_DELAY_MS 50

/** Time after the start of a long write when the reader takes the RF interface. */
#define NFC_TEST_RF_TAKEN_DELAY_MS 20

/** Time after the start of a long write when the reader frees the RF interface again. */
#define NFC_TEST_RF_FREED_AGAIN_DELAY_MS 70

BUILD_ASSERT(NFC_TEST_RF_FREE_DELAY_MS < CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS,
	     "the reader must free the RF interface within the retry time");

/** vCard of the largest size, which makes a write long: every row of the tag changes. */
static uint8_t nfc_test_large_vcard[NFC_VCARD_SIZE_MAX];

/** vCard read back. */
static uint8_t nfc_test_read[NFC_VCARD_SIZE_MAX];

/**
 * @brief Take the RF interface, as a reader talking to the tag. Handler of a delayed reader.
 *
 * @param work Unused.
 */
static void nfc_test_take_rf(struct k_work *work)
{
	ARG_UNUSED(work);

	st25dv_emulator_set_rf_busy(nfc_test_emulator, true);
}

/**
 * @brief Free the RF interface: the reader ends its request. Handler of a delayed reader.
 *
 * @param work Unused.
 */
static void nfc_test_free_rf(struct k_work *work)
{
	ARG_UNUSED(work);

	st25dv_emulator_set_rf_busy(nfc_test_emulator, false);
}

/** A reader that takes the RF interface while the test waits for a request. */
static K_WORK_DELAYABLE_DEFINE(nfc_test_reader_takes_rf, nfc_test_take_rf);

/** A reader that frees the RF interface while the test waits for a request. */
static K_WORK_DELAYABLE_DEFINE(nfc_test_reader_frees_rf, nfc_test_free_rf);

/**
 * @brief Make the RF interface busy now, and free it later.
 *
 * @param free_delay_ms Time from now when the RF interface becomes free.
 */
static void nfc_test_keep_rf_busy_for(int free_delay_ms)
{
	st25dv_emulator_set_rf_busy(nfc_test_emulator, true);
	(void)k_work_schedule(&nfc_test_reader_frees_rf, K_MSEC(free_delay_ms));
}

/**
 * @brief Check that a request waited for the RF interface: it ended after the reader freed it.
 *
 * @param start_ms Uptime at the start of the request.
 */
static void nfc_test_check_waited_for_the_rf(int64_t start_ms)
{
	const int64_t elapsed_ms = k_uptime_get() - start_ms;

	zassert_true(elapsed_ms >= NFC_TEST_RF_FREE_DELAY_MS, "ended after %lld ms",
		     (long long)elapsed_ms);
	zassert_true(nfc_test_read_state().healthy);
}

/**
 * @brief Suite setup before each test: a factory tag, a provisioned unit and the large vCard.
 *
 * @param fixture Unused.
 */
static void nfc_test_before_rf_busy(void *fixture)
{
	nfc_test_reset(fixture);
	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	nfc_test_fill_pattern(nfc_test_large_vcard, sizeof(nfc_test_large_vcard), 3);
}

/**
 * @brief Suite teardown after each test: no reader left, the RF interface free.
 *
 * @param fixture Unused.
 */
static void nfc_test_after_rf_busy(void *fixture)
{
	ARG_UNUSED(fixture);

	(void)k_work_cancel_delayable(&nfc_test_reader_takes_rf);
	(void)k_work_cancel_delayable(&nfc_test_reader_frees_rf);
	st25dv_emulator_set_rf_busy(nfc_test_emulator, false);
}

ZTEST_SUITE(nfc_rf_busy, NULL, nfc_test_start_module, nfc_test_before_rf_busy,
	    nfc_test_after_rf_busy, NULL);

/** @verifies SW-08 */
ZTEST(nfc_rf_busy, test_configuration_waits_for_the_rf_interface)
{
	const int64_t start_ms = k_uptime_get();

	nfc_test_keep_rf_busy_for(NFC_TEST_RF_FREE_DELAY_MS);

	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	nfc_test_check_waited_for_the_rf(start_ms);
	zassert_true(nfc_test_read_state().configured);
}

/** @verifies SW-08 */
ZTEST(nfc_rf_busy, test_vcard_write_waits_for_the_rf_interface)
{
	int64_t start_ms;
	size_t length = 0;

	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	start_ms = k_uptime_get();
	nfc_test_keep_rf_busy_for(NFC_TEST_RF_FREE_DELAY_MS);

	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));

	nfc_test_check_waited_for_the_rf(start_ms);
	zassert_ok(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT));
	zassert_equal(length, nfc_test_vcard_length);
	zassert_mem_equal(nfc_test_read, nfc_test_vcard, length);
}

/** @verifies SW-08 */
ZTEST(nfc_rf_busy, test_vcard_read_waits_for_the_rf_interface)
{
	int64_t start_ms;
	size_t length = 0;

	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));
	start_ms = k_uptime_get();
	nfc_test_keep_rf_busy_for(NFC_TEST_RF_FREE_DELAY_MS);

	zassert_ok(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT));

	nfc_test_check_waited_for_the_rf(start_ms);
	zassert_equal(length, nfc_test_vcard_length);
	zassert_mem_equal(nfc_test_read, nfc_test_vcard, length);
}

/** @verifies SW-08 */
ZTEST(nfc_rf_busy, test_write_interrupted_by_a_reader_completes)
{
	struct st25dv_emulator_statistics statistics;
	size_t length = 0;

	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));

	/* A reader talks to the tag in the middle of the rows, then lets it go. */
	(void)k_work_schedule(&nfc_test_reader_takes_rf, K_MSEC(NFC_TEST_RF_TAKEN_DELAY_MS));
	(void)k_work_schedule(&nfc_test_reader_frees_rf, K_MSEC(NFC_TEST_RF_FREED_AGAIN_DELAY_MS));

	zassert_ok(nfc_write_vcard(nfc_test_large_vcard, sizeof(nfc_test_large_vcard),
				   NFC_TEST_TIMEOUT));

	st25dv_emulator_get_statistics(nfc_test_emulator, &statistics);
	zassert_true(statistics.refused_transfers > 0U, "the reader did not interrupt the write");
	zassert_ok(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT));
	zassert_equal(length, sizeof(nfc_test_large_vcard));
	zassert_mem_equal(nfc_test_read, nfc_test_large_vcard, length);
	zassert_true(nfc_test_read_state().healthy);
}
