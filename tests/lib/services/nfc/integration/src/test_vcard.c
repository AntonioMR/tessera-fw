/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the NFC content service: vCard write and read.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/nfc.h>
#include <tessera/security_log.h>
#include <tessera/test/security_log_reports.h>

#include "nfc_tag_content.h"
#include "nfc_test.h"

/* Stack and priority of the thread that writes while the test reads as an RF reader. */
#define NFC_TEST_WRITER_STACK_SIZE 2048
#define NFC_TEST_WRITER_PRIORITY   5

/* Interval between two reads of the RF reader: shorter than one EEPROM write cycle. */
#define NFC_TEST_READER_INTERVAL K_USEC(200)

/* Transfers refused to interrupt a rewrite: more than the rewrite makes. */
#define NFC_TEST_REFUSED_TRANSFERS 100000U

/* What an RF reader sees in the tag content. */
enum nfc_test_content {
	NFC_TEST_CONTENT_EMPTY,
	NFC_TEST_CONTENT_FIRST,
	NFC_TEST_CONTENT_SECOND,
	NFC_TEST_CONTENT_OTHER,
};

static K_THREAD_STACK_DEFINE(nfc_test_writer_stack, NFC_TEST_WRITER_STACK_SIZE);
static struct k_thread nfc_test_writer_thread;

/* vCards of the tests: two patterns that differ in every byte. */
static uint8_t nfc_test_first[NFC_VCARD_SIZE_MAX];
static uint8_t nfc_test_second[NFC_VCARD_SIZE_MAX];

/* vCard read back. */
static uint8_t nfc_test_read[NFC_VCARD_SIZE_MAX];

/* Tag content as an RF reader sees it, and tag content expected. */
static uint8_t nfc_test_tag[NFC_TAG_CONTENT_SIZE];
static uint8_t nfc_test_expected[NFC_TAG_CONTENT_SIZE];

/* Length of the vCard of the writer thread, and its result. */
static size_t nfc_test_writer_length;
static volatile int nfc_test_writer_result;

/* Result of the writer thread while it runs. */
#define NFC_TEST_WRITER_RUNNING 1

/**
 * @brief Writer thread: write nfc_test_second.
 *
 * @param first Unused.
 * @param second Unused.
 * @param third Unused.
 */
static void nfc_test_writer(void *first, void *second, void *third)
{
	ARG_UNUSED(first);
	ARG_UNUSED(second);
	ARG_UNUSED(third);

	nfc_test_writer_result =
		nfc_write_vcard(nfc_test_second, nfc_test_writer_length, NFC_TEST_TIMEOUT);
}

/**
 * @brief Start the writer thread.
 *
 * @param length Length of nfc_test_second to write.
 */
static void nfc_test_start_writer(size_t length)
{
	nfc_test_writer_length = length;
	nfc_test_writer_result = NFC_TEST_WRITER_RUNNING;

	(void)k_thread_create(&nfc_test_writer_thread, nfc_test_writer_stack,
			      K_THREAD_STACK_SIZEOF(nfc_test_writer_stack), nfc_test_writer, NULL,
			      NULL, NULL, NFC_TEST_WRITER_PRIORITY, 0, K_NO_WAIT);
}

/**
 * @brief Wait for the end of the writer thread.
 *
 * @return Result of its write.
 */
static int nfc_test_join_writer(void)
{
	zassert_ok(k_thread_join(&nfc_test_writer_thread, NFC_TEST_TIMEOUT));

	return nfc_test_writer_result;
}

/**
 * @brief Read the tag content as an RF reader would, and classify it.
 *
 * @param first_length Length of nfc_test_first in the tag.
 * @param second_length Length of nfc_test_second in the tag.
 *
 * @return What the reader sees.
 */
static enum nfc_test_content nfc_test_read_as_rf_reader(size_t first_length, size_t second_length)
{
	size_t offset;
	size_t length;

	zassert_ok(st25dv_emulator_read_memory(nfc_test_emulator, 0, nfc_test_tag,
					       sizeof(nfc_test_tag)));

	if (nfc_tag_content_parse(nfc_test_tag, &offset, &length) != 0) {
		return NFC_TEST_CONTENT_OTHER;
	}
	if (length == 0U) {
		return NFC_TEST_CONTENT_EMPTY;
	}
	if ((length == first_length) &&
	    (memcmp(&nfc_test_tag[offset], nfc_test_first, length) == 0)) {
		return NFC_TEST_CONTENT_FIRST;
	}
	if ((length == second_length) &&
	    (memcmp(&nfc_test_tag[offset], nfc_test_second, length) == 0)) {
		return NFC_TEST_CONTENT_SECOND;
	}

	return NFC_TEST_CONTENT_OTHER;
}

/**
 * @brief Check that the tag holds exactly the image of a vCard.
 *
 * @param vcard vCard. May be NULL if length is 0.
 * @param length Length of the vCard.
 */
static void nfc_test_check_tag_image(const uint8_t *vcard, size_t length)
{
	zassert_ok(nfc_tag_content_build(vcard, length, nfc_test_expected));
	zassert_ok(st25dv_emulator_read_memory(nfc_test_emulator, 0, nfc_test_tag,
					       sizeof(nfc_test_tag)));
	zassert_mem_equal(nfc_test_tag, nfc_test_expected, sizeof(nfc_test_tag));
}

/**
 * @brief Suite setup before each test: the reset of every suite, and the two test vCards.
 *
 * @param fixture Unused.
 */
static void nfc_test_before_vcard(void *fixture)
{
	nfc_test_reset(fixture);

	nfc_test_fill_pattern(nfc_test_first, sizeof(nfc_test_first), 1);
	nfc_test_fill_pattern(nfc_test_second, sizeof(nfc_test_second), 2);
}

/**
 * @brief Suite teardown after each test: no injected condition left.
 *
 * @param fixture Unused.
 */
static void nfc_test_after_vcard(void *fixture)
{
	ARG_UNUSED(fixture);

	st25dv_emulator_set_rf_busy(nfc_test_emulator, false);
	st25dv_emulator_refuse_next_transfers(nfc_test_emulator, 0);
}

ZTEST_SUITE(nfc_vcard, NULL, nfc_test_start_module, nfc_test_before_vcard, nfc_test_after_vcard,
	    NULL);

/** @verifies FR-03, SW-08, FW-25 */
ZTEST(nfc_vcard, test_written_vcard_reads_back_over_i2c_and_rf)
{
	size_t length = 0;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);

	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));

	zassert_ok(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT));
	zassert_equal(length, nfc_test_vcard_length);
	zassert_mem_equal(nfc_test_read, nfc_test_vcard, length);

	nfc_test_check_tag_image(nfc_test_vcard, nfc_test_vcard_length);
	zassert_true(nfc_test_read_state().configured);

	/* Security event log: the vCard written, never its content. */
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_VCARD_CHANGED,
							 SECURITY_LOG_CHANGE_WRITTEN),
		      1U);
	zassert_equal(test_security_log_reports_count(), 1U);
}

ZTEST(nfc_vcard, test_unprovisioned_unit_still_writes_the_vcard)
{
	size_t length = 0;

	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));

	zassert_ok(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT));
	zassert_equal(length, nfc_test_vcard_length);
	zassert_false(nfc_test_read_state().configured);
}

ZTEST(nfc_vcard, test_rewrite_leaves_no_trace_of_the_previous_vcard)
{
	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);

	zassert_ok(nfc_write_vcard(nfc_test_first, NFC_VCARD_SIZE_MAX, NFC_TEST_TIMEOUT));
	zassert_ok(nfc_write_vcard(nfc_test_second, 40, NFC_TEST_TIMEOUT));

	/* Zeros after the terminator TLV, up to the end of the tag content. */
	nfc_test_check_tag_image(nfc_test_second, 40);
}

ZTEST(nfc_vcard, test_identical_vcard_is_not_written_again)
{
	unsigned int programmed_rows;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));
	programmed_rows = nfc_test_programmed_rows();

	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));

	zassert_equal(nfc_test_programmed_rows(), programmed_rows);
}

ZTEST(nfc_vcard, test_empty_vcard_erases_the_tag)
{
	size_t length = SIZE_MAX;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));

	zassert_ok(nfc_write_vcard(NULL, 0, NFC_TEST_TIMEOUT));

	nfc_test_check_tag_image(NULL, 0);
	zassert_ok(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT));
	zassert_equal(length, 0);
	zassert_equal(test_security_log_reports_count_of(SECURITY_LOG_EVENT_VCARD_CHANGED,
							 SECURITY_LOG_CHANGE_ERASED),
		      1U);
}

ZTEST(nfc_vcard, test_factory_tag_has_no_vcard)
{
	size_t length;

	zassert_equal(
		nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT),
		-ENODATA);
	zassert_true(nfc_test_read_state().healthy);
}

ZTEST(nfc_vcard, test_content_of_another_writer_is_reported)
{
	/* A T5T formatted by another tool: write access always, other area size. */
	static const uint8_t other_content[] = {0xe1, 0x40, 0x40, 0x00, 0x03, 0x00, 0xfe};
	size_t length;

	zassert_ok(st25dv_emulator_write_memory(nfc_test_emulator, 0, other_content,
						sizeof(other_content)));

	zassert_equal(
		nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT),
		-EBADMSG);
	zassert_true(nfc_test_read_state().healthy);
}

ZTEST(nfc_vcard, test_small_buffer_is_rejected)
{
	size_t length = 0;

	zassert_ok(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT));

	zassert_equal(nfc_read_vcard(nfc_test_read, nfc_test_vcard_length - 1U, &length,
				     NFC_TEST_TIMEOUT),
		      -ENOBUFS);
	zassert_equal(length, nfc_test_vcard_length);
}

ZTEST(nfc_vcard, test_invalid_vcard_is_rejected_before_the_tag_is_touched)
{
	zassert_equal(nfc_write_vcard(NULL, 1, NFC_TEST_TIMEOUT), -EINVAL);
	zassert_equal(nfc_write_vcard(nfc_test_first, NFC_VCARD_SIZE_MAX + 1, NFC_TEST_TIMEOUT),
		      -EMSGSIZE);

	zassert_equal(nfc_test_programmed_rows(), 0);
	zassert_equal(test_security_log_reports_count(), 0U, "a refused vCard is no event");
}

ZTEST(nfc_vcard, test_capability_container_locked_by_rf_is_unlocked_before_a_rewrite)
{
	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_write_vcard(nfc_test_first, 100, NFC_TEST_TIMEOUT));

	/* An RF reader locks blocks 0 and 1 after the start-up check. */
	zassert_ok(st25dv_emulator_set_static_register(
		nfc_test_emulator, ST25DV_REGISTER_LOCK_CCFILE,
		ST25DV_LOCK_CCFILE_BLOCK0 | ST25DV_LOCK_CCFILE_BLOCK1));

	zassert_ok(nfc_write_vcard(nfc_test_second, 100, NFC_TEST_TIMEOUT));

	nfc_test_check_tag_image(nfc_test_second, 100);
	zassert_equal(nfc_test_read_register(ST25DV_REGISTER_LOCK_CCFILE), 0);
}

ZTEST(nfc_vcard, test_locked_capability_container_without_password_refuses_the_rewrite)
{
	zassert_ok(st25dv_emulator_set_static_register(
		nfc_test_emulator, ST25DV_REGISTER_LOCK_CCFILE, ST25DV_LOCK_CCFILE_BLOCK0));

	zassert_equal(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT),
		      -EACCES);

	zassert_equal(nfc_test_programmed_rows(), 0);
	zassert_true(nfc_test_read_state().healthy);
}

/** @verifies SW-08 */
ZTEST(nfc_vcard, test_rf_reader_never_sees_a_partial_vcard)
{
	enum nfc_test_content content;
	bool seen_empty = false;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_write_vcard(nfc_test_first, NFC_VCARD_SIZE_MAX, NFC_TEST_TIMEOUT));

	nfc_test_start_writer(300);
	while (nfc_test_writer_result == NFC_TEST_WRITER_RUNNING) {
		content = nfc_test_read_as_rf_reader(NFC_VCARD_SIZE_MAX, 300);
		zassert_not_equal(content, NFC_TEST_CONTENT_OTHER, "partial vCard");
		seen_empty = seen_empty || (content == NFC_TEST_CONTENT_EMPTY);
		k_sleep(NFC_TEST_READER_INTERVAL);
	}

	zassert_ok(nfc_test_join_writer());
	zassert_true(seen_empty, "the rewrite did not go through the empty message");
	zassert_equal(nfc_test_read_as_rf_reader(NFC_VCARD_SIZE_MAX, 300), NFC_TEST_CONTENT_SECOND);
}

ZTEST(nfc_vcard, test_interrupted_rewrite_leaves_an_empty_tag)
{
	size_t length = SIZE_MAX;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_write_vcard(nfc_test_first, NFC_VCARD_SIZE_MAX, NFC_TEST_TIMEOUT));

	/* The tag stops answering once the empty message is written. */
	nfc_test_start_writer(NFC_VCARD_SIZE_MAX);
	while (nfc_test_read_as_rf_reader(NFC_VCARD_SIZE_MAX, NFC_VCARD_SIZE_MAX) !=
	       NFC_TEST_CONTENT_EMPTY) {
		zassert_equal(nfc_test_writer_result, NFC_TEST_WRITER_RUNNING,
			      "the rewrite ended before the empty message was seen");
		k_sleep(NFC_TEST_READER_INTERVAL);
	}
	st25dv_emulator_refuse_next_transfers(nfc_test_emulator, NFC_TEST_REFUSED_TRANSFERS);

	zassert_true(nfc_test_join_writer() < 0);
	zassert_equal(nfc_test_read_as_rf_reader(NFC_VCARD_SIZE_MAX, NFC_VCARD_SIZE_MAX),
		      NFC_TEST_CONTENT_EMPTY);

	/* The next rewrite completes it. */
	st25dv_emulator_refuse_next_transfers(nfc_test_emulator, 0);
	zassert_ok(nfc_write_vcard(nfc_test_second, NFC_VCARD_SIZE_MAX, NFC_TEST_TIMEOUT));
	zassert_ok(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT));
	zassert_mem_equal(nfc_test_read, nfc_test_second, NFC_VCARD_SIZE_MAX);
	zassert_true(nfc_test_read_state().healthy);
}

/** @verifies SW-08 */
ZTEST(nfc_vcard, test_busy_rf_interface_is_reported)
{
	int64_t start_ms;

	nfc_test_provision(nfc_test_unit_password, nfc_test_unit_password);
	zassert_ok(nfc_configure_tag(NFC_TEST_TIMEOUT));
	st25dv_emulator_set_rf_busy(nfc_test_emulator, true);

	start_ms = k_uptime_get();
	zassert_equal(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, NFC_TEST_TIMEOUT),
		      -EBUSY);

	/* Reported once the retry time is over. */
	nfc_test_check_retry_time_over(start_ms);
	zassert_true(nfc_test_read_state().healthy);
}

ZTEST(nfc_vcard, test_abandoned_request_still_runs)
{
	size_t length = 0;

	zassert_equal(nfc_write_vcard(nfc_test_vcard, nfc_test_vcard_length, K_NO_WAIT), -EAGAIN);

	/* The next request waits for the abandoned one, which wrote the vCard. */
	zassert_ok(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, NFC_TEST_TIMEOUT));
	zassert_equal(length, nfc_test_vcard_length);
	zassert_mem_equal(nfc_test_read, nfc_test_vcard, length);
}

ZTEST(nfc_vcard, test_request_waiting_for_another_one_gives_up)
{
	size_t length;

	nfc_test_start_writer(NFC_VCARD_SIZE_MAX);
	k_sleep(K_MSEC(1));

	zassert_equal(nfc_read_vcard(nfc_test_read, sizeof(nfc_test_read), &length, K_MSEC(1)),
		      -EAGAIN);

	zassert_ok(nfc_test_join_writer());
}
