/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the security counter store of MCUboot (lib/bootloader/security_counter).
 *
 * The flash area is a page in RAM behind fakes of the flash map, with the semantics of the NOR
 * flash of the nRF52840: an erased byte is 0xFF and a write only clears bits. The tests write
 * slots directly into the page to stand for earlier writes, power losses included.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/fff.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "security_counter_store.h"

/** Size of the flash area: one page of the nRF52840, as the partition of the board. */
#define TEST_AREA_SIZE 4096U

/** Number of slots in the area. */
#define TEST_SLOT_COUNT (TEST_AREA_SIZE / SECURITY_COUNTER_STORE_SLOT_SIZE)

/** Content of an erased byte of the flash. */
#define TEST_ERASED_BYTE 0xFFU

/** Content of an erased 4-byte word of the flash. */
#define TEST_ERASED_WORD 0xFFFFFFFFU

/** Counter value of the tests: the version 1.2.3, as imgtool derives it (security counter auto). */
#define TEST_COUNTER 0x01020003U

/** Highest counter value. */
#define TEST_COUNTER_MAX 0xFFFFFFFFU

/** Bit of the value that the failing write leaves set: the value read back differs. */
#define TEST_STUCK_BIT 0x1U

/* Fakes of the flash map, under their own names: the linker takes them. */
FAKE_VALUE_FUNC(int, flash_area_read, const struct flash_area *, off_t, void *, size_t);
FAKE_VALUE_FUNC(int, flash_area_write, const struct flash_area *, off_t, const void *, size_t);

/** Flash area of the tests: only its size is read. */
static const struct flash_area test_area = {.fa_size = TEST_AREA_SIZE};

/** Content of the flash area. */
static uint8_t test_flash[TEST_AREA_SIZE];

/** The read that follows a write fails: the read-back of the written slot. */
static bool test_fail_read_after_write;

/** A write has happened since the start of the test. */
static bool test_written;

/**
 * @brief Whether a range lies inside the flash area.
 *
 * @param offset Offset of the first byte.
 * @param length Number of bytes.
 *
 * @retval true  The range is inside the area.
 * @retval false The range starts before the area or ends after it.
 */
static bool test_in_area(off_t offset, size_t length)
{
	return (offset >= 0) && ((size_t)offset <= TEST_AREA_SIZE) &&
	       (length <= (TEST_AREA_SIZE - (size_t)offset));
}

/**
 * @brief Read of the flash area: copies from the page in RAM.
 *
 * @param area Flash area: must be the area of the tests.
 * @param offset Offset of the first byte.
 * @param destination Buffer for the bytes.
 * @param length Number of bytes.
 *
 * @retval 0 Success.
 * @retval -EINVAL Another area, or a range outside the area.
 * @retval -EIO The read-back of a write, when the test makes it fail.
 */
static int test_flash_read(const struct flash_area *area, off_t offset, void *destination,
			   size_t length)
{
	if ((area != &test_area) || !test_in_area(offset, length)) {
		return -EINVAL;
	}
	if (test_fail_read_after_write && test_written) {
		return -EIO;
	}

	memcpy(destination, &test_flash[offset], length);

	return 0;
}

/**
 * @brief Write of the flash area: clears the bits that are clear in the source, as a NOR flash.
 *
 * @param area Flash area: must be the area of the tests.
 * @param offset Offset of the first byte.
 * @param source Bytes to write.
 * @param length Number of bytes.
 *
 * @retval 0 Success.
 * @retval -EINVAL Another area, or a range outside the area.
 */
static int test_flash_write(const struct flash_area *area, off_t offset, const void *source,
			    size_t length)
{
	const uint8_t *bytes = source;

	if ((area != &test_area) || !test_in_area(offset, length)) {
		return -EINVAL;
	}

	for (size_t index = 0U; index < length; index++) {
		test_flash[(size_t)offset + index] &= bytes[index];
	}
	test_written = true;

	return 0;
}

/**
 * @brief Write of the flash area that leaves one bit of the value set: the write does not take.
 *
 * @param area Flash area: must be the area of the tests.
 * @param offset Offset of the first byte.
 * @param source Bytes to write.
 * @param length Number of bytes.
 *
 * @return Result of test_flash_write().
 */
static int test_flash_write_stuck_bit(const struct flash_area *area, off_t offset,
				      const void *source, size_t length)
{
	uint8_t bytes[SECURITY_COUNTER_STORE_SLOT_SIZE];

	zassert_equal(length, sizeof(bytes));
	memcpy(bytes, source, sizeof(bytes));
	bytes[0] |= TEST_STUCK_BIT;

	return test_flash_write(area, offset, bytes, length);
}

/**
 * @brief Store a slot directly in the page, as an earlier write did.
 *
 * @param slot Index of the slot.
 * @param value First word of the slot: the counter value.
 * @param complement Second word of the slot: the complement of the value, or not when the write
 *                   was cut.
 */
static void test_put_slot(uint32_t slot, uint32_t value, uint32_t complement)
{
	const uint32_t words[] = {value, complement};

	memcpy(&test_flash[slot * SECURITY_COUNTER_STORE_SLOT_SIZE], words, sizeof(words));
}

/**
 * @brief Read a slot of the page.
 *
 * @param slot Index of the slot.
 * @param value Set to the first word of the slot.
 * @param complement Set to the second word of the slot.
 */
static void test_get_slot(uint32_t slot, uint32_t *value, uint32_t *complement)
{
	uint32_t words[2];

	memcpy(words, &test_flash[slot * SECURITY_COUNTER_STORE_SLOT_SIZE], sizeof(words));
	*value = words[0];
	*complement = words[1];
}

/**
 * @brief Scan the store and check that it succeeds.
 *
 * @return What the scan found.
 */
static struct security_counter_store_state test_read(void)
{
	struct security_counter_store_state state;

	zassert_ok(security_counter_store_read(&test_area, &state));

	return state;
}

/**
 * @brief Suite setup before each test: an erased page and fakes that use it.
 *
 * @param fixture Unused.
 */
static void security_counter_store_before(void *fixture)
{
	ARG_UNUSED(fixture);

	RESET_FAKE(flash_area_read);
	RESET_FAKE(flash_area_write);
	flash_area_read_fake.custom_fake = test_flash_read;
	flash_area_write_fake.custom_fake = test_flash_write;
	memset(test_flash, TEST_ERASED_BYTE, sizeof(test_flash));
	test_fail_read_after_write = false;
	test_written = false;
}

ZTEST_SUITE(security_counter_store, NULL, NULL, security_counter_store_before, NULL, NULL);

/** @verifies SW-04 */
ZTEST(security_counter_store, test_erased_area_holds_zero_and_every_slot_free)
{
	struct security_counter_store_state state = test_read();

	zassert_equal(state.value, 0U);
	zassert_equal(state.free_slot, 0U);
	zassert_equal(state.slot_count, TEST_SLOT_COUNT);
	zassert_true(security_counter_store_can_take(&state, TEST_COUNTER));
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_raise_writes_the_value_and_its_complement)
{
	uint32_t value;
	uint32_t complement;
	bool raised = false;

	zassert_ok(security_counter_store_raise(&test_area, TEST_COUNTER, &raised));

	zassert_true(raised);
	test_get_slot(0U, &value, &complement);
	zassert_equal(value, TEST_COUNTER);
	zassert_equal(complement, ~TEST_COUNTER);
	zassert_equal(test_read().value, TEST_COUNTER);
	zassert_equal(test_read().free_slot, 1U);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_value_not_higher_writes_nothing)
{
	bool raised = true;

	zassert_ok(security_counter_store_raise(&test_area, TEST_COUNTER, &raised));
	zassert_equal(flash_area_write_fake.call_count, 1U);

	/* A boot of the same image, then an older one that MCUboot checks first */
	zassert_ok(security_counter_store_raise(&test_area, TEST_COUNTER, &raised));
	zassert_false(raised);
	zassert_ok(security_counter_store_raise(&test_area, TEST_COUNTER - 1U, &raised));
	zassert_false(raised);

	zassert_equal(flash_area_write_fake.call_count, 1U, "the counter was written again");
	zassert_equal(test_read().value, TEST_COUNTER);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_zero_on_an_erased_area_writes_nothing)
{
	bool raised = true;

	zassert_ok(security_counter_store_raise(&test_area, 0U, &raised));

	zassert_false(raised);
	zassert_equal(flash_area_write_fake.call_count, 0U);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_each_raise_takes_the_next_slot)
{
	bool raised = false;

	zassert_ok(security_counter_store_raise(&test_area, TEST_COUNTER, &raised));
	zassert_ok(security_counter_store_raise(&test_area, TEST_COUNTER + 1U, &raised));

	zassert_true(raised);
	zassert_equal(test_read().value, TEST_COUNTER + 1U);
	zassert_equal(test_read().free_slot, 2U);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_counter_is_the_highest_valid_value)
{
	test_put_slot(0U, TEST_COUNTER, ~TEST_COUNTER);
	test_put_slot(1U, TEST_COUNTER - 1U, ~(TEST_COUNTER - 1U));

	zassert_equal(test_read().value, TEST_COUNTER);
	zassert_equal(test_read().free_slot, 2U);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_slot_cut_by_a_power_loss_is_ignored)
{
	bool raised = false;

	/* The value was written, the complement was not: the raise did not complete */
	test_put_slot(0U, TEST_COUNTER, ~TEST_COUNTER);
	test_put_slot(1U, TEST_COUNTER + 1U, TEST_ERASED_WORD);

	zassert_equal(test_read().value, TEST_COUNTER);
	zassert_equal(test_read().free_slot, 2U);

	/* The next boot of the image raises the counter again, in the next slot */
	zassert_ok(security_counter_store_raise(&test_area, TEST_COUNTER + 1U, &raised));
	zassert_true(raised);
	zassert_equal(test_read().value, TEST_COUNTER + 1U);
	zassert_equal(test_read().free_slot, 3U);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_scan_ends_at_the_first_erased_slot)
{
	test_put_slot(0U, TEST_COUNTER, ~TEST_COUNTER);
	test_put_slot(2U, TEST_COUNTER + 1U, ~(TEST_COUNTER + 1U));

	zassert_equal(test_read().value, TEST_COUNTER);
	zassert_equal(test_read().free_slot, 1U);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_highest_counter_value_is_stored)
{
	bool raised = false;

	zassert_ok(security_counter_store_raise(&test_area, TEST_COUNTER_MAX, &raised));

	zassert_true(raised);
	zassert_equal(test_read().value, TEST_COUNTER_MAX);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_full_store_refuses_a_higher_value_only)
{
	struct security_counter_store_state state;
	bool raised = true;

	for (uint32_t slot = 0U; slot < TEST_SLOT_COUNT; slot++) {
		test_put_slot(slot, slot + 1U, ~(slot + 1U));
	}
	state = test_read();

	zassert_equal(state.value, TEST_SLOT_COUNT);
	zassert_equal(state.free_slot, TEST_SLOT_COUNT);
	zassert_false(security_counter_store_can_take(&state, TEST_SLOT_COUNT + 1U));
	zassert_true(security_counter_store_can_take(&state, TEST_SLOT_COUNT));
	zassert_equal(security_counter_store_raise(&test_area, TEST_SLOT_COUNT + 1U, &raised),
		      -ENOSPC);
	zassert_false(raised);
	zassert_ok(security_counter_store_raise(&test_area, TEST_SLOT_COUNT, &raised));
	zassert_equal(flash_area_write_fake.call_count, 0U);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_read_error_is_returned)
{
	struct security_counter_store_state state;
	bool raised = true;

	flash_area_read_fake.custom_fake = NULL;
	flash_area_read_fake.return_val = -EIO;

	zassert_equal(security_counter_store_read(&test_area, &state), -EIO);
	zassert_equal(security_counter_store_raise(&test_area, TEST_COUNTER, &raised), -EIO);
	zassert_false(raised);
	zassert_equal(flash_area_write_fake.call_count, 0U);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_write_error_is_returned)
{
	bool raised = true;

	flash_area_write_fake.custom_fake = NULL;
	flash_area_write_fake.return_val = -EIO;

	zassert_equal(security_counter_store_raise(&test_area, TEST_COUNTER, &raised), -EIO);
	zassert_false(raised);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_read_back_error_is_returned)
{
	bool raised = true;

	test_fail_read_after_write = true;

	zassert_equal(security_counter_store_raise(&test_area, TEST_COUNTER, &raised), -EIO);
	zassert_false(raised);
}

/** @verifies SW-04 */
ZTEST(security_counter_store, test_write_that_does_not_take_is_an_error)
{
	bool raised = true;

	flash_area_write_fake.custom_fake = test_flash_write_stuck_bit;

	/* An even value: the stuck bit makes the value read back differ */
	zassert_equal(security_counter_store_raise(&test_area, TEST_COUNTER + 1U, &raised), -EIO);
	zassert_false(raised);
	zassert_equal(test_read().value, 0U, "a slot that does not match its complement counted");
}
