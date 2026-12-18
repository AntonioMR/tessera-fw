/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the store of the first valid verification key of MCUboot
 * (lib/bootloader/key_revocation), over the monotonic store (lib/bootloader/monotonic_store).
 *
 * The flash area is a page in RAM behind fakes of the flash map, with the semantics of the NOR
 * flash of the nRF52840: an erased byte is 0xFF and a write only clears bits. The tests write
 * slots directly into the page to stand for earlier revocations, power losses included.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/fff.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "key_revocation_store.h"
#include "monotonic_store.h"

/** Size of the flash area: one page of the nRF52840, as the partition of the board. */
#define TEST_AREA_SIZE 4096U

/** Content of an erased byte of the flash. */
#define TEST_ERASED_BYTE 0xFFU

/** Content of an erased 4-byte word of the flash. */
#define TEST_ERASED_WORD 0xFFFFFFFFU

/** Verification keys of MCUboot: the signing key and two reserve keys. */
#define TEST_KEY_COUNT 3U

/** Index of the signing key. */
#define TEST_SIGNING_KEY 0U

/** Index of the first reserve key. */
#define TEST_FIRST_RESERVE_KEY 1U

/** Index of the second reserve key, the last key. */
#define TEST_SECOND_RESERVE_KEY 2U

/* Fakes of the flash map, under their own names: the linker takes them. */
FAKE_VALUE_FUNC(int, flash_area_read, const struct flash_area *, off_t, void *, size_t);
FAKE_VALUE_FUNC(int, flash_area_write, const struct flash_area *, off_t, const void *, size_t);

/** Flash area of the tests: only its size is read. */
static const struct flash_area test_area = {.fa_size = TEST_AREA_SIZE};

/** Content of the flash area. */
static uint8_t test_flash[TEST_AREA_SIZE];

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
 */
static int test_flash_read(const struct flash_area *area, off_t offset, void *destination,
			   size_t length)
{
	if ((area != &test_area) || !test_in_area(offset, length)) {
		return -EINVAL;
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

	return 0;
}

/**
 * @brief Store a slot directly in the page, as an earlier revocation did.
 *
 * @param slot Index of the slot.
 * @param value First word of the slot: the index of the first valid key.
 * @param complement Second word of the slot: the complement of the value, or not when the write
 *                   was cut.
 */
static void test_put_slot(uint32_t slot, uint32_t value, uint32_t complement)
{
	const uint32_t words[] = {value, complement};

	memcpy(&test_flash[slot * MONOTONIC_STORE_SLOT_SIZE], words, sizeof(words));
}

/**
 * @brief Read the first valid key and check that the read succeeds.
 *
 * @return Index of the first valid key.
 */
static uint32_t test_first_valid_key(void)
{
	uint32_t first_valid_key = TEST_ERASED_WORD;

	zassert_ok(key_revocation_read_first_valid_key(&test_area, &first_valid_key));

	return first_valid_key;
}

/**
 * @brief Suite setup before each test: an erased page and fakes that use it.
 *
 * @param fixture Unused.
 */
static void key_revocation_store_before(void *fixture)
{
	ARG_UNUSED(fixture);

	RESET_FAKE(flash_area_read);
	RESET_FAKE(flash_area_write);
	flash_area_read_fake.custom_fake = test_flash_read;
	flash_area_write_fake.custom_fake = test_flash_write;
	memset(test_flash, TEST_ERASED_BYTE, sizeof(test_flash));
}

ZTEST_SUITE(key_revocation_store, NULL, NULL, key_revocation_store_before, NULL, NULL);

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_erased_area_leaves_every_key_valid)
{
	uint32_t first_valid_key = test_first_valid_key();

	zassert_equal(first_valid_key, TEST_SIGNING_KEY);
	for (uint32_t key = 0U; key < TEST_KEY_COUNT; key++) {
		zassert_true(key_revocation_key_is_valid(first_valid_key, key), "key %u", key);
	}
}

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_keys_before_the_first_valid_key_are_revoked)
{
	zassert_false(key_revocation_key_is_valid(TEST_FIRST_RESERVE_KEY, TEST_SIGNING_KEY));
	zassert_true(key_revocation_key_is_valid(TEST_FIRST_RESERVE_KEY, TEST_FIRST_RESERVE_KEY));
	zassert_true(key_revocation_key_is_valid(TEST_FIRST_RESERVE_KEY, TEST_SECOND_RESERVE_KEY));
}

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_reserve_key_revokes_the_signing_key)
{
	bool revoked = false;

	zassert_ok(key_revocation_revoke_keys_before(&test_area, TEST_FIRST_RESERVE_KEY,
						     TEST_KEY_COUNT, &revoked));

	zassert_true(revoked);
	zassert_equal(test_first_valid_key(), TEST_FIRST_RESERVE_KEY);
	zassert_equal(flash_area_write_fake.call_count, 1U);
}

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_signing_key_revokes_nothing_and_writes_nothing)
{
	bool revoked = true;

	zassert_ok(key_revocation_revoke_keys_before(&test_area, TEST_SIGNING_KEY, TEST_KEY_COUNT,
						     &revoked));

	zassert_false(revoked);
	zassert_equal(flash_area_write_fake.call_count, 0U, "a boot with the signing key wrote");
	zassert_equal(test_first_valid_key(), TEST_SIGNING_KEY);
}

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_first_valid_key_again_writes_nothing)
{
	bool revoked = true;

	test_put_slot(0U, TEST_FIRST_RESERVE_KEY, ~TEST_FIRST_RESERVE_KEY);

	zassert_ok(key_revocation_revoke_keys_before(&test_area, TEST_FIRST_RESERVE_KEY,
						     TEST_KEY_COUNT, &revoked));

	zassert_false(revoked);
	zassert_equal(flash_area_write_fake.call_count, 0U, "each boot wrote the same key again");
}

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_revocation_never_goes_back)
{
	bool revoked = true;

	test_put_slot(0U, TEST_SECOND_RESERVE_KEY, ~TEST_SECOND_RESERVE_KEY);

	zassert_ok(key_revocation_revoke_keys_before(&test_area, TEST_FIRST_RESERVE_KEY,
						     TEST_KEY_COUNT, &revoked));

	zassert_false(revoked);
	zassert_equal(flash_area_write_fake.call_count, 0U);
	zassert_equal(test_first_valid_key(), TEST_SECOND_RESERVE_KEY);
	zassert_false(key_revocation_key_is_valid(test_first_valid_key(), TEST_FIRST_RESERVE_KEY));
}

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_each_revocation_takes_the_next_slot)
{
	bool revoked = false;

	zassert_ok(key_revocation_revoke_keys_before(&test_area, TEST_FIRST_RESERVE_KEY,
						     TEST_KEY_COUNT, &revoked));
	zassert_ok(key_revocation_revoke_keys_before(&test_area, TEST_SECOND_RESERVE_KEY,
						     TEST_KEY_COUNT, &revoked));

	zassert_true(revoked);
	zassert_equal(test_first_valid_key(), TEST_SECOND_RESERVE_KEY);
	zassert_equal(flash_area_write_fake.call_count, 2U);
}

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_key_past_the_last_key_is_refused_without_a_write)
{
	bool revoked = true;

	/* A first valid key past the last key would revoke them all: no image would boot again */
	zassert_equal(key_revocation_revoke_keys_before(&test_area, TEST_KEY_COUNT, TEST_KEY_COUNT,
							&revoked),
		      -EINVAL);

	zassert_false(revoked);
	zassert_equal(flash_area_write_fake.call_count, 0U);
	zassert_equal(test_first_valid_key(), TEST_SIGNING_KEY);
}

/** @verifies FW-24 */
ZTEST(key_revocation_store, test_revocation_cut_by_a_power_loss_is_done_again)
{
	bool revoked = false;

	/* The index was written, the complement was not: the revocation did not complete */
	test_put_slot(0U, TEST_FIRST_RESERVE_KEY, TEST_ERASED_WORD);

	zassert_equal(test_first_valid_key(), TEST_SIGNING_KEY);
	zassert_true(key_revocation_key_is_valid(test_first_valid_key(), TEST_SIGNING_KEY));

	/* The next boot of the application revokes again, in the next slot */
	zassert_ok(key_revocation_revoke_keys_before(&test_area, TEST_FIRST_RESERVE_KEY,
						     TEST_KEY_COUNT, &revoked));
	zassert_true(revoked);
	zassert_equal(test_first_valid_key(), TEST_FIRST_RESERVE_KEY);
}

ZTEST(key_revocation_store, test_read_error_is_returned)
{
	uint32_t first_valid_key = TEST_ERASED_WORD;
	bool revoked = true;

	RESET_FAKE(flash_area_read);
	flash_area_read_fake.return_val = -EIO;

	zassert_equal(key_revocation_read_first_valid_key(&test_area, &first_valid_key), -EIO);
	zassert_equal(first_valid_key, TEST_ERASED_WORD, "the key was changed on an error");
	zassert_equal(key_revocation_revoke_keys_before(&test_area, TEST_FIRST_RESERVE_KEY,
							TEST_KEY_COUNT, &revoked),
		      -EIO);
	zassert_false(revoked);
}

ZTEST(key_revocation_store, test_write_error_is_returned)
{
	bool revoked = true;

	RESET_FAKE(flash_area_write);
	flash_area_write_fake.return_val = -EIO;

	zassert_equal(key_revocation_revoke_keys_before(&test_area, TEST_FIRST_RESERVE_KEY,
							TEST_KEY_COUNT, &revoked),
		      -EIO);
	zassert_false(revoked);
}
