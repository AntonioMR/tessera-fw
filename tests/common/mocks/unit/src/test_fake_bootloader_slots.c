/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Self-test of the fake bootloader slots driver (tests/common/mocks).
 */

#include <errno.h>

#include <zephyr/ztest.h>

#include <tessera/drivers/bootloader_slots.h>
#include <tessera/test/fake_bootloader_slots.h>

/** Offset of the code read by the tests. */
#define TEST_CODE_OFFSET 0x100U

static const struct device *const slots = DEVICE_DT_GET(DT_NODELABEL(fake_bootloader_slots));

ZTEST(fake_bootloader_slots_api, test_device_is_ready)
{
	zassert_true(device_is_ready(slots));
}

ZTEST(fake_bootloader_slots_api, test_calls_reach_their_fakes)
{
	struct bootloader_slots_state state;
	uint8_t code[4];

	zassert_ok(bootloader_slots_read(slots, &state));
	zassert_ok(bootloader_slots_read_code(slots, BOOTLOADER_SLOTS_S1, TEST_CODE_OFFSET, code,
					      sizeof(code)));

	zassert_equal(fake_bootloader_slots_read_fake.call_count, 1);
	zassert_equal(fake_bootloader_slots_read_fake.arg0_val, slots);
	zassert_equal(fake_bootloader_slots_read_fake.arg1_val, &state);
	zassert_equal(fake_bootloader_slots_read_code_fake.call_count, 1);
	zassert_equal(fake_bootloader_slots_read_code_fake.arg1_val, BOOTLOADER_SLOTS_S1);
	zassert_equal(fake_bootloader_slots_read_code_fake.arg2_val, TEST_CODE_OFFSET);
	zassert_equal(fake_bootloader_slots_read_code_fake.arg4_val, sizeof(code));
}

ZTEST(fake_bootloader_slots_api, test_return_value_is_injected)
{
	struct bootloader_slots_state state;

	fake_bootloader_slots_read_fake.return_val = -EIO;

	zassert_equal(bootloader_slots_read(slots, &state), -EIO);
}

ZTEST(fake_bootloader_slots_api, test_reset_restores_the_defaults)
{
	struct bootloader_slots_state state;

	fake_bootloader_slots_read_fake.return_val = -EIO;
	fake_bootloader_slots_reset();

	zassert_ok(bootloader_slots_read(slots, &state));
	zassert_equal(fake_bootloader_slots_read_fake.call_count, 1);
}

ZTEST_SUITE(fake_bootloader_slots_api, NULL, NULL, NULL, NULL, NULL);
