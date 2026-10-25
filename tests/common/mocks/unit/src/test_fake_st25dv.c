/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Self-test of the fake ST25DV (tests/common/mocks).
 */

#include <errno.h>

#include <zephyr/ztest.h>

#include <tessera/drivers/st25dv.h>
#include <tessera/test/fake_st25dv.h>

static const struct device *const tag = DEVICE_DT_GET(DT_NODELABEL(fake_st25dv));

/* Calls of the GPO callback of the tests, and the user data of the last call. */
static int gpo_calls;
static void *gpo_user_data;

/* GPO callback of the tests. */
static void count_gpo_call(const struct device *dev, void *user_data)
{
	zassert_equal(dev, tag);
	gpo_calls++;
	gpo_user_data = user_data;
}

static void reset_gpo_calls(void *fixture)
{
	ARG_UNUSED(fixture);

	gpo_calls = 0;
	gpo_user_data = NULL;
}

ZTEST(fake_st25dv_api, test_device_is_ready)
{
	zassert_true(device_is_ready(tag));
}

ZTEST(fake_st25dv_api, test_calls_reach_their_fakes)
{
	uint8_t buffer[4] = {0};
	uint8_t value = 0;

	zassert_ok(st25dv_read(tag, 16, buffer, sizeof(buffer)));
	zassert_ok(st25dv_write_configuration(tag, ST25DV_REGISTER_GPO1, ST25DV_GPO1_GPO_EN));
	zassert_ok(st25dv_read_dynamic_register(tag, ST25DV_DYNAMIC_REGISTER_IT_STS, &value));

	zassert_equal(fake_st25dv_read_fake.call_count, 1);
	zassert_equal(fake_st25dv_read_fake.arg0_val, tag);
	zassert_equal(fake_st25dv_read_fake.arg1_val, 16);
	zassert_equal(fake_st25dv_read_fake.arg3_val, sizeof(buffer));
	zassert_equal(fake_st25dv_write_configuration_fake.arg1_val, ST25DV_REGISTER_GPO1);
	zassert_equal(fake_st25dv_write_configuration_fake.arg2_val, ST25DV_GPO1_GPO_EN);
	zassert_equal(fake_st25dv_read_dynamic_register_fake.call_count, 1);
}

ZTEST(fake_st25dv_api, test_return_value_is_injected)
{
	uint8_t buffer[4];

	fake_st25dv_read_fake.return_val = -EBUSY;

	zassert_equal(st25dv_read(tag, 0, buffer, sizeof(buffer)), -EBUSY);
}

ZTEST(fake_st25dv_api, test_trigger_calls_the_stored_gpo_callback)
{
	int context;

	zassert_ok(st25dv_set_gpo_callback(tag, count_gpo_call, &context));

	fake_st25dv_trigger_gpo(tag);

	zassert_equal(gpo_calls, 1);
	zassert_equal(gpo_user_data, &context);
	zassert_equal(fake_st25dv_set_gpo_callback_fake.call_count, 1);
}

ZTEST(fake_st25dv_api, test_trigger_without_callback_does_nothing)
{
	fake_st25dv_trigger_gpo(tag);

	zassert_equal(gpo_calls, 0);
}

ZTEST(fake_st25dv_api, test_reset_forgets_the_gpo_callback)
{
	zassert_ok(st25dv_set_gpo_callback(tag, count_gpo_call, NULL));

	fake_st25dv_reset();
	fake_st25dv_trigger_gpo(tag);

	zassert_equal(gpo_calls, 0);
}

ZTEST_SUITE(fake_st25dv_api, NULL, NULL, reset_gpo_calls, NULL, NULL);
