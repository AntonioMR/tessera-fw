/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Test support shared by every Ztest suite.
 *
 * Defines the FFF globals once, so suites never use DEFINE_FFF_GLOBALS, and resets
 * the shared fakes and the FFF call history before each test.
 */

#include <zephyr/fff.h>
#include <zephyr/ztest.h>

#ifdef CONFIG_TESSERA_FAKE_BOOTLOADER_SLOTS
#include <tessera/test/fake_bootloader_slots.h>
#endif
#ifdef CONFIG_TESSERA_FAKE_GPIO
#include <tessera/test/fake_gpio.h>
#endif
#ifdef CONFIG_TESSERA_FAKE_I2C
#include <tessera/test/fake_i2c.h>
#endif
#ifdef CONFIG_TESSERA_FAKE_ST25DV
#include <tessera/test/fake_st25dv.h>
#endif
#ifdef CONFIG_TESSERA_TEST_SECURITY_LOG_REPORTS
#include <tessera/test/security_log_reports.h>
#endif

DEFINE_FFF_GLOBALS;

static void test_common_reset_shared_fakes(const struct ztest_unit_test *test, void *fixture)
{
	ARG_UNUSED(test);
	ARG_UNUSED(fixture);

#ifdef CONFIG_TESSERA_FAKE_BOOTLOADER_SLOTS
	fake_bootloader_slots_reset();
#endif
#ifdef CONFIG_TESSERA_FAKE_GPIO
	fake_gpio_reset();
#endif
#ifdef CONFIG_TESSERA_FAKE_I2C
	fake_i2c_reset();
#endif
#ifdef CONFIG_TESSERA_FAKE_ST25DV
	fake_st25dv_reset();
#endif
#ifdef CONFIG_TESSERA_TEST_SECURITY_LOG_REPORTS
	test_security_log_reports_reset();
#endif
	FFF_RESET_HISTORY();
}

ZTEST_RULE(test_common_shared_fakes, test_common_reset_shared_fakes, NULL);
