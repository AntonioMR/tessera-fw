/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Version module: hardware-revision straps. See <tessera/version.h>.
 */

#include <errno.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <tessera/version.h>

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(version, CONFIG_TESSERA_VERSION_LOG_LEVEL);

#define VERSION_USER_NODE DT_PATH(zephyr_user)

/* HW_VER_0, HW_VER_1, HW_VER_2, in devicetree order. */
static const struct gpio_dt_spec version_straps[] = {
	DT_FOREACH_PROP_ELEM_SEP(VERSION_USER_NODE, hw_ver_gpios, GPIO_DT_SPEC_GET_BY_IDX, (,))};

BUILD_ASSERT(ARRAY_SIZE(version_straps) == VERSION_HARDWARE_REVISION_STRAP_COUNT,
	     "hw-ver-gpios must list exactly the HW_VER[2:0] straps");

int version_hardware_revision_read(uint8_t *revision)
{
	uint8_t value = 0;

	__ASSERT_NO_MSG(revision != NULL);

	for (size_t index = 0; index < ARRAY_SIZE(version_straps); index++) {
		int result;

		if (!gpio_is_ready_dt(&version_straps[index])) {
			return -ENODEV;
		}

		result = gpio_pin_configure_dt(&version_straps[index], GPIO_INPUT);
		if (result < 0) {
			return result;
		}

		result = gpio_pin_get_dt(&version_straps[index]);
		if (result < 0) {
			return result;
		}

		value |= (uint8_t)(result << index);
	}

	*revision = value;

	return 0;
}

int version_hardware_revision_check(void)
{
	uint8_t revision;
	int result;

	result = version_hardware_revision_read(&revision);
	if (result < 0) {
		LOG_ERR("Cannot read the hardware revision straps (%d)", result);
		return result;
	}

	if (revision != CONFIG_TESSERA_HARDWARE_REVISION) {
		LOG_ERR("Hardware revision %u, image built for revision %u", revision,
			CONFIG_TESSERA_HARDWARE_REVISION);
		return -ENOTSUP;
	}

	LOG_INF("Hardware revision %u", revision);

	return 0;
}
