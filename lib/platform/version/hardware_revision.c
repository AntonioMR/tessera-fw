/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup version
 * @brief Version module: hardware-revision straps.
 *
 * See <tessera/version.h>.
 */

#include <errno.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>

#include <tessera/version.h>

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(version, CONFIG_TESSERA_VERSION_LOG_LEVEL);

/** The devicetree "zephyr,user" node, which lists the straps in its "hw-ver-gpios" property. */
#define VERSION_USER_NODE DT_PATH(zephyr_user)

/** Hardware-revision straps: HW_VER_0, HW_VER_1, HW_VER_2, in devicetree order. */
static const struct gpio_dt_spec version_straps[] = {
	DT_FOREACH_PROP_ELEM_SEP(VERSION_USER_NODE, hw_ver_gpios, GPIO_DT_SPEC_GET_BY_IDX, (,))};

BUILD_ASSERT(ARRAY_SIZE(version_straps) == VERSION_HARDWARE_REVISION_STRAP_COUNT,
	     "hw-ver-gpios must list exactly the HW_VER[2:0] straps");

/** Strap value of the last successful read. Written once at Init, read from any thread. */
static atomic_t version_last_revision;

/** Whether the straps have been read successfully. */
static atomic_t version_revision_known;

/**
 * @brief Read the straps, each configured as an input first.
 *
 * @param[out] value Strap value, HW_VER_0 in bit 0.
 *
 * @retval 0       Success.
 * @retval -ENODEV A strap GPIO controller is not ready.
 * @retval <0      Error from the GPIO driver.
 */
static int version_read_straps(uint8_t *value)
{
	*value = 0;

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

		*value |= (uint8_t)(result << index);
	}

	return 0;
}

/**
 * @brief Disconnect the straps: input buffers off. A strap that cannot be disconnected only
 * keeps its input buffer, so errors are ignored.
 */
static void version_disconnect_straps(void)
{
	for (size_t index = 0; index < ARRAY_SIZE(version_straps); index++) {
		if (gpio_is_ready_dt(&version_straps[index])) {
			(void)gpio_pin_configure_dt(&version_straps[index], GPIO_DISCONNECTED);
		}
	}
}

/**
 * @brief Read the hardware revision from the HW_VER[2:0] straps.
 *
 * The straps are inputs only during the read: they are disconnected afterwards, also on error,
 * so that their input buffers stay off.
 *
 * @param[out] revision Strap value, HW_VER_0 in bit 0.
 *
 * @retval 0       Success.
 * @retval -ENODEV A strap GPIO controller is not ready.
 * @retval <0      Error from the GPIO driver.
 */
int version_hardware_revision_read(uint8_t *revision)
{
	uint8_t value;
	int result;

	__ASSERT_NO_MSG(revision != NULL);

	result = version_read_straps(&value);
	version_disconnect_straps();
	if (result < 0) {
		return result;
	}

	*revision = value;
	(void)atomic_set(&version_last_revision, value);
	(void)atomic_set(&version_revision_known, 1);

	return 0;
}

/**
 * @brief Check that the board matches the hardware revision the image was built for.
 *
 * Compares the straps with CONFIG_TESSERA_HARDWARE_REVISION. A failed check is a
 * self-test failure.
 *
 * @retval 0        The board revision matches.
 * @retval -ENOTSUP The board revision differs from the image revision.
 * @retval <0       The straps cannot be read (see version_hardware_revision_read()).
 */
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

/**
 * @brief Get the hardware revision of the last successful read of the straps.
 *
 * The straps are read by version_hardware_revision_read() and version_hardware_revision_check(),
 * which the self-test of Init calls: this function does not touch them.
 *
 * @param[out] revision Strap value, HW_VER_0 in bit 0.
 *
 * @retval 0        Success.
 * @retval -ENODATA The straps have not been read yet.
 */
int version_hardware_revision_get(uint8_t *revision)
{
	__ASSERT_NO_MSG(revision != NULL);

	if (atomic_get(&version_revision_known) == 0) {
		return -ENODATA;
	}

	*revision = (uint8_t)atomic_get(&version_last_revision);

	return 0;
}
