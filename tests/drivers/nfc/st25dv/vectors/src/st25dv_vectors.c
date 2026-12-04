/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Vectors of the ST25DV (tests/vectors/st25dv/), replayed on the I2C bus of the tag.
 *
 * The tests are generated from the vector files at build time. This file gives the device under
 * test: the bus and the low-power-down line of the st25dv devicetree node, which is the emulator
 * on native_sim, the Renode model on the board in Renode, and the tag on a prototype.
 */

#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/ztest.h>

#include <device_vectors.h>

/** Devicetree node of the tag. */
#define ST25DV_VECTORS_NODE DT_NODELABEL(st25dv)

/** Control lines named in tests/vectors/st25dv/device.yaml. */
static const struct device_vector_line st25dv_vectors_lines[] = {
	{
		.name = "low_power_down",
		.gpio = GPIO_DT_SPEC_GET(ST25DV_VECTORS_NODE, lpd_gpios),
	},
};

const struct device_vector_target device_vectors_target = {
	.bus = DEVICE_DT_GET(DT_BUS(ST25DV_VECTORS_NODE)),
	.lines = st25dv_vectors_lines,
	.line_count = ARRAY_SIZE(st25dv_vectors_lines),
};

ZTEST_SUITE(st25dv_vectors, NULL, NULL, NULL, NULL, NULL);
