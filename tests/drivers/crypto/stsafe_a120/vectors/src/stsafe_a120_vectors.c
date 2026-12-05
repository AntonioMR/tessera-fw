/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Vectors of the STSAFE-A120 (tests/vectors/stsafe_a120/), replayed on the I2C bus of the
 * secure element.
 *
 * The tests are generated from the vector files at build time. This file gives the device under
 * test: the bus of the stsafe devicetree node, the supply switch control of its power domain and
 * its RESET line. The node is the emulator on native_sim, the Renode model on the board in
 * Renode, and the secure element on a prototype.
 */

#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/ztest.h>

#include <device_vectors.h>

/** Devicetree node of the secure element. */
#define STSAFE_A120_VECTORS_NODE DT_NODELABEL(stsafe)

/** Devicetree node of its power domain: the supply switch. */
#define STSAFE_A120_VECTORS_SUPPLY_NODE DT_PHANDLE(STSAFE_A120_VECTORS_NODE, power_domains)

/** Control lines named in tests/vectors/stsafe_a120/device.yaml. */
static const struct device_vector_line stsafe_a120_vectors_lines[] = {
	{
		.name = "supply",
		.gpio = GPIO_DT_SPEC_GET(STSAFE_A120_VECTORS_SUPPLY_NODE, enable_gpios),
	},
	{
		.name = "reset",
		.gpio = GPIO_DT_SPEC_GET(STSAFE_A120_VECTORS_NODE, reset_gpios),
	},
};

const struct device_vector_target device_vectors_target = {
	.bus = DEVICE_DT_GET(DT_BUS(STSAFE_A120_VECTORS_NODE)),
	.lines = stsafe_a120_vectors_lines,
	.line_count = ARRAY_SIZE(stsafe_a120_vectors_lines),
};

ZTEST_SUITE(stsafe_a120_vectors, NULL, NULL, NULL, NULL, NULL);
