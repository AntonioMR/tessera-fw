/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Replay of device test vectors on an I2C bus.
 *
 * The vectors of a device live in tests/vectors/<device>/ as YAML files (format in
 * tests/vectors/README.md). The build turns them into a C file with one Ztest test per vector
 * (scripts/generate_device_vectors.py, device_vectors.cmake). Each test runs the setup steps of
 * the device, then the steps of its vector, with device_vectors_run().
 *
 * The same suite runs against the emulator of the device on native_sim, against its Renode
 * model on tessera/nrf52840, and against the device itself on a prototype: the transfers go
 * through the I2C driver of the target and the control lines through its GPIO driver.
 *
 * The suite defines device_vectors_target: the bus of the device and its control lines.
 */

#ifndef TESSERA_TESTS_DEVICE_VECTORS_H_
#define TESSERA_TESTS_DEVICE_VECTORS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>

/** Largest number of bytes that one step reads. */
#define DEVICE_VECTORS_READ_SIZE_MAX 1024U

/**
 * Largest number of bytes that one step writes. The bytes are copied to RAM before the transfer:
 * the EasyDMA of the nRF52840 TWIM reads RAM only, and the I2C driver copies a buffer held in
 * flash to its concatenation buffer, which is much smaller.
 */
#define DEVICE_VECTORS_WRITE_SIZE_MAX 1024U

/** Interval between the address-only transfers of a ready step. */
#define DEVICE_VECTORS_READY_POLL_INTERVAL_US 100U

/** Type of a vector step. */
enum device_vector_step_type {
	/** Write bytes in one transfer, acknowledged or not as expected. */
	DEVICE_VECTOR_STEP_WRITE,
	/** Read bytes in one transfer and compare them with the expected bytes. */
	DEVICE_VECTOR_STEP_READ,
	/** Write bytes, read after a repeated start, and compare with the expected bytes. */
	DEVICE_VECTOR_STEP_WRITE_READ,
	/** Send the address only (a write of no byte), acknowledged or not as expected. */
	DEVICE_VECTOR_STEP_PROBE,
	/**
	 * Send the address only until the device acknowledges it, for at most wait_us: the device
	 * is ready, whatever an earlier vector left running (a write cycle, for example).
	 */
	DEVICE_VECTOR_STEP_READY,
	/** Wait. */
	DEVICE_VECTOR_STEP_WAIT,
	/** Drive a control line of the device to its active or inactive level. */
	DEVICE_VECTOR_STEP_LINE,
};

/** Step of a vector. The fields that a type does not use are zero. */
struct device_vector_step {
	/** Type of the step. */
	enum device_vector_step_type type;
	/** I2C address of the transfer. */
	uint16_t address;
	/** Bytes to write. */
	const uint8_t *write_data;
	/** Number of bytes to write, at most DEVICE_VECTORS_WRITE_SIZE_MAX. */
	size_t write_length;
	/** Expected bytes of a read. */
	const uint8_t *expected_data;
	/** Bits of each expected byte that must match: 0x00 for a byte that may take any value. */
	const uint8_t *expected_mask;
	/** Number of bytes to read, at most DEVICE_VECTORS_READ_SIZE_MAX. */
	size_t read_length;
	/** Expected outcome of a transfer: acknowledged (success) or not (error). */
	bool acknowledged;
	/** Time to wait, or longest wait of a ready step, in microseconds. */
	uint32_t wait_us;
	/** Name of the control line to drive. */
	const char *line;
	/** Drive the line to its active level, as the devicetree flags define it. */
	bool line_active;
};

/** Named sequence of steps. */
struct device_vector {
	/** Name of the vector, for the failure messages. */
	const char *name;
	/** The vector expects the device in its factory state: configuration, password, memory. */
	bool requires_factory_state;
	/** Steps, run in order. */
	const struct device_vector_step *steps;
	/** Number of steps. */
	size_t step_count;
};

/** Control line of the device under test. */
struct device_vector_line {
	/** Name of the line, as tests/vectors/<device>/device.yaml declares it. */
	const char *name;
	/** GPIO of the line, with the flags of the devicetree. */
	struct gpio_dt_spec gpio;
};

/** Device under test: its I2C bus and its control lines. */
struct device_vector_target {
	/** I2C bus of the device. */
	const struct device *bus;
	/** Control lines. */
	const struct device_vector_line *lines;
	/** Number of control lines. */
	size_t line_count;
};

/** Device under test, defined by the suite. */
extern const struct device_vector_target device_vectors_target;

/**
 * @brief Run the steps of a vector on the device under test, and assert the outcome of each.
 *
 * A vector that expects the factory state of the device is skipped unless
 * CONFIG_TESSERA_DEVICE_VECTORS_FACTORY_STATE is set.
 *
 * @param vector Vector to run.
 */
void device_vectors_run(const struct device_vector *vector);

#endif /* TESSERA_TESTS_DEVICE_VECTORS_H_ */
