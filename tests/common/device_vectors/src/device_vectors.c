/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Replay of device test vectors on an I2C bus: the steps of device_vectors.h.
 */

#include <string.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <device_vectors.h>

/** Bytes read by the running step. */
static uint8_t device_vectors_read_buffer[DEVICE_VECTORS_READ_SIZE_MAX];

/** Bytes written by the running step, copied to RAM (see DEVICE_VECTORS_WRITE_SIZE_MAX). */
static uint8_t device_vectors_write_buffer[DEVICE_VECTORS_WRITE_SIZE_MAX];

/** Buffer of the address-only transfers, which send no byte of it. */
static const uint8_t device_vectors_no_data;

/**
 * @brief Find a control line of the device under test by its name.
 *
 * @param name Name of the line.
 *
 * @return GPIO of the line, or NULL if the target has no line of that name.
 */
static const struct gpio_dt_spec *device_vectors_find_line(const char *name)
{
	for (size_t index = 0; index < device_vectors_target.line_count; index++) {
		if (strcmp(device_vectors_target.lines[index].name, name) == 0) {
			return &device_vectors_target.lines[index].gpio;
		}
	}

	return NULL;
}

/**
 * @brief Assert that a transfer was acknowledged, or not, as the step expects.
 *
 * @param vector Running vector.
 * @param index Index of the step.
 * @param result Result of the transfer: 0 when the device acknowledged it.
 */
static void device_vectors_check_outcome(const struct device_vector *vector, size_t index,
					 int result)
{
	const struct device_vector_step *step = &vector->steps[index];

	zassert_equal(result == 0, step->acknowledged,
		      "%s, step %zu: transfer to 0x%02x %s (%d), expected %s", vector->name, index,
		      step->address, (result == 0) ? "acknowledged" : "not acknowledged", result,
		      step->acknowledged ? "acknowledged" : "not acknowledged");
}

/**
 * @brief Assert that the bytes read match the expected bytes under their mask.
 *
 * @param vector Running vector.
 * @param index Index of the step.
 */
static void device_vectors_check_data(const struct device_vector *vector, size_t index)
{
	const struct device_vector_step *step = &vector->steps[index];

	for (size_t position = 0; position < step->read_length; position++) {
		uint8_t mask = step->expected_mask[position];
		uint8_t actual = device_vectors_read_buffer[position];
		uint8_t expected = step->expected_data[position];

		zassert_equal(actual & mask, expected & mask,
			      "%s, step %zu: byte %zu is 0x%02x, expected 0x%02x (mask 0x%02x)",
			      vector->name, index, position, actual, expected, mask);
	}
}

/**
 * @brief Drive a control line of the device under test to its active or inactive level.
 *
 * The line is configured as an output on each step, so that it is driven whatever its
 * configuration before.
 *
 * @param vector Running vector.
 * @param index Index of the step.
 */
static void device_vectors_drive_line(const struct device_vector *vector, size_t index)
{
	const struct device_vector_step *step = &vector->steps[index];
	const struct gpio_dt_spec *gpio = device_vectors_find_line(step->line);
	int result;

	zassert_not_null(gpio, "%s, step %zu: the suite has no line %s", vector->name, index,
			 step->line);
	zassert_true(gpio_is_ready_dt(gpio), "%s, step %zu: GPIO of line %s not ready",
		     vector->name, index, step->line);
	result = gpio_pin_configure_dt(gpio, step->line_active ? GPIO_OUTPUT_ACTIVE
							       : GPIO_OUTPUT_INACTIVE);
	zassert_ok(result, "%s, step %zu: line %s not driven (%d)", vector->name, index, step->line,
		   result);
}

/**
 * @brief Send the address only until the device acknowledges it, and assert that it does within
 * the time of the step.
 *
 * @param vector Running vector.
 * @param index Index of the step.
 */
static void device_vectors_wait_until_ready(const struct device_vector *vector, size_t index)
{
	const struct device_vector_step *step = &vector->steps[index];
	k_timepoint_t deadline = sys_timepoint_calc(K_USEC(step->wait_us));
	int result;

	while (true) {
		result = i2c_write(device_vectors_target.bus, &device_vectors_no_data, 0,
				   step->address);
		if (result == 0) {
			return;
		}
		zassert_false(sys_timepoint_expired(deadline),
			      "%s, step %zu: 0x%02x not acknowledged within %u us (%d)",
			      vector->name, index, step->address, step->wait_us, result);
		k_sleep(K_USEC(DEVICE_VECTORS_READY_POLL_INTERVAL_US));
	}
}

/**
 * @brief Run one step of a vector and assert its outcome.
 *
 * @param vector Running vector.
 * @param index Index of the step.
 */
static void device_vectors_run_step(const struct device_vector *vector, size_t index)
{
	const struct device_vector_step *step = &vector->steps[index];
	const struct device *bus = device_vectors_target.bus;
	int result;

	zassert_true(step->read_length <= sizeof(device_vectors_read_buffer),
		     "%s, step %zu: read of %zu bytes", vector->name, index, step->read_length);
	zassert_true(step->write_length <= sizeof(device_vectors_write_buffer),
		     "%s, step %zu: write of %zu bytes", vector->name, index, step->write_length);
	if (step->write_length > 0U) {
		memcpy(device_vectors_write_buffer, step->write_data, step->write_length);
	}

	switch (step->type) {
	case DEVICE_VECTOR_STEP_WRITE:
		result = i2c_write(bus, device_vectors_write_buffer, step->write_length,
				   step->address);
		device_vectors_check_outcome(vector, index, result);
		break;
	case DEVICE_VECTOR_STEP_READ:
		result =
			i2c_read(bus, device_vectors_read_buffer, step->read_length, step->address);
		device_vectors_check_outcome(vector, index, result);
		if (result == 0) {
			device_vectors_check_data(vector, index);
		}
		break;
	case DEVICE_VECTOR_STEP_WRITE_READ:
		result = i2c_write_read(bus, step->address, device_vectors_write_buffer,
					step->write_length, device_vectors_read_buffer,
					step->read_length);
		device_vectors_check_outcome(vector, index, result);
		if (result == 0) {
			device_vectors_check_data(vector, index);
		}
		break;
	case DEVICE_VECTOR_STEP_PROBE:
		result = i2c_write(bus, &device_vectors_no_data, 0, step->address);
		device_vectors_check_outcome(vector, index, result);
		break;
	case DEVICE_VECTOR_STEP_READY:
		device_vectors_wait_until_ready(vector, index);
		break;
	case DEVICE_VECTOR_STEP_WAIT:
		k_sleep(K_USEC(step->wait_us));
		break;
	case DEVICE_VECTOR_STEP_LINE:
		device_vectors_drive_line(vector, index);
		break;
	default:
		zassert_unreachable("%s, step %zu: unknown step type %d", vector->name, index,
				    (int)step->type);
		break;
	}
}

/**
 * @brief Run the steps of a vector on the device under test, and assert the outcome of each.
 *
 * @param vector Vector to run.
 */
void device_vectors_run(const struct device_vector *vector)
{
	if (vector->requires_factory_state &&
	    !IS_ENABLED(CONFIG_TESSERA_DEVICE_VECTORS_FACTORY_STATE)) {
		ztest_test_skip();
	}

	zassert_true(device_is_ready(device_vectors_target.bus), "I2C bus of the device not ready");
	for (size_t index = 0; index < vector->step_count; index++) {
		device_vectors_run_step(vector, index);
	}
}
