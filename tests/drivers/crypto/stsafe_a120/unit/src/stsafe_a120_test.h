/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the STSAFE-A120 driver: shared definitions.
 *
 * The fake GPIO and I2C controllers record each change of the supply switch and of RESET, and
 * each I2C transfer, with its time. The tests check the order of the records and the intervals
 * between them.
 */

#ifndef STSAFE_A120_TEST_H_
#define STSAFE_A120_TEST_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>

/** Pin of the supply switch control (SEC_PW_CTRL, active low) on the fake GPIO controller. */
#define STSAFE_A120_TEST_SUPPLY_PIN 17

/** Pin of RESET (SEC_RST, active low) on the fake GPIO controller. */
#define STSAFE_A120_TEST_RESET_PIN 8

/** Supply rise time of the power domain. */
#define STSAFE_A120_TEST_STARTUP_DELAY_US DT_PROP(DT_NODELABEL(stsafe_power), startup_delay_us)

/** Minimum off time of the power domain before a new power-on. */
#define STSAFE_A120_TEST_OFF_ON_DELAY_US DT_PROP(DT_NODELABEL(stsafe_power), off_on_delay_us)

/** Delay from the release of RESET to the first accepted I2C command: tI2C_READY, maximum. */
#define STSAFE_A120_TEST_I2C_READY_TIME_US 20000

/** I2C address of the device. */
#define STSAFE_A120_TEST_ADDRESS DT_REG_ADDR(DT_NODELABEL(stsafe))

/** Largest message recorded by the fake I2C controller. */
#define STSAFE_A120_TEST_MESSAGE_SIZE_MAX 16U

/** Most records in one test. */
#define STSAFE_A120_TEST_RECORDS_MAX 16U

/** Event recorded by the fakes. */
enum stsafe_a120_test_event {
	/** The supply switch was turned on: SEC_PW_CTRL driven low. */
	STSAFE_A120_TEST_SUPPLY_ON,
	/** The supply switch was turned off: SEC_PW_CTRL driven high. */
	STSAFE_A120_TEST_SUPPLY_OFF,
	/** RESET was driven low. */
	STSAFE_A120_TEST_RESET_LOW,
	/** RESET was released: driven high. */
	STSAFE_A120_TEST_RESET_HIGH,
	/** An I2C transfer reached the bus. */
	STSAFE_A120_TEST_I2C_TRANSFER,
};

/** One event and its time. */
struct stsafe_a120_test_record {
	/** Event. */
	enum stsafe_a120_test_event event;
	/** Uptime of the event, in microseconds. */
	int64_t time_us;
};

/** Last I2C message seen by the fake I2C controller. */
struct stsafe_a120_test_message {
	/** Target address. */
	uint16_t address;
	/** Number of messages of the transfer. */
	uint8_t message_count;
	/** Flags of the first message. */
	uint8_t flags;
	/** Length of the first message. */
	uint32_t length;
	/** Data of the first message: written by the driver, or returned by the fake. */
	uint8_t data[STSAFE_A120_TEST_MESSAGE_SIZE_MAX];
};

/** Records of the current test, in order. */
extern struct stsafe_a120_test_record stsafe_a120_test_records[STSAFE_A120_TEST_RECORDS_MAX];

/** Number of records of the current test. */
extern size_t stsafe_a120_test_record_count;

/** Last I2C message. */
extern struct stsafe_a120_test_message stsafe_a120_test_last_message;

/** Data returned by the fake I2C controller for a read message. */
extern uint8_t stsafe_a120_test_read_data[STSAFE_A120_TEST_MESSAGE_SIZE_MAX];

/** Driver instance under test. */
static const struct device *const stsafe_a120_test_device = DEVICE_DT_GET(DT_NODELABEL(stsafe));

/**
 * @brief Make the writes of a pin of the fake GPIO controller fail with -EIO.
 *
 * The pin keeps its level. Cleared after each test.
 *
 * @param pin Pin of the fake GPIO controller.
 */
void stsafe_a120_test_fail_pin(gpio_pin_t pin);

/**
 * @brief Check the events recorded so far.
 *
 * @param expected Expected events, in order.
 * @param count Number of expected events.
 */
void stsafe_a120_test_assert_events(const enum stsafe_a120_test_event *expected, size_t count);

/**
 * @brief Interval between two records.
 *
 * @param first Index of the earlier record.
 * @param second Index of the later record.
 *
 * @return Time from the first record to the second, in microseconds.
 */
int64_t stsafe_a120_test_interval_us(size_t first, size_t second);

/**
 * @brief Suite setup before each test: empty records, the fakes record and succeed.
 *
 * @param fixture Unused.
 */
void stsafe_a120_test_reset(void *fixture);

/**
 * @brief Suite teardown after each test: release the power references a failed test kept.
 *
 * @param fixture Unused.
 */
void stsafe_a120_test_release(void *fixture);

#endif /* STSAFE_A120_TEST_H_ */
