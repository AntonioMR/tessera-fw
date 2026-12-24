/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief LED service, internal: the patterns of LED-2 and their timing.
 *
 * Pure functions: no clock, no timer. A pattern is a list of steps, each a level of LED-2 held
 * for a duration, played once (a one-shot) or repeated. A steady pattern is one step without a
 * duration: its level holds until the pattern changes. The error-code pattern is generated from
 * its error code N.
 *
 * led_pattern_position_get() gives the level of a pattern at a time and the start of its next
 * step, from the time the pattern started. The caller schedules its timer at that absolute time,
 * so the steps never drift, however late the timer runs.
 */

#ifndef TESSERA_LED_PATTERN_H_
#define TESSERA_LED_PATTERN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Duration of the step of a steady pattern: the level holds until the pattern changes. */
#define LED_PATTERN_STEADY_DURATION_MS 0U

/** Next step of a pattern whose level no longer changes: steady, or a one-shot that ended. */
#define LED_PATTERN_NO_NEXT_STEP INT64_MAX

/** Pattern of LED-2. */
enum led_pattern_identifier {
	/** Off: idle, Init, or a transient state once quiesced. Steady. */
	LED_PATTERN_OFF,
	/** Error-code pattern of an error code N. Repeated. */
	LED_PATTERN_ERROR,
	/** Bootloader / DFU: 500 ms on, 1500 ms off. Repeated. */
	LED_PATTERN_BOOTLOADER,
	/** Gesture accepted, confirmation confirmed: 500 ms on. One-shot. */
	LED_PATTERN_ACCEPTED,
	/** Gesture refused, request rejected, update reverted: 2 × (100 ms on, 100 ms off). */
	LED_PATTERN_REFUSED,
	/** Button held, before 1 s or from 3 s: off. Steady. */
	LED_PATTERN_BUTTON_HELD_OFF,
	/** Button held from 1 s to 3 s: on. Steady. */
	LED_PATTERN_BUTTON_HELD_ON,
	/** Waiting for a user confirmation: 100 ms on, 400 ms off. Repeated. */
	LED_PATTERN_WAITING_FOR_CONFIRMATION,
	/** Crypto operation in progress: 200 ms on, 200 ms off. Repeated. */
	LED_PATTERN_CRYPTO_OPERATION,
	/** Charging: 1000 ms on, 1000 ms off. Repeated. */
	LED_PATTERN_CHARGING,
	/** Charge complete: on. Steady. */
	LED_PATTERN_CHARGE_COMPLETE,
	/** Charger fault: 500 ms on, 500 ms off. Repeated. */
	LED_PATTERN_CHARGER_FAULT,
	/** Application start: 3 × (50 ms on, 200 ms off). One-shot. */
	LED_PATTERN_APPLICATION_START,
	/** NFC event: 5 × (50 ms on, 50 ms off). One-shot. */
	LED_PATTERN_NFC_EVENT,
	/** BLE connected: 20 ms on, 200 ms off, 20 ms on, 1760 ms off. Repeated. */
	LED_PATTERN_BLE_CONNECTED,
	/** BLE advertising: 20 ms on, 1980 ms off. Repeated. */
	LED_PATTERN_BLE_ADVERTISING,
	/** Number of patterns. Not a pattern. */
	LED_PATTERN_COUNT,
};

/** A pattern, with the error code of the error-code pattern. */
struct led_pattern {
	/** Pattern. */
	enum led_pattern_identifier identifier;
	/** Error code N of LED_PATTERN_ERROR, 0 for the other patterns. */
	uint8_t error_code;
};

/** One step of a pattern. */
struct led_pattern_step {
	/** LED-2 is on during the step. */
	bool on;
	/** Duration of the step, LED_PATTERN_STEADY_DURATION_MS for a steady pattern. */
	uint16_t duration_ms;
};

/** Level of a pattern at a time. */
struct led_pattern_position {
	/** LED-2 is on. */
	bool on;
	/** Start of the next step, LED_PATTERN_NO_NEXT_STEP when the level no longer changes. */
	int64_t next_step_ms;
	/** The pattern is a one-shot that has ended: LED-2 is off. */
	bool ended;
};

/**
 * @brief Make a pattern without an error code.
 *
 * @param identifier Pattern, other than LED_PATTERN_ERROR.
 *
 * @return The pattern.
 */
struct led_pattern led_pattern_make(enum led_pattern_identifier identifier);

/**
 * @brief Make the error-code pattern of an error code.
 *
 * @param error_code Error code N, from 1: the number of long blinks after the burst.
 *
 * @return The pattern.
 */
struct led_pattern led_pattern_make_error(uint8_t error_code);

/**
 * @brief Tell whether two patterns are the same, error code included.
 *
 * @param first First pattern.
 * @param second Second pattern.
 *
 * @retval true  Same pattern.
 * @retval false Different patterns.
 */
bool led_pattern_equal(struct led_pattern first, struct led_pattern second);

/**
 * @brief Number of steps of a pattern.
 *
 * @param pattern Pattern.
 *
 * @return Number of steps, at least 1.
 */
size_t led_pattern_step_count(struct led_pattern pattern);

/**
 * @brief Step of a pattern.
 *
 * @param pattern Pattern.
 * @param index Index of the step, below led_pattern_step_count().
 *
 * @return The step.
 */
struct led_pattern_step led_pattern_step_get(struct led_pattern pattern, size_t index);

/**
 * @brief Tell whether a pattern repeats.
 *
 * @param pattern Pattern.
 *
 * @retval true  The pattern repeats, or is steady.
 * @retval false The pattern is a one-shot.
 */
bool led_pattern_repeats(struct led_pattern pattern);

/**
 * @brief Duration of a pattern: of one cycle of a repeated pattern, of a whole one-shot.
 *
 * @param pattern Pattern.
 *
 * @return Duration in milliseconds, 0 for a steady pattern.
 */
uint32_t led_pattern_duration_ms(struct led_pattern pattern);

/**
 * @brief Level of a pattern at a time, and the start of its next step.
 *
 * @param pattern Pattern.
 * @param start_ms Time the pattern started, in milliseconds of a monotonic clock.
 * @param now_ms Current time, not before start_ms: an earlier time counts as start_ms.
 * @param[out] position Level and next step.
 */
void led_pattern_position_get(struct led_pattern pattern, int64_t start_ms, int64_t now_ms,
			      struct led_pattern_position *position);

/**
 * @brief Name of a pattern, for the log.
 *
 * @param identifier Pattern.
 *
 * @return Name, "unknown" for a value out of range.
 */
const char *led_pattern_name(enum led_pattern_identifier identifier);

#endif /* TESSERA_LED_PATTERN_H_ */
