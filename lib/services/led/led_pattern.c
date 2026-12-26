/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief LED service: the patterns of LED-2 and their timing.
 *
 * See led_pattern.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <tessera/led_bootloader_pattern.h>

#include "led_pattern.h"

/*
 * The bootloader / DFU pattern takes its durations from <tessera/led_bootloader_pattern.h>, which
 * MCUboot shares.
 */

/** Gesture accepted: time on. */
#define LED_PATTERN_ACCEPTED_ON_MS           500U
/** Gesture refused: time on of each blink. */
#define LED_PATTERN_REFUSED_ON_MS            100U
/** Gesture refused: time off after each blink. */
#define LED_PATTERN_REFUSED_OFF_MS           100U
/** Waiting for a user confirmation: time on. */
#define LED_PATTERN_WAITING_ON_MS            100U
/** Waiting for a user confirmation: time off. */
#define LED_PATTERN_WAITING_OFF_MS           400U
/** Crypto operation in progress: time on. */
#define LED_PATTERN_CRYPTO_ON_MS             200U
/** Crypto operation in progress: time off. */
#define LED_PATTERN_CRYPTO_OFF_MS            200U
/** Charging: time on. */
#define LED_PATTERN_CHARGING_ON_MS           1000U
/** Charging: time off. */
#define LED_PATTERN_CHARGING_OFF_MS          1000U
/** Charger fault: time on, at the 1 Hz of the status output of the charger. */
#define LED_PATTERN_CHARGER_FAULT_ON_MS      500U
/** Charger fault: time off. */
#define LED_PATTERN_CHARGER_FAULT_OFF_MS     500U
/** Application start: time on of each blink. */
#define LED_PATTERN_APPLICATION_START_ON_MS  50U
/** Application start: time off after each blink. */
#define LED_PATTERN_APPLICATION_START_OFF_MS 200U
/** NFC event: time on of each blink. */
#define LED_PATTERN_NFC_EVENT_ON_MS          50U
/** NFC event: time off after each blink. */
#define LED_PATTERN_NFC_EVENT_OFF_MS         50U
/** BLE: time on of a flash. */
#define LED_PATTERN_BLE_FLASH_ON_MS          20U
/** BLE connected: time off between the two flashes. */
#define LED_PATTERN_BLE_CONNECTED_GAP_MS     200U
/** BLE connected: time off after the second flash, to complete the period of 2000 ms. */
#define LED_PATTERN_BLE_CONNECTED_OFF_MS     1760U
/** BLE advertising: time off after the flash, to complete the period of 2000 ms. */
#define LED_PATTERN_BLE_ADVERTISING_OFF_MS   1980U

/** Error-code pattern: blinks of the burst. */
#define LED_PATTERN_ERROR_BURST_BLINKS   10U
/** Error-code pattern: time on of each blink of the burst. */
#define LED_PATTERN_ERROR_BURST_ON_MS    100U
/** Error-code pattern: time off after each blink of the burst. */
#define LED_PATTERN_ERROR_BURST_OFF_MS   100U
/** Error-code pattern: pause after the burst. */
#define LED_PATTERN_ERROR_BURST_PAUSE_MS 1000U
/** Error-code pattern: time on of each blink of the code. */
#define LED_PATTERN_ERROR_CODE_ON_MS     300U
/** Error-code pattern: time off after each blink of the code. */
#define LED_PATTERN_ERROR_CODE_OFF_MS    300U
/** Error-code pattern: pause after the code, before the pattern repeats. */
#define LED_PATTERN_ERROR_CODE_PAUSE_MS  2000U
/** Error-code pattern: steps of the burst, one on and one off per blink. */
#define LED_PATTERN_ERROR_BURST_STEPS    (2U * LED_PATTERN_ERROR_BURST_BLINKS)
/** Error-code pattern: steps besides the blinks of the code: the burst and the two pauses. */
#define LED_PATTERN_ERROR_FIXED_STEPS    (LED_PATTERN_ERROR_BURST_STEPS + 2U)

/** Steps of a pattern in a table, and whether it repeats. */
struct led_pattern_table {
	/** Steps. */
	const struct led_pattern_step *steps;
	/** Number of steps. */
	size_t step_count;
	/** The pattern repeats, or is steady. */
	bool repeats;
};

/** Off. */
static const struct led_pattern_step led_pattern_off_steps[] = {
	{false, LED_PATTERN_STEADY_DURATION_MS},
};

/** On. */
static const struct led_pattern_step led_pattern_on_steps[] = {
	{true, LED_PATTERN_STEADY_DURATION_MS},
};

/** Bootloader / DFU. */
static const struct led_pattern_step led_pattern_bootloader_steps[] = {
	{true, LED_PATTERN_BOOTLOADER_ON_MS},
	{false, LED_PATTERN_BOOTLOADER_OFF_MS},
};

/** Gesture accepted. */
static const struct led_pattern_step led_pattern_accepted_steps[] = {
	{true, LED_PATTERN_ACCEPTED_ON_MS},
};

/** Gesture refused. */
static const struct led_pattern_step led_pattern_refused_steps[] = {
	{true, LED_PATTERN_REFUSED_ON_MS},
	{false, LED_PATTERN_REFUSED_OFF_MS},
	{true, LED_PATTERN_REFUSED_ON_MS},
	{false, LED_PATTERN_REFUSED_OFF_MS},
};

/** Waiting for a user confirmation. */
static const struct led_pattern_step led_pattern_waiting_steps[] = {
	{true, LED_PATTERN_WAITING_ON_MS},
	{false, LED_PATTERN_WAITING_OFF_MS},
};

/** Crypto operation in progress. */
static const struct led_pattern_step led_pattern_crypto_steps[] = {
	{true, LED_PATTERN_CRYPTO_ON_MS},
	{false, LED_PATTERN_CRYPTO_OFF_MS},
};

/** Charging. */
static const struct led_pattern_step led_pattern_charging_steps[] = {
	{true, LED_PATTERN_CHARGING_ON_MS},
	{false, LED_PATTERN_CHARGING_OFF_MS},
};

/** Charger fault. */
static const struct led_pattern_step led_pattern_charger_fault_steps[] = {
	{true, LED_PATTERN_CHARGER_FAULT_ON_MS},
	{false, LED_PATTERN_CHARGER_FAULT_OFF_MS},
};

/** Application start. */
static const struct led_pattern_step led_pattern_application_start_steps[] = {
	{true, LED_PATTERN_APPLICATION_START_ON_MS}, {false, LED_PATTERN_APPLICATION_START_OFF_MS},
	{true, LED_PATTERN_APPLICATION_START_ON_MS}, {false, LED_PATTERN_APPLICATION_START_OFF_MS},
	{true, LED_PATTERN_APPLICATION_START_ON_MS}, {false, LED_PATTERN_APPLICATION_START_OFF_MS},
};

/** NFC event. */
static const struct led_pattern_step led_pattern_nfc_event_steps[] = {
	{true, LED_PATTERN_NFC_EVENT_ON_MS}, {false, LED_PATTERN_NFC_EVENT_OFF_MS},
	{true, LED_PATTERN_NFC_EVENT_ON_MS}, {false, LED_PATTERN_NFC_EVENT_OFF_MS},
	{true, LED_PATTERN_NFC_EVENT_ON_MS}, {false, LED_PATTERN_NFC_EVENT_OFF_MS},
	{true, LED_PATTERN_NFC_EVENT_ON_MS}, {false, LED_PATTERN_NFC_EVENT_OFF_MS},
	{true, LED_PATTERN_NFC_EVENT_ON_MS}, {false, LED_PATTERN_NFC_EVENT_OFF_MS},
};

/** BLE connected. */
static const struct led_pattern_step led_pattern_ble_connected_steps[] = {
	{true, LED_PATTERN_BLE_FLASH_ON_MS},
	{false, LED_PATTERN_BLE_CONNECTED_GAP_MS},
	{true, LED_PATTERN_BLE_FLASH_ON_MS},
	{false, LED_PATTERN_BLE_CONNECTED_OFF_MS},
};

/** BLE advertising. */
static const struct led_pattern_step led_pattern_ble_advertising_steps[] = {
	{true, LED_PATTERN_BLE_FLASH_ON_MS},
	{false, LED_PATTERN_BLE_ADVERTISING_OFF_MS},
};

/** Steps of each pattern, except the error-code pattern, which is generated. */
static const struct led_pattern_table led_pattern_tables[LED_PATTERN_COUNT] = {
	[LED_PATTERN_OFF] = {led_pattern_off_steps, ARRAY_SIZE(led_pattern_off_steps), true},
	[LED_PATTERN_ERROR] = {NULL, 0U, true},
	[LED_PATTERN_BOOTLOADER] = {led_pattern_bootloader_steps,
				    ARRAY_SIZE(led_pattern_bootloader_steps), true},
	[LED_PATTERN_ACCEPTED] = {led_pattern_accepted_steps,
				  ARRAY_SIZE(led_pattern_accepted_steps), false},
	[LED_PATTERN_REFUSED] = {led_pattern_refused_steps, ARRAY_SIZE(led_pattern_refused_steps),
				 false},
	[LED_PATTERN_BUTTON_HELD_OFF] = {led_pattern_off_steps, ARRAY_SIZE(led_pattern_off_steps),
					 true},
	[LED_PATTERN_BUTTON_HELD_ON] = {led_pattern_on_steps, ARRAY_SIZE(led_pattern_on_steps),
					true},
	[LED_PATTERN_WAITING_FOR_CONFIRMATION] = {led_pattern_waiting_steps,
						  ARRAY_SIZE(led_pattern_waiting_steps), true},
	[LED_PATTERN_CRYPTO_OPERATION] = {led_pattern_crypto_steps,
					  ARRAY_SIZE(led_pattern_crypto_steps), true},
	[LED_PATTERN_CHARGING] = {led_pattern_charging_steps,
				  ARRAY_SIZE(led_pattern_charging_steps), true},
	[LED_PATTERN_CHARGE_COMPLETE] = {led_pattern_on_steps, ARRAY_SIZE(led_pattern_on_steps),
					 true},
	[LED_PATTERN_CHARGER_FAULT] = {led_pattern_charger_fault_steps,
				       ARRAY_SIZE(led_pattern_charger_fault_steps), true},
	[LED_PATTERN_APPLICATION_START] = {led_pattern_application_start_steps,
					   ARRAY_SIZE(led_pattern_application_start_steps), false},
	[LED_PATTERN_NFC_EVENT] = {led_pattern_nfc_event_steps,
				   ARRAY_SIZE(led_pattern_nfc_event_steps), false},
	[LED_PATTERN_BLE_CONNECTED] = {led_pattern_ble_connected_steps,
				       ARRAY_SIZE(led_pattern_ble_connected_steps), true},
	[LED_PATTERN_BLE_ADVERTISING] = {led_pattern_ble_advertising_steps,
					 ARRAY_SIZE(led_pattern_ble_advertising_steps), true},
};

/** Names of the patterns, for the log. */
static const char *const led_pattern_names[LED_PATTERN_COUNT] = {
	[LED_PATTERN_OFF] = "off",
	[LED_PATTERN_ERROR] = "error",
	[LED_PATTERN_BOOTLOADER] = "bootloader",
	[LED_PATTERN_ACCEPTED] = "accepted",
	[LED_PATTERN_REFUSED] = "refused",
	[LED_PATTERN_BUTTON_HELD_OFF] = "button held off",
	[LED_PATTERN_BUTTON_HELD_ON] = "button held on",
	[LED_PATTERN_WAITING_FOR_CONFIRMATION] = "waiting for confirmation",
	[LED_PATTERN_CRYPTO_OPERATION] = "crypto operation",
	[LED_PATTERN_CHARGING] = "charging",
	[LED_PATTERN_CHARGE_COMPLETE] = "charge complete",
	[LED_PATTERN_CHARGER_FAULT] = "charger fault",
	[LED_PATTERN_APPLICATION_START] = "application start",
	[LED_PATTERN_NFC_EVENT] = "NFC event",
	[LED_PATTERN_BLE_CONNECTED] = "BLE connected",
	[LED_PATTERN_BLE_ADVERTISING] = "BLE advertising",
};

/**
 * @brief Step of the error-code pattern.
 *
 * The burst (on and off steps), the pause after it, the blinks of the code (on and off steps),
 * and the pause after them.
 *
 * @param error_code Error code N.
 * @param index Index of the step, below LED_PATTERN_ERROR_FIXED_STEPS + 2 N.
 *
 * @return The step.
 */
static struct led_pattern_step led_pattern_error_step(uint8_t error_code, size_t index)
{
	const size_t code_steps = 2U * (size_t)error_code;
	struct led_pattern_step step;

	if (index < LED_PATTERN_ERROR_BURST_STEPS) {
		step.on = ((index % 2U) == 0U);
		step.duration_ms =
			step.on ? LED_PATTERN_ERROR_BURST_ON_MS : LED_PATTERN_ERROR_BURST_OFF_MS;
	} else if (index == LED_PATTERN_ERROR_BURST_STEPS) {
		step.on = false;
		step.duration_ms = LED_PATTERN_ERROR_BURST_PAUSE_MS;
	} else if (index <= (LED_PATTERN_ERROR_BURST_STEPS + code_steps)) {
		step.on = (((index - LED_PATTERN_ERROR_BURST_STEPS) % 2U) == 1U);
		step.duration_ms =
			step.on ? LED_PATTERN_ERROR_CODE_ON_MS : LED_PATTERN_ERROR_CODE_OFF_MS;
	} else {
		step.on = false;
		step.duration_ms = LED_PATTERN_ERROR_CODE_PAUSE_MS;
	}

	return step;
}

/**
 * @brief Make a pattern without an error code.
 *
 * @param identifier Pattern, other than LED_PATTERN_ERROR.
 *
 * @return The pattern.
 */
struct led_pattern led_pattern_make(enum led_pattern_identifier identifier)
{
	return (struct led_pattern){.identifier = identifier, .error_code = 0U};
}

/**
 * @brief Make the error-code pattern of an error code.
 *
 * @param error_code Error code N, from 1: the number of long blinks after the burst.
 *
 * @return The pattern.
 */
struct led_pattern led_pattern_make_error(uint8_t error_code)
{
	return (struct led_pattern){.identifier = LED_PATTERN_ERROR, .error_code = error_code};
}

/**
 * @brief Tell whether two patterns are the same, error code included.
 *
 * @param first First pattern.
 * @param second Second pattern.
 *
 * @retval true  Same pattern.
 * @retval false Different patterns.
 */
bool led_pattern_equal(struct led_pattern first, struct led_pattern second)
{
	return (first.identifier == second.identifier) && (first.error_code == second.error_code);
}

/**
 * @brief Number of steps of a pattern.
 *
 * @param pattern Pattern.
 *
 * @return Number of steps, at least 1.
 */
size_t led_pattern_step_count(struct led_pattern pattern)
{
	if (pattern.identifier == LED_PATTERN_ERROR) {
		return LED_PATTERN_ERROR_FIXED_STEPS + (2U * (size_t)pattern.error_code);
	}

	return led_pattern_tables[pattern.identifier].step_count;
}

/**
 * @brief Step of a pattern.
 *
 * @param pattern Pattern.
 * @param index Index of the step, below led_pattern_step_count().
 *
 * @return The step.
 */
struct led_pattern_step led_pattern_step_get(struct led_pattern pattern, size_t index)
{
	if (pattern.identifier == LED_PATTERN_ERROR) {
		return led_pattern_error_step(pattern.error_code, index);
	}

	return led_pattern_tables[pattern.identifier].steps[index];
}

/**
 * @brief Tell whether a pattern repeats.
 *
 * @param pattern Pattern.
 *
 * @retval true  The pattern repeats, or is steady.
 * @retval false The pattern is a one-shot.
 */
bool led_pattern_repeats(struct led_pattern pattern)
{
	return led_pattern_tables[pattern.identifier].repeats;
}

/**
 * @brief Duration of a pattern: of one cycle of a repeated pattern, of a whole one-shot.
 *
 * @param pattern Pattern.
 *
 * @return Duration in milliseconds, 0 for a steady pattern.
 */
uint32_t led_pattern_duration_ms(struct led_pattern pattern)
{
	const size_t step_count = led_pattern_step_count(pattern);
	uint32_t duration_ms = 0U;

	for (size_t index = 0U; index < step_count; index++) {
		duration_ms += led_pattern_step_get(pattern, index).duration_ms;
	}

	return duration_ms;
}

/**
 * @brief Level of a pattern at a time, and the start of its next step.
 *
 * @param pattern Pattern.
 * @param start_ms Time the pattern started, in milliseconds of a monotonic clock.
 * @param now_ms Current time, not before start_ms: an earlier time counts as start_ms.
 * @param[out] position Level and next step.
 */
void led_pattern_position_get(struct led_pattern pattern, int64_t start_ms, int64_t now_ms,
			      struct led_pattern_position *position)
{
	const uint32_t duration_ms = led_pattern_duration_ms(pattern);
	const int64_t elapsed_ms = MAX(now_ms - start_ms, 0);
	struct led_pattern_step step = led_pattern_step_get(pattern, 0U);
	size_t index = 0U;
	int64_t cycle_start_ms;
	int64_t offset_ms;
	int64_t step_end_ms = step.duration_ms;

	position->ended = false;

	if (duration_ms == 0U) {
		position->on = step.on;
		position->next_step_ms = LED_PATTERN_NO_NEXT_STEP;
		return;
	}

	if (!led_pattern_repeats(pattern) && (elapsed_ms >= (int64_t)duration_ms)) {
		position->on = false;
		position->next_step_ms = LED_PATTERN_NO_NEXT_STEP;
		position->ended = true;
		return;
	}

	cycle_start_ms = start_ms + ((elapsed_ms / duration_ms) * duration_ms);
	offset_ms = start_ms + elapsed_ms - cycle_start_ms;

	/* The offset is below the duration of a cycle: the last step ends the search. */
	while (offset_ms >= step_end_ms) {
		index++;
		step = led_pattern_step_get(pattern, index);
		step_end_ms += step.duration_ms;
	}

	position->on = step.on;
	position->next_step_ms = cycle_start_ms + step_end_ms;
}

/**
 * @brief Name of a pattern, for the log.
 *
 * @param identifier Pattern.
 *
 * @return Name, "unknown" for a value out of range.
 */
const char *led_pattern_name(enum led_pattern_identifier identifier)
{
	if ((unsigned int)identifier >= (unsigned int)LED_PATTERN_COUNT) {
		return "unknown";
	}

	return led_pattern_names[identifier];
}
