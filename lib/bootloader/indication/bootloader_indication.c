/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Indication hook of MCUboot: the bootloader pattern of LED-2 in recovery mode and while
 * MCUboot installs or reverts an update.
 *
 * MCUboot turns LED-2 (devicetree alias mcuboot-led0) off when it starts and on when it enters
 * recovery mode (CONFIG_MCUBOOT_INDICATION_LED). The status hook of MCUboot (lib/bootloader/status)
 * passes each step to bootloader_indication_handle_status(), which shows the bootloader pattern
 * of LED-2 on the same pin:
 *
 * - from the entry into recovery mode, as long as it lasts;
 * - from the start of an update or of a revert (the swap of the slots) to the start of the
 *   application, so that LED-2 shows the work of the bootloader;
 * - recovery mode entered after a swap starts the pattern again from its first step.
 *
 * The pattern stops, with LED-2 off, when MCUboot starts the application or finds no valid
 * application: the device is then turned off (System OFF keeps the level of the pin), or enters
 * recovery mode. The supervision of recovery mode stops it before it resets the device. A reset
 * by a command of serial recovery returns the pin to its reset state, LED-2 off.
 *
 * A timer times the steps at absolute deadlines: each step ends at the start of the pattern plus
 * the durations of the steps before it, so a late timer interrupt does not delay the next steps.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>

#include <bootutil/mcuboot_status.h>

#include <tessera/led_bootloader_pattern.h>

#include "bootloader_indication.h"
#include "bootloader_status.h"

/** LED-2, the LED that MCUboot turns on in recovery mode (devicetree alias mcuboot-led0). */
#define BOOTLOADER_INDICATION_LED_NODE DT_ALIAS(mcuboot_led0)

/** Value of a lit LED in gpio_pin_set_dt(): the pin at its active level. */
#define BOOTLOADER_INDICATION_LED_ON 1

/** Value of a dark LED in gpio_pin_set_dt(). */
#define BOOTLOADER_INDICATION_LED_OFF 0

/** LED-2 GPIO. */
static const struct gpio_dt_spec bootloader_indication_led =
	GPIO_DT_SPEC_GET(BOOTLOADER_INDICATION_LED_NODE, gpios);

/** Whether LED-2 is lit in the current step of the pattern. Used by the timer only once started. */
static bool bootloader_indication_lit;

/** Absolute time, in ticks, at which the current step of the pattern ends. */
static int64_t bootloader_indication_step_end_ticks;

/* Declared before the timer that calls it, documented at its definition. */
static void bootloader_indication_step(struct k_timer *timer);

/** Timer of the steps of the pattern, one-shot, started again by each step at its deadline. */
K_TIMER_DEFINE(bootloader_indication_timer, bootloader_indication_step, NULL);

/**
 * @brief Set LED-2 to a level. A write error cannot be shown or reported: LED-2 then keeps its
 * level, which does not affect the boot.
 *
 * @param level BOOTLOADER_INDICATION_LED_ON or BOOTLOADER_INDICATION_LED_OFF.
 */
static void bootloader_indication_led_set(int level)
{
	(void)gpio_pin_set_dt(&bootloader_indication_led, level);
}

/**
 * @brief Duration of a step of the pattern, in ticks.
 *
 * @param lit Whether LED-2 is lit in the step.
 *
 * @return The time on or the time off of the pattern, in ticks.
 */
static int64_t bootloader_indication_step_duration_ticks(bool lit)
{
	return (int64_t)k_ms_to_ticks_ceil64(lit ? LED_PATTERN_BOOTLOADER_ON_MS
						 : LED_PATTERN_BOOTLOADER_OFF_MS);
}

/**
 * @brief End of a step of the pattern (timer handler, in an interrupt): set LED-2 to the level of
 * the next step and start the timer for the end of that step.
 *
 * @param timer Timer of the steps.
 */
static void bootloader_indication_step(struct k_timer *timer)
{
	bootloader_indication_lit = !bootloader_indication_lit;
	bootloader_indication_led_set(bootloader_indication_lit ? BOOTLOADER_INDICATION_LED_ON
								: BOOTLOADER_INDICATION_LED_OFF);
	bootloader_indication_step_end_ticks +=
		bootloader_indication_step_duration_ticks(bootloader_indication_lit);
	k_timer_start(timer, K_TIMEOUT_ABS_TICKS(bootloader_indication_step_end_ticks), K_NO_WAIT);
}

/**
 * @brief Start the bootloader pattern of LED-2 from its first step: LED-2 on now, then off and on
 * again at the durations of <tessera/led_bootloader_pattern.h>. A pattern already running starts
 * again. Without a ready LED, nothing is shown.
 */
void bootloader_indication_start(void)
{
	if (!gpio_is_ready_dt(&bootloader_indication_led)) {
		return;
	}

	k_timer_stop(&bootloader_indication_timer);

	bootloader_indication_lit = true;
	bootloader_indication_led_set(BOOTLOADER_INDICATION_LED_ON);
	bootloader_indication_step_end_ticks =
		k_uptime_ticks() + bootloader_indication_step_duration_ticks(true);
	k_timer_start(&bootloader_indication_timer,
		      K_TIMEOUT_ABS_TICKS(bootloader_indication_step_end_ticks), K_NO_WAIT);
}

/**
 * @brief Stop the bootloader pattern and turn LED-2 off. Callable from an interrupt, and when the
 * pattern is not running.
 */
void bootloader_indication_stop(void)
{
	k_timer_stop(&bootloader_indication_timer);

	if (gpio_is_ready_dt(&bootloader_indication_led)) {
		bootloader_indication_led_set(BOOTLOADER_INDICATION_LED_OFF);
	}
}

/**
 * @brief Step of MCUboot for the indication hook: start the bootloader pattern of LED-2 at the
 * start of a swap and at the entry into recovery mode, stop it when MCUboot starts the application
 * or finds no valid application. Called by the status hook of MCUboot (lib/bootloader/status).
 *
 * @param status Step that MCUboot has reached.
 */
void bootloader_indication_handle_status(mcuboot_status_type_t status)
{
	switch (status) {
	case MCUBOOT_STATUS_UPGRADING:
	case MCUBOOT_STATUS_SERIAL_DFU_ENTERED:
		bootloader_indication_start();
		break;
	case MCUBOOT_STATUS_BOOTABLE_IMAGE_FOUND:
	case MCUBOOT_STATUS_NO_BOOTABLE_IMAGE_FOUND:
		bootloader_indication_stop();
		break;
	default:
		break;
	}
}
