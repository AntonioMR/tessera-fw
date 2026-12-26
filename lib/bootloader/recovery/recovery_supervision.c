/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Supervision of recovery mode: reset after the idle timeout, or when USB power goes away.
 *
 * Serial recovery of MCUboot loops forever in boot_serial_start(): it has no timeout. A timer
 * checks recovery mode once per second and resets the device:
 *
 * - when USB power is gone: the device then starts on its battery;
 * - after CONFIG_TESSERA_BOOTLOADER_RECOVERY_IDLE_TIMEOUT_S seconds without a line received from
 *   the host, unless MCUboot found no valid application.
 *
 * MCUboot clears the boot mode when it enters recovery mode, so the reset boots the application.
 * Before the reset, the bootloader pattern of LED-2 stops, LED-2 off (lib/bootloader/indication).
 *
 * Serial recovery reads the host through console_read(), which MCUboot passes in its serial
 * functions (boot_funcs in boot/zephyr/main.c). The link wraps that reference
 * (-Wl,--wrap=console_read, CMakeLists.txt): __wrap_console_read() calls console_read(), records a
 * received line as activity, and sleeps briefly when no line is waiting. Serial recovery polls
 * without sleeping when the kernel has threads (MCUBOOT_CPU_IDLE() is then empty), and the sleep
 * lets the CPU idle between the polls.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/sys/util.h>
#include <zephyr/toolchain.h>

#include <bootutil/bootutil_log.h>
#include <serial_adapter/serial_adapter.h>

#include "bootloader_indication.h"
#include "recovery.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
BOOT_LOG_MODULE_DECLARE(mcuboot);

/** Period of the supervision checks. */
#define RECOVERY_SUPERVISION_PERIOD K_SECONDS(1)

/** Seconds without activity after which recovery mode ends. */
#define RECOVERY_IDLE_TIMEOUT_SECONDS CONFIG_TESSERA_BOOTLOADER_RECOVERY_IDLE_TIMEOUT_S

/** Sleep of serial recovery when no line from the host is waiting. */
#define RECOVERY_IDLE_POLL_SLEEP K_MSEC(1)

/** Value of the newline output of console_read() when no complete line was read. */
#define RECOVERY_CONSOLE_LINE_NONE 0

/** Value of recovery_activity after a line was received. */
#define RECOVERY_ACTIVITY_SEEN 1

/**
 * @brief The console_read() of MCUboot (serial_adapter.c), reached through the link wrap.
 *
 * @param str Buffer for the line.
 * @param str_size Size of the buffer.
 * @param[out] newline Whether a complete line was read.
 *
 * @return Length of the line, with its terminating null character, or 0 without a line.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-7: name set by the linker wrap */
int __real_console_read(char *str, int str_size, int *newline);

/* Declared before its definition (documented there) for the type check below. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-7: name set by the linker wrap */
int __wrap_console_read(char *str, int str_size, int *newline);

/* The wrap must take the arguments and return the value of the function of MCUboot. */
BUILD_ASSERT(__builtin_types_compatible_p(__typeof__(console_read),
					  __typeof__(__wrap_console_read)),
	     "__wrap_console_read() does not match console_read() of MCUboot");

/** A line was received from the host since the last check: set by the reads, cleared by checks. */
static atomic_t recovery_activity;

/** Seconds since the last line received from the host. Used by the timer only. */
static uint32_t recovery_idle_seconds;

/** Whether recovery mode ends after the idle timeout. Set before the timer starts. */
static bool recovery_idle_timeout_enabled;

/** Supervision timer, periodic while in recovery mode. */
static struct k_timer recovery_supervision_timer;

/**
 * @brief Leave recovery mode: stop the bootloader pattern, LED-2 off, then reset the device.
 * Called by the timer handler, in an interrupt.
 */
static void recovery_supervision_reset(void)
{
	if (IS_ENABLED(CONFIG_TESSERA_BOOTLOADER_INDICATION)) {
		bootloader_indication_stop();
	}
	sys_reboot(SYS_REBOOT_COLD);
}

/**
 * @brief Check recovery mode, once per second (timer handler, in an interrupt).
 *
 * @param timer Supervision timer.
 */
static void recovery_supervision_check(struct k_timer *timer)
{
	ARG_UNUSED(timer);

	if (!recovery_usb_power_present()) {
		BOOT_LOG_INF("USB power removed: leaving recovery mode");
		recovery_supervision_reset();
	}

	if (atomic_clear(&recovery_activity) == RECOVERY_ACTIVITY_SEEN) {
		recovery_idle_seconds = 0U;
		return;
	}

	if (!recovery_idle_timeout_enabled) {
		return;
	}

	recovery_idle_seconds++;
	if (recovery_idle_seconds >= RECOVERY_IDLE_TIMEOUT_SECONDS) {
		BOOT_LOG_INF("No activity for %u s: leaving recovery mode",
			     (unsigned int)recovery_idle_seconds);
		recovery_supervision_reset();
	}
}

/**
 * @brief Start the supervision of recovery mode: a reset when USB power goes away and, when
 * enabled, after the idle timeout (CONFIG_TESSERA_BOOTLOADER_RECOVERY_IDLE_TIMEOUT_S).
 *
 * @param idle_timeout Whether recovery mode ends after the idle timeout. Without a valid
 *                     application it does not: the device waits for a new image.
 */
void recovery_supervision_start(bool idle_timeout)
{
	recovery_idle_timeout_enabled = idle_timeout;
	recovery_idle_seconds = 0U;
	atomic_clear(&recovery_activity);

	k_timer_init(&recovery_supervision_timer, recovery_supervision_check, NULL);
	k_timer_start(&recovery_supervision_timer, RECOVERY_SUPERVISION_PERIOD,
		      RECOVERY_SUPERVISION_PERIOD);
}

/**
 * @brief Read a line from the host for serial recovery: replaces the console_read() reference of
 * MCUboot through the link wrap. A complete line counts as activity; without one, the caller
 * sleeps briefly, so that the CPU idles between the polls of serial recovery.
 *
 * @param str Buffer for the line.
 * @param str_size Size of the buffer.
 * @param[out] newline Whether a complete line was read.
 *
 * @return Length of the line, with its terminating null character, or 0 without a line.
 */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-7: name set by the linker wrap */
int __wrap_console_read(char *str, int str_size, int *newline)
{
	int length = __real_console_read(str, str_size, newline);

	if (*newline != RECOVERY_CONSOLE_LINE_NONE) {
		atomic_set(&recovery_activity, RECOVERY_ACTIVITY_SEEN);
	} else {
		k_sleep(RECOVERY_IDLE_POLL_SLEEP);
	}

	return length;
}
