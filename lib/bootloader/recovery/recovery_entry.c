/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_hooks
 * @brief Recovery hook of MCUboot: recovery mode requests, honoured with USB power only.
 *
 * The status hook of MCUboot (lib/bootloader/status) passes each step of MCUboot to
 * recovery_handle_status(). At start-up, before it checks the images, the hook decides whether
 * the device enters recovery mode:
 *
 * - The application sets the boot mode (GPREGRET) before it reboots for the bootloader. The hook
 *   keeps it with USB power and clears it without: the cable may have been unplugged since the
 *   request.
 * - The BOOT button held at reset, for the debounce time of its gpio-keys node, with USB power,
 *   sets the boot mode. Without USB power the button is ignored.
 *
 * MCUboot enters serial recovery when it finds the boot mode set, after it has checked the
 * images, and clears it. A reset leaves recovery mode.
 *
 * Without a valid application, MCUboot enters serial recovery too (BOOT_SERIAL_NO_APPLICATION).
 * Without USB power no host can send an image: the hook turns the device off instead (System
 * OFF), and plugging in USB power wakes it up again.
 *
 * In recovery mode the supervision (recovery_supervision.c) resets the device when USB power goes
 * away and, if the application is valid, after the idle timeout.
 */

#include <stdbool.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>
#include <zephyr/retention/bootmode.h>
#include <zephyr/sys/poweroff.h>

#include <bootutil/bootutil_log.h>
#include <bootutil/mcuboot_status.h>

#include <tessera/drivers/vbus_detect.h>

#include "bootloader_status.h"
#include "recovery.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
BOOT_LOG_MODULE_DECLARE(mcuboot);

/** VBUS detection device of the board. */
#define RECOVERY_VBUS_DETECT_NODE DT_NODELABEL(vbus_detect)

/** BOOT button, the button that MCUboot reads (devicetree alias mcuboot-button0). */
#define RECOVERY_BOOT_BUTTON_NODE DT_ALIAS(mcuboot_button0)

/** Time the BOOT button must stay pressed: the debounce time of its gpio-keys node. */
#define RECOVERY_BOOT_BUTTON_DEBOUNCE_MS                                                           \
	DT_PROP(DT_PARENT(RECOVERY_BOOT_BUTTON_NODE), debounce_interval_ms)

/** Value of a set boot mode in bootmode_check(). */
#define RECOVERY_BOOT_MODE_SET 1

/** Value of a pressed button in gpio_pin_get_dt(): the pin at its active level. */
#define RECOVERY_BUTTON_PRESSED 1

/** VBUS detection device. */
static const struct device *const recovery_vbus_detect = DEVICE_DT_GET(RECOVERY_VBUS_DETECT_NODE);

/** BOOT button GPIO. */
static const struct gpio_dt_spec recovery_boot_button =
	GPIO_DT_SPEC_GET(RECOVERY_BOOT_BUTTON_NODE, gpios);

/** Whether MCUboot found no valid application to boot. */
static bool recovery_application_missing;

/**
 * @brief Whether the device is powered from USB: VBUS present. A detector that cannot be read
 * counts as no USB power, so that it never leads to recovery mode. Callable from an interrupt.
 *
 * @retval true  VBUS present.
 * @retval false No VBUS, or the detector cannot be read: the device runs on its battery.
 */
bool recovery_usb_power_present(void)
{
	bool present = false;
	int result;

	if (!device_is_ready(recovery_vbus_detect)) {
		BOOT_LOG_ERR("VBUS detection not ready");
		return false;
	}

	result = vbus_detect_present(recovery_vbus_detect, &present);
	if (result < 0) {
		BOOT_LOG_ERR("VBUS not read (%d)", result);
		return false;
	}

	return present;
}

/**
 * @brief Whether the BOOT button is held: pressed, and still pressed after its debounce time.
 *
 * The pin is configured as an input for the reads, then disconnected: the application configures
 * it again. A read error counts as a released button.
 *
 * @retval true  BOOT held.
 * @retval false BOOT released, or not read.
 */
static bool recovery_boot_button_held(void)
{
	int result;

	if (!gpio_is_ready_dt(&recovery_boot_button)) {
		BOOT_LOG_ERR("BOOT button not ready");
		return false;
	}

	result = gpio_pin_configure_dt(&recovery_boot_button, GPIO_INPUT);
	if (result == 0) {
		result = gpio_pin_get_dt(&recovery_boot_button);
	}
	if (result == RECOVERY_BUTTON_PRESSED) {
		k_msleep(RECOVERY_BOOT_BUTTON_DEBOUNCE_MS);
		result = gpio_pin_get_dt(&recovery_boot_button);
	}

	/* An input left connected only keeps its input buffer: the error is not reported */
	(void)gpio_pin_configure_dt(&recovery_boot_button, GPIO_DISCONNECTED);

	if (result < 0) {
		BOOT_LOG_ERR("BOOT button not read (%d)", result);
		return false;
	}

	return result == RECOVERY_BUTTON_PRESSED;
}

/**
 * @brief Decide on the recovery mode at start-up: keep, clear or set the boot mode.
 */
static void recovery_check_requests(void)
{
	bool usb_power = recovery_usb_power_present();
	int result = bootmode_check(BOOT_MODE_TYPE_BOOTLOADER);

	if (result < 0) {
		BOOT_LOG_ERR("Boot mode not read (%d)", result);
	} else if (result == RECOVERY_BOOT_MODE_SET) {
		if (usb_power) {
			BOOT_LOG_INF("Recovery requested by the application");
		} else {
			BOOT_LOG_INF("Recovery request without USB power: ignored");
			(void)bootmode_clear();
		}
		return;
	}

	if (!recovery_boot_button_held()) {
		return;
	}

	if (!usb_power) {
		BOOT_LOG_INF("BOOT held without USB power: ignored");
		return;
	}

	result = bootmode_set(BOOT_MODE_TYPE_BOOTLOADER);
	if (result < 0) {
		BOOT_LOG_ERR("Recovery request not stored (%d)", result);
		return;
	}

	BOOT_LOG_INF("BOOT held with USB power: recovery requested");
}

/**
 * @brief No valid application: wait for an image in recovery mode with USB power, or turn the
 * device off without it. Plugging in USB power wakes the device from System OFF.
 */
static void recovery_handle_missing_application(void)
{
	recovery_application_missing = true;

	if (recovery_usb_power_present()) {
		BOOT_LOG_INF("No valid application: waiting for an image");
		return;
	}

	BOOT_LOG_INF("No valid application on battery: System OFF until USB power");
	sys_poweroff();
}

/**
 * @brief Step of MCUboot for the recovery hook: recovery requests, missing application, serial
 * recovery. Called by the status hook of MCUboot (lib/bootloader/status).
 *
 * @param status Step that MCUboot has reached.
 */
void recovery_handle_status(mcuboot_status_type_t status)
{
	switch (status) {
	case MCUBOOT_STATUS_STARTUP:
		recovery_check_requests();
		break;
	case MCUBOOT_STATUS_NO_BOOTABLE_IMAGE_FOUND:
		recovery_handle_missing_application();
		break;
	case MCUBOOT_STATUS_SERIAL_DFU_ENTERED:
		recovery_supervision_start(!recovery_application_missing);
		break;
	default:
		break;
	}
}
