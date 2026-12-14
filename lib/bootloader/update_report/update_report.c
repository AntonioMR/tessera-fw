/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup update_report
 * @brief Update report: the byte of retained memory that MCUboot writes and the application reads.
 *
 * The devicetree node update_report is a retention area of one byte, without prefix or checksum:
 * the value itself tells a report (UPDATE_REPORT_REVERTED) from none.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/retention/retention.h>

#include <tessera/update_report.h>

/** Offset of the report in its retention area. */
#define UPDATE_REPORT_OFFSET 0

/** Retention area of the report. */
static const struct device *const update_report_device = DEVICE_DT_GET(DT_NODELABEL(update_report));

/**
 * @brief Record that MCUboot reverted the application. Called by MCUboot.
 *
 * @retval 0  The revert is recorded.
 * @retval <0 Error from the retention API.
 */
int update_report_record_revert(void)
{
	const uint8_t value = UPDATE_REPORT_REVERTED;

	if (!device_is_ready(update_report_device)) {
		return -ENODEV;
	}

	return retention_write(update_report_device, UPDATE_REPORT_OFFSET, &value, sizeof(value));
}

/**
 * @brief Read the report and clear it. Called by the application at start-up.
 *
 * @param[out] reverted true if MCUboot reverted an update before this start-up.
 *
 * @retval 0  The report is read and cleared.
 * @retval <0 Error from the retention API: *reverted is false.
 */
int update_report_take(bool *reverted)
{
	uint8_t value = 0U;
	int result;

	*reverted = false;

	if (!device_is_ready(update_report_device)) {
		return -ENODEV;
	}

	result = retention_read(update_report_device, UPDATE_REPORT_OFFSET, &value, sizeof(value));
	if (result < 0) {
		return result;
	}

	result = retention_clear(update_report_device);
	if (result < 0) {
		return result;
	}

	*reverted = (value == UPDATE_REPORT_REVERTED);

	return 0;
}
