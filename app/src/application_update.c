/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Application: the outcome of the updates, for the security event log.
 *
 * See application_update.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/logging/log.h>

#include <tessera/application.h>
#include <tessera/security_log.h>

#include "application_platform.h"
#include "application_update.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(application, CONFIG_TESSERA_APPLICATION_LOG_LEVEL);

/** Detail of an update reverted when the version of the reverted image is known. */
#define APPLICATION_UPDATE_REVERTED_VERSION_KNOWN 1U

/**
 * @brief Pack the version of an image for the security event log.
 *
 * @param version Version of the image.
 *
 * @return major.minor.revision (SECURITY_LOG_VERSION()). The build number is left out.
 */
uint32_t application_update_version(const struct application_image_version *version)
{
	return SECURITY_LOG_VERSION(version->major, version->minor, version->revision);
}

/**
 * @brief Find the outcome of the updates since the last start-up.
 *
 * An update was reverted when the bootloader says so. It was installed when another version runs
 * than at the last start-up. An uploaded image that is neither installed nor still in the
 * secondary slot was refused by the bootloader, unless the update was reverted. Nothing is
 * recorded at the first start-up, when no version is known yet.
 *
 * @param facts What the application knows of the images.
 * @param record Firmware record of the last start-up.
 * @param[out] next Firmware record of this start-up.
 * @param[out] events Events to record, APPLICATION_UPDATE_EVENTS_MAX at most.
 *
 * @return Number of events.
 */
size_t application_update_evaluate(const struct application_update_facts *facts,
				   const struct security_log_firmware *record,
				   struct security_log_firmware *next,
				   struct application_update_event *events)
{
	size_t count = 0U;

	*next = *record;
	next->running_known = true;
	next->running = facts->running;

	if (facts->reverted) {
		events[count++] = (struct application_update_event){
			.type = SECURITY_LOG_EVENT_UPDATE_REVERTED,
			.detail = facts->reverted_version_known
					  ? APPLICATION_UPDATE_REVERTED_VERSION_KNOWN
					  : 0U,
			.value = facts->reverted_version,
			.value2 = facts->running,
		};
		next->pending = false;
	}

	if (record->running_known && (record->running != facts->running)) {
		events[count++] = (struct application_update_event){
			.type = SECURITY_LOG_EVENT_FIRMWARE_INSTALLED,
			.detail = facts->image_confirmed ? SECURITY_LOG_INSTALLATION_NEW_VERSION
							 : SECURITY_LOG_INSTALLATION_TEST_CONFIRMED,
			.value = facts->running,
			.value2 = record->running,
		};
	}

	if (next->pending) {
		if (record->pending_version == facts->running) {
			next->pending = false;
		} else if (!facts->secondary_holds_image) {
			events[count++] = (struct application_update_event){
				.type = SECURITY_LOG_EVENT_UPDATE_REFUSED,
				.value = record->pending_version,
				.value2 = facts->running,
			};
			next->pending = false;
		} else {
			/* The uploaded image waits in the secondary slot. */
		}
	}

	if (!next->pending) {
		next->pending_version = 0U;
	}

	return count;
}

/**
 * @brief Tell whether two firmware records hold the same values.
 *
 * @param first First record.
 * @param second Second record.
 *
 * @retval true  The same values.
 * @retval false Another value.
 */
bool application_update_records_equal(const struct security_log_firmware *first,
				      const struct security_log_firmware *second)
{
	return (first->running_known == second->running_known) &&
	       (first->running == second->running) && (first->pending == second->pending) &&
	       (first->pending_version == second->pending_version);
}

/**
 * @brief Record the outcome of the updates since the last start-up, and update the firmware
 * record. Called once in Init, after the modules have started.
 *
 * Without a firmware record (no security event log) nothing is recorded.
 *
 * @param report Report of the bootloader on the last update.
 * @param image_confirmed The image that runs is confirmed.
 */
void application_update_check(const struct application_platform_update_report *report,
			      bool image_confirmed)
{
	struct application_update_event events[APPLICATION_UPDATE_EVENTS_MAX];
	struct application_image_version secondary;
	struct security_log_firmware record = {0};
	struct security_log_firmware next;
	const struct application_update_facts facts = {
		.reverted = report->reverted,
		.reverted_version_known = report->version_known,
		.reverted_version =
			report->version_known ? application_update_version(&report->version) : 0U,
		.image_confirmed = image_confirmed,
		.running = application_platform_running_version(),
		.secondary_holds_image =
			(application_platform_secondary_image_version(&secondary) == 0),
	};
	size_t count;
	int result = application_platform_firmware_record_get(&record);

	if (result != 0) {
		LOG_WRN("No firmware record (%d): updates not recorded", result);
		return;
	}

	count = application_update_evaluate(&facts, &record, &next, events);
	for (size_t index = 0U; index < count; index++) {
		application_platform_record_event((enum security_log_event_type)events[index].type,
						  events[index].detail, events[index].value,
						  events[index].value2);
	}

	if (application_update_records_equal(&next, &record)) {
		return;
	}

	result = application_platform_firmware_record_set(&next);
	if (result != 0) {
		LOG_WRN("Firmware record not set (%d)", result);
	}
}
