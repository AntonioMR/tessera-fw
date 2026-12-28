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
 * At each start-up the application compares what runs with the firmware record of the security
 * event log: the version that ran at the last start-up, and the version of an uploaded image that
 * waits for its outcome. It records the update installed, reverted by the bootloader, or refused by
 * it (an older image, a revoked key), and keeps the record up to date. The record is written only
 * when it changes.
 */

#ifndef TESSERA_APPLICATION_UPDATE_H_
#define TESSERA_APPLICATION_UPDATE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/application.h>
#include <tessera/security_log.h>

#include "application_platform.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Most events of one start-up: an update installed and an earlier upload refused. */
#define APPLICATION_UPDATE_EVENTS_MAX 2U

/** What the application knows of the images at its start-up. */
struct application_update_facts {
	/** The bootloader reverted an update before this start-up. */
	bool reverted;
	/** reverted_version holds the version of the reverted image. */
	bool reverted_version_known;
	/** Version of the reverted image (SECURITY_LOG_VERSION()). */
	uint32_t reverted_version;
	/** The image that runs is confirmed: not in test mode. */
	bool image_confirmed;
	/** Version of the image that runs (SECURITY_LOG_VERSION()). */
	uint32_t running;
	/** The secondary slot holds an image. */
	bool secondary_holds_image;
};

/** An event of the security event log. */
struct application_update_event {
	/** Type: an enum security_log_event_type. */
	uint8_t type;
	/** Detail. */
	uint8_t detail;
	/** First value. */
	uint32_t value;
	/** Second value. */
	uint32_t value2;
};

/**
 * @brief Pack the version of an image for the security event log.
 *
 * @param version Version of the image.
 *
 * @return major.minor.revision (SECURITY_LOG_VERSION()). The build number is left out.
 */
uint32_t application_update_version(const struct application_image_version *version);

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
				   struct application_update_event *events);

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
				      const struct security_log_firmware *second);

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
			      bool image_confirmed);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_APPLICATION_UPDATE_H_ */
