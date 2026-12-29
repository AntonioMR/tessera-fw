/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup fault
 * @brief Fault service: the record of the faults, its check and its processing at start-up.
 *
 * Pure functions on a record given by the caller. See fault_internal.h.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/drivers/hwinfo.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/util.h>

#include "fault_internal.h"

/** Reset reasons that clear the RAM: the record starts again. */
#define FAULT_RECORD_POWER_ON_RESET_CAUSES (RESET_POR | RESET_BROWNOUT)

/** Reset reasons that clear the counters: a manual reset is a fresh start. */
#define FAULT_RECORD_FRESH_START_RESET_CAUSES RESET_PIN

/** Reset reasons that are a fault that no module caused, when no report is pending. */
#define FAULT_RECORD_FAULT_RESET_CAUSES (RESET_WATCHDOG | RESET_CPU_LOCKUP)

/**
 * @brief Check value of a record: the CRC-32 of the bytes before its check member.
 *
 * @param record Record.
 *
 * @return CRC-32 (IEEE).
 */
static uint32_t fault_record_check_value(const struct fault_record *record)
{
	return crc32_ieee((const uint8_t *)record, offsetof(struct fault_record, check));
}

/**
 * @brief Update the check of a record after a change.
 *
 * @param record Record.
 */
static void fault_record_seal(struct fault_record *record)
{
	record->check = fault_record_check_value(record);
}

/**
 * @brief Tell whether a record is valid: magic, layout, size and check.
 *
 * @param record Record.
 *
 * @retval true  The record is valid.
 * @retval false It is not.
 */
bool fault_record_is_valid(const struct fault_record *record)
{
	return (record->magic == FAULT_RECORD_MAGIC) && (record->layout == FAULT_RECORD_LAYOUT) &&
	       (record->size == sizeof(struct fault_record)) &&
	       (record->check == fault_record_check_value(record));
}

/**
 * @brief Fill a record as a new, empty one, with the default faults before quarantine. The caller
 * seals it.
 *
 * @param record Record.
 */
static void fault_record_create(struct fault_record *record)
{
	(void)memset(record, 0, sizeof(*record));
	record->magic = FAULT_RECORD_MAGIC;
	record->layout = FAULT_RECORD_LAYOUT;
	record->size = sizeof(struct fault_record);
	record->quarantine_faults = CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS;
}

/**
 * @brief Clear the counters of a record. The caller seals it.
 *
 * @param record Record.
 */
static void fault_record_clear_counters_unsealed(struct fault_record *record)
{
	record->unattributable_faults = 0U;
	(void)memset(record->counter_module_orders, 0, sizeof(record->counter_module_orders));
	(void)memset(record->counter_faults, 0, sizeof(record->counter_faults));
}

/**
 * @brief Find the counter of a module.
 *
 * @param record       Record.
 * @param module_order Start order of the module.
 *
 * @return Index of the counter, or FAULT_RECORD_COUNTER_COUNT if the module has none.
 */
static size_t fault_record_counter_find(const struct fault_record *record, uint32_t module_order)
{
	for (size_t index = 0; index < FAULT_RECORD_COUNTER_COUNT; index++) {
		if ((record->counter_faults[index] != 0U) &&
		    (record->counter_module_orders[index] == module_order)) {
			return index;
		}
	}

	return FAULT_RECORD_COUNTER_COUNT;
}

/**
 * @brief Add one to a fault counter, which stays at its highest value.
 *
 * @param faults Counter.
 */
static void fault_record_increment(uint8_t *faults)
{
	if (*faults < FAULT_RECORD_FAULTS_MAX) {
		(*faults)++;
	}
}

/**
 * @brief Count a fault against its module, or as a fault that no module caused. The caller seals
 * the record.
 *
 * @param record       Record.
 * @param module_order Start order of the module, or FAULT_MODULE_UNATTRIBUTABLE.
 */
static void fault_record_count(struct fault_record *record, uint32_t module_order)
{
	size_t index;

	if (module_order == FAULT_MODULE_UNATTRIBUTABLE) {
		fault_record_increment(&record->unattributable_faults);
		return;
	}

	index = fault_record_counter_find(record, module_order);
	if (index == FAULT_RECORD_COUNTER_COUNT) {
		/* A free counter: there is one per module that can be defined. */
		for (index = 0; index < FAULT_RECORD_COUNTER_COUNT; index++) {
			if (record->counter_faults[index] == 0U) {
				record->counter_module_orders[index] = module_order;
				break;
			}
		}
	}

	if (index < FAULT_RECORD_COUNTER_COUNT) {
		fault_record_increment(&record->counter_faults[index]);
	} else {
		/* Not reachable with at most MODULE_RUNTIME_MODULE_COUNT_MAX modules. */
		fault_record_increment(&record->unattributable_faults);
	}
}

/**
 * @brief Process a record at start-up: count the fault that caused the reset.
 *
 * @param      record      Record, valid or not.
 * @param      reset_cause Reset reason of this start-up: RESET_* flags of the hwinfo API.
 * @param      image       Image of this start-up.
 * @param[out] result      What the processing did.
 *
 * @internal
 * In order: a record that is not valid, or a power-on reset, gives a new record; a pin reset or
 * another image clears the counters; a pending report is counted against its module; otherwise a
 * watchdog reset or a CPU lockup becomes the report of a fault that no module caused, of the image
 * that ran before.
 * @endinternal
 */
void fault_record_boot(struct fault_record *record, uint32_t reset_cause,
		       const struct fault_image_identity *image,
		       struct fault_record_boot_result *result)
{
	struct fault_image_identity previous_image = *image;

	(void)memset(result, 0, sizeof(*result));

	if (!fault_record_is_valid(record) ||
	    ((reset_cause & FAULT_RECORD_POWER_ON_RESET_CAUSES) != 0U)) {
		fault_record_create(record);
		result->record_created = true;
	} else {
		previous_image = record->image;
	}

	if (!result->record_created &&
	    (((reset_cause & FAULT_RECORD_FRESH_START_RESET_CAUSES) != 0U) ||
	     (memcmp(&record->image, image, sizeof(*image)) != 0))) {
		fault_record_clear_counters_unsealed(record);
		result->counters_cleared = true;
	}
	record->image = *image;

	if (record->report_pending != 0U) {
		fault_record_count(record, record->report.module_order);
		record->report_pending = 0U;
		result->fault_caused_reset = true;
	} else if ((reset_cause & FAULT_RECORD_FAULT_RESET_CAUSES) != 0U) {
		(void)memset(&record->report, 0, sizeof(record->report));
		record->report.kind = ((reset_cause & RESET_WATCHDOG) != 0U)
					      ? FAULT_KIND_WATCHDOG_EXPIRY
					      : FAULT_KIND_CPU_LOCKUP;
		record->report.module_order = FAULT_MODULE_UNATTRIBUTABLE;
		record->report.image = previous_image;
		record->report_valid = 1U;
		fault_record_count(record, FAULT_MODULE_UNATTRIBUTABLE);
		result->fault_caused_reset = true;
	} else {
		/* Not a fault: a planned reboot, a wake-up from System OFF. */
	}

	if (record->boot_count < UINT32_MAX) {
		record->boot_count++;
	}

	fault_record_seal(record);
}

/**
 * @brief Store the report of a fault, counted at the next start-up.
 *
 * @param record Valid record.
 * @param report Report of the fault.
 */
void fault_record_store_report(struct fault_record *record, const struct fault_report *report)
{
	record->report = *report;
	record->report_valid = 1U;
	record->report_pending = 1U;
	fault_record_seal(record);
}

/**
 * @brief Faults of a module in a record.
 *
 * @param record       Valid record.
 * @param module_order Start order of the module.
 *
 * @return Number of faults of the module.
 */
uint8_t fault_record_module_faults(const struct fault_record *record, uint32_t module_order)
{
	const size_t index = fault_record_counter_find(record, module_order);

	return (index < FAULT_RECORD_COUNTER_COUNT) ? record->counter_faults[index] : 0U;
}

/**
 * @brief Clear the fault counters of a record, and keep its report.
 *
 * @param record Valid record.
 */
void fault_record_clear_counters(struct fault_record *record)
{
	fault_record_clear_counters_unsealed(record);
	fault_record_seal(record);
}

/**
 * @brief Erase a record: no report, no counter, a first start-up and the default faults before
 * quarantine. The image of the start-up stays, so that the next one is not taken for another image.
 *
 * @param record Valid record.
 */
void fault_record_erase(struct fault_record *record)
{
	const struct fault_image_identity image = record->image;

	fault_record_create(record);
	record->image = image;
	record->boot_count = 1U;
	fault_record_seal(record);
}

/**
 * @brief Set the faults before quarantine (K) of a record.
 *
 * @param record Valid record.
 * @param faults K.
 */
void fault_record_set_quarantine_faults(struct fault_record *record, uint8_t faults)
{
	record->quarantine_faults = faults;
	fault_record_seal(record);
}
