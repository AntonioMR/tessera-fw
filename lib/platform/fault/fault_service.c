/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup fault
 * @brief Fault service: the record of the device, the reset reason and the quarantine.
 *
 * See <tessera/fault.h>.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/hwinfo.h>
#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zephyr/linker/devicetree_regions.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/iterable_sections.h>
#include <zephyr/sys/util.h>

#if defined(CONFIG_BOOTLOADER_MCUBOOT) && defined(CONFIG_MCUBOOT_IMG_MANAGER)
#include <zephyr/dfu/mcuboot.h>
#include <zephyr/storage/flash_map.h>
#endif

#include <tessera/fault.h>
#include <tessera/module_runtime.h>

#include "fault_internal.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(fault, CONFIG_TESSERA_FAULT_LOG_LEVEL);

/** Milliseconds in a second. */
#define FAULT_SERVICE_MILLISECONDS_PER_SECOND 1000U

BUILD_ASSERT((CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS >= FAULT_QUARANTINE_FAULTS_MINIMUM) &&
		     (CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS <= FAULT_QUARANTINE_FAULTS_MAXIMUM),
	     "default faults before quarantine outside the range");
BUILD_ASSERT((CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S >= FAULT_STABLE_BOOT_TIME_MINIMUM_S) &&
		     (CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S <= FAULT_STABLE_BOOT_TIME_MAXIMUM_S),
	     "default stable-boot time outside the range");

/** Retained RAM region of the board, which keeps the record across soft resets. */
#define FAULT_SERVICE_RETAINED_RAM DT_NODELABEL(retained_ram)

#if DT_NODE_HAS_STATUS_OKAY(FAULT_SERVICE_RETAINED_RAM)
BUILD_ASSERT(sizeof(struct fault_record) <= DT_REG_SIZE(FAULT_SERVICE_RETAINED_RAM),
	     "the fault record does not fit in the retained RAM region");

/** Record of the device, in the retained RAM region: no start-up code writes it. */
static struct fault_record fault_service_record
	__attribute__((section(LINKER_DT_NODE_REGION_NAME(FAULT_SERVICE_RETAINED_RAM))));
#else
/** Record of the device. Without a retained RAM region (native_sim) it lasts one run. */
static struct fault_record fault_service_record;
#endif

/** Bits of fault_service_flags. */
enum fault_service_flag {
	/** The last fault caused the reset of this start-up. */
	FAULT_SERVICE_FLAG_FAULT_CAUSED_RESET,
	/** The application is in Run. */
	FAULT_SERVICE_FLAG_IN_RUN,
	/** The counters were cleared by a stable boot. */
	FAULT_SERVICE_FLAG_STABLE,
};

/** State of this start-up, enum fault_service_flag bits. */
static atomic_t fault_service_flags;
/** Reset reason of this start-up. */
static uint32_t fault_service_reset_cause;
/** Entry into Run, a k_uptime_get_32() value. Valid with FAULT_SERVICE_FLAG_IN_RUN. */
static atomic_t fault_service_run_start_time;
/** Stable-boot time in force (T), in seconds. */
static atomic_t fault_service_stable_boot_time_s =
	ATOMIC_INIT(CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S);

/**
 * @brief Name of a fault kind, for the log.
 *
 * @param kind Fault kind.
 *
 * @return Name.
 */
static const char *fault_service_kind_name(enum fault_kind kind)
{
	static const char *const names[] = {
		[FAULT_KIND_NONE] = "none",
		[FAULT_KIND_FATAL_ERROR] = "fatal error",
		[FAULT_KIND_JOB_TOO_LONG] = "job too long",
		[FAULT_KIND_PING_NOT_ANSWERED] = "ping not answered",
		[FAULT_KIND_WATCHDOG_EXPIRY] = "watchdog expiry",
		[FAULT_KIND_CPU_LOCKUP] = "CPU lockup",
	};

	return ((size_t)kind < ARRAY_SIZE(names)) ? names[kind] : "unknown";
}

/**
 * @brief Name of a module of this image, from its start order.
 *
 * @param module_order Start order of the module (MODULE_RUNTIME_DEFINE()).
 *
 * @return Name of the module, or NULL if no module of this image has the order: a fault that no
 *         module caused, or a module of another image.
 */
const char *fault_module_name(uint32_t module_order)
{
	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		if (module->order == module_order) {
			return module->name;
		}
	}

	return NULL;
}

/**
 * @brief Name of a module from its start order, for the log.
 *
 * @param module_order Start order of the module, or FAULT_MODULE_UNATTRIBUTABLE.
 *
 * @return Name of the module, "unattributable", or "unknown" for an order that no module of this
 *         image has.
 */
static const char *fault_service_module_name(uint32_t module_order)
{
	const char *name;

	if (module_order == FAULT_MODULE_UNATTRIBUTABLE) {
		return "unattributable";
	}

	name = fault_module_name(module_order);

	return (name != NULL) ? name : "unknown";
}

#if defined(CONFIG_BOOTLOADER_MCUBOOT) && defined(CONFIG_MCUBOOT_IMG_MANAGER)
/**
 * @brief Identity of the running image, from its MCUboot header in the primary slot.
 *
 * @param[out] image Identity, all 0 if the header cannot be read.
 */
static void fault_service_image_identity(struct fault_image_identity *image)
{
	struct mcuboot_img_header header;
	int result;

	(void)memset(image, 0, sizeof(*image));

	result = boot_read_bank_header(PARTITION_ID(slot0_partition), &header, sizeof(header));
	if (result < 0) {
		LOG_WRN("Cannot read the header of the image (%d)", result);
		return;
	}

	image->major = header.h.v1.sem_ver.major;
	image->minor = header.h.v1.sem_ver.minor;
	image->revision = header.h.v1.sem_ver.revision;
	image->build_number = header.h.v1.sem_ver.build_num;
	image->size = header.h.v1.image_size;
}
#else
/**
 * @brief Identity of the running image: without MCUboot (native_sim, a build without sysbuild),
 * all 0.
 *
 * @param[out] image Identity.
 */
static void fault_service_image_identity(struct fault_image_identity *image)
{
	(void)memset(image, 0, sizeof(*image));
}
#endif

/**
 * @brief Log the result of the start-up processing.
 *
 * @param result Result of fault_record_boot().
 */
static void fault_service_log_boot(const struct fault_record_boot_result *result)
{
	const struct fault_report *report = &fault_service_record.report;

	LOG_INF("Reset cause 0x%08x, start-up %u", fault_service_reset_cause,
		fault_service_record.boot_count);

	if (result->record_created) {
		LOG_INF("Fault record created");
	} else if (result->counters_cleared) {
		LOG_INF("Fault counters cleared: pin reset or another image");
	} else {
		/* Record kept, with its counters. */
	}

	if (result->fault_caused_reset) {
		LOG_WRN("Reset by a fault: %s in module %s, reason %u, pc 0x%08x, lr 0x%08x",
			fault_service_kind_name(report->kind),
			fault_service_module_name(report->module_order), report->reason,
			report->program_counter, report->link_register);
	}
}

/**
 * @brief Process the record of the device at start-up.
 *
 * Run by the service at start-up with the reset reason of hwinfo, and by the unit tests to
 * simulate a start-up.
 *
 * @param reset_cause Reset reason of this start-up: RESET_* flags of the hwinfo API.
 */
void fault_service_boot(uint32_t reset_cause)
{
	struct fault_image_identity image;
	struct fault_record_boot_result result;
	unsigned int key;

	fault_service_image_identity(&image);

	key = irq_lock();
	fault_record_boot(&fault_service_record, reset_cause, &image, &result);
	irq_unlock(key);

	fault_service_reset_cause = reset_cause;
	(void)atomic_set(&fault_service_flags, 0);
	if (result.fault_caused_reset) {
		atomic_set_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_FAULT_CAUSED_RESET);
	}

	fault_service_log_boot(&result);
}

/**
 * @brief Read and clear the reset reason, then process the record. Run at start-up, before the
 * application starts the modules.
 *
 * @retval 0 Always: without a reset reason the record is processed as after a planned reset.
 */
static int fault_service_init(void)
{
	uint32_t reset_cause = 0U;

	/* Without a reset reason, the record is processed as after a planned reset. */
	if (hwinfo_get_reset_cause(&reset_cause) < 0) {
		reset_cause = 0U;
	}

	/* The reset reason accumulates until cleared: the next start-up sees its own only. */
	(void)hwinfo_clear_reset_cause();

	fault_service_boot(reset_cause);

	return 0;
}

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-9: Zephyr init macro */
SYS_INIT(fault_service_init, APPLICATION, CONFIG_TESSERA_FAULT_INIT_PRIORITY);

/**
 * @brief Store the report of a fault in the record of the device, before the reset.
 *
 * Safe in the fatal error handler: no lock but an interrupt lock. The service fills the image.
 *
 * @param report Report of the fault.
 */
void fault_service_store_report(const struct fault_report *report)
{
	struct fault_report stored = *report;
	unsigned int key = irq_lock();

	stored.image = fault_service_record.image;
	fault_record_store_report(&fault_service_record, &stored);
	irq_unlock(key);
}

/**
 * @brief Get the fault state of this start-up.
 *
 * @param[out] status Fault state.
 */
void fault_status_get(struct fault_status *status)
{
	unsigned int key = irq_lock();

	status->reset_cause = fault_service_reset_cause;
	status->boot_count = fault_service_record.boot_count;
	status->report_valid = fault_service_record.report_valid != 0U;
	status->fault_caused_reset =
		atomic_test_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_FAULT_CAUSED_RESET);
	status->unattributable_faults = fault_service_record.unattributable_faults;
	status->quarantine_faults = fault_service_record.quarantine_faults;
	status->stable_boot_time_s = (uint32_t)atomic_get(&fault_service_stable_boot_time_s);
	status->report = fault_service_record.report;
	irq_unlock(key);
}

/**
 * @brief Get the modules that caused faults in consecutive unstable boots.
 *
 * @param[out] counters Counters, of the modules with at least one fault.
 * @param      size     Number of entries of counters.
 *
 * @return Number of counters written.
 */
size_t fault_counters_get(struct fault_counter *counters, size_t size)
{
	size_t count = 0U;
	unsigned int key = irq_lock();

	for (size_t index = 0U; (index < FAULT_RECORD_COUNTER_COUNT) && (count < size); index++) {
		if (fault_service_record.counter_faults[index] != 0U) {
			counters[count].module_order =
				fault_service_record.counter_module_orders[index];
			counters[count].faults = fault_service_record.counter_faults[index];
			count++;
		}
	}
	irq_unlock(key);

	return count;
}

/**
 * @brief Set the number of faults before quarantine (K), kept in the record.
 *
 * Applies to the next decision on the quarantine, at the next start-up.
 *
 * @param faults K, FAULT_QUARANTINE_FAULTS_MINIMUM to FAULT_QUARANTINE_FAULTS_MAXIMUM.
 *
 * @retval 0       Success.
 * @retval -EINVAL Out of range: K is unchanged.
 */
int fault_quarantine_faults_set(uint32_t faults)
{
	unsigned int key;

	if ((faults < FAULT_QUARANTINE_FAULTS_MINIMUM) ||
	    (faults > FAULT_QUARANTINE_FAULTS_MAXIMUM)) {
		return -EINVAL;
	}

	key = irq_lock();
	if (fault_service_record.quarantine_faults != faults) {
		fault_record_set_quarantine_faults(&fault_service_record, (uint8_t)faults);
	}
	irq_unlock(key);

	return 0;
}

/**
 * @brief Set the stable-boot time (T).
 *
 * Applies to the next check of the stable boot.
 *
 * @param seconds T, FAULT_STABLE_BOOT_TIME_MINIMUM_S to FAULT_STABLE_BOOT_TIME_MAXIMUM_S.
 *
 * @retval 0       Success.
 * @retval -EINVAL Out of range: T is unchanged.
 */
int fault_stable_boot_time_set(uint32_t seconds)
{
	if ((seconds < FAULT_STABLE_BOOT_TIME_MINIMUM_S) ||
	    (seconds > FAULT_STABLE_BOOT_TIME_MAXIMUM_S)) {
		return -EINVAL;
	}

	(void)atomic_set(&fault_service_stable_boot_time_s, (atomic_val_t)seconds);

	return 0;
}

/**
 * @brief Get the quarantined modules.
 *
 * @return Mask of the modules that caused K faults in consecutive unstable boots, one bit per
 *         module_runtime_index(). An essential module is never quarantined: its faults count as
 *         faults that no module caused.
 */
uint32_t fault_quarantined_modules(void)
{
	uint32_t quarantined = 0U;

	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		const uint8_t faults =
			fault_record_module_faults(&fault_service_record, module->order);
		const size_t index = module_runtime_index(module);

		if (!module->essential && (faults >= fault_service_record.quarantine_faults) &&
		    (index < MODULE_RUNTIME_MODULE_COUNT_MAX)) {
			quarantined |= BIT(index);
			LOG_WRN("Module %s quarantined: %u faults", module->name, faults);
		}
	}

	return quarantined;
}

/**
 * @brief Tell whether the faults that no module caused reached the quarantine limit.
 *
 * The faults of the essential modules count as faults that no module caused.
 *
 * @retval true  K faults that no module caused, in consecutive unstable boots: the application
 *               stays in Error.
 * @retval false Fewer.
 */
bool fault_unattributable_limit_reached(void)
{
	uint32_t faults = fault_service_record.unattributable_faults;

	/*
	 * The system cannot run without an essential module: quarantine is no remedy. Its own
	 * counter keeps its faults apart in the fault report.
	 */
	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		if (module->essential) {
			faults += fault_record_module_faults(&fault_service_record, module->order);
		}
	}

	return faults >= fault_service_record.quarantine_faults;
}

/**
 * @brief Tell the service whether the application is in Run, for the stable boot.
 *
 * @param running true when the application enters Run, false when it leaves it.
 */
void fault_run_state_set(bool running)
{
	if (!running) {
		atomic_clear_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_IN_RUN);
		return;
	}

	/* The start time is written before the flag, so it is valid whenever the flag is seen. */
	if (!atomic_test_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_IN_RUN)) {
		(void)atomic_set(&fault_service_run_start_time, (atomic_val_t)k_uptime_get_32());
		atomic_set_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_IN_RUN);
	}
}

/**
 * @brief Clear the counters once the boot is stable.
 *
 * Called periodically by the supervisor. The boot is stable once the application has stayed in
 * Run for T seconds: the counters of the faults are cleared, once per start-up. The last report is
 * kept.
 *
 * @retval true  The counters were cleared by this call.
 * @retval false The boot is not stable yet, or the counters were already cleared.
 */
bool fault_stable_boot_check(void)
{
	const uint32_t run_start_time = (uint32_t)atomic_get(&fault_service_run_start_time);
	unsigned int key;

	if (!atomic_test_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_IN_RUN) ||
	    atomic_test_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_STABLE) ||
	    ((k_uptime_get_32() - run_start_time) <
	     ((uint32_t)atomic_get(&fault_service_stable_boot_time_s) *
	      FAULT_SERVICE_MILLISECONDS_PER_SECOND))) {
		return false;
	}

	key = irq_lock();
	fault_record_clear_counters(&fault_service_record);
	irq_unlock(key);
	atomic_set_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_STABLE);
	LOG_INF("Stable boot: fault counters cleared");

	return true;
}

/**
 * @brief Erase the fault record of the device, as part of the erase of the user data.
 *
 * The last report, the counters and the number of start-ups go, and this start-up no longer counts
 * as caused by a fault. The modules quarantined at this start-up stay so until the next one. The
 * faults before quarantine (K) go back to their default.
 */
void fault_erase(void)
{
	unsigned int key = irq_lock();

	fault_record_erase(&fault_service_record);
	atomic_clear_bit(&fault_service_flags, (int)FAULT_SERVICE_FLAG_FAULT_CAUSED_RESET);
	irq_unlock(key);

	LOG_INF("Fault record erased");
}
