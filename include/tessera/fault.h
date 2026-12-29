/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup fault
 * @brief Fault service: public interface.
 */

#ifndef TESSERA_FAULT_H_
#define TESSERA_FAULT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/toolchain.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup fault Fault
 * @ingroup platform_layer
 * @brief Fatal faults: their record in retained RAM, the reset reason and module quarantine.
 *
 * Every fatal fault ends in a reset. Before the reset, the fatal error handler records the fault
 * report, with the module that caused it, in a record kept in the retained RAM region of the board
 * (devicetree node retained_ram). At the next start-up the service reads the reset reason, counts
 * the fault against its module and keeps the report for the application and the management
 * interface. A reset of the hardware watchdog or a lockup of the CPU, found from the reset reason,
 * counts as a fault that no module caused.
 *
 * A module that causes K faults in consecutive unstable boots is quarantined: the application does
 * not start it. A boot is stable once the application has stayed in Run for T seconds without a
 * fault: the counters are cleared. The faults that no module caused have a counter of their own.
 * K and T are runtime parameters, given by fault_quarantine_faults_set() and
 * fault_stable_boot_time_set(); until then K is the value of the record and T is
 * CONFIG_TESSERA_FAULT_STABLE_BOOT_TIME_S. K is kept in the record with the counters it applies
 * to: a new record starts with CONFIG_TESSERA_FAULT_QUARANTINE_FAULTS, and the quarantine of a
 * start-up, decided before any module starts, uses the K of the start-ups that counted the
 * faults.
 *
 * The record survives the soft resets of the firmware and System OFF. A power-on reset clears it.
 * After a watchdog or pin reset the content of the RAM is not guaranteed (nRF52840 product
 * specification v1.11, section 5.3.6.8): a record that fails its check starts again, empty. The
 * counters also start again after a pin reset (the RESET button: a fresh start) and when another
 * image runs.
 *
 * The supervisor runs in the main thread, the highest priority of the firmware, and is the only
 * context that feeds the hardware watchdog. On every check period it checks each module that runs:
 * a work item that runs longer than its job time limit is a fault; a module idle for
 * CONFIG_TESSERA_FAULT_SUPERVISOR_MAX_SILENCE_S gets a ping, an empty work item, and a ping not run
 * within CONFIG_TESSERA_FAULT_SUPERVISOR_PING_RESPONSE_MS while its queue makes no progress is a
 * fault. A fault is recorded with its module and the device reboots; otherwise the watchdog is
 * fed. If the supervisor itself stops, the watchdog resets the device. Once the boot is stable,
 * and then periodically, it measures the unused space of every stack.
 * @{
 */

/** Smallest number of faults before quarantine (K). */
#define FAULT_QUARANTINE_FAULTS_MINIMUM 2U

/** Largest number of faults before quarantine (K). */
#define FAULT_QUARANTINE_FAULTS_MAXIMUM 10U

/** Shortest stable-boot time (T), in seconds. */
#define FAULT_STABLE_BOOT_TIME_MINIMUM_S 10U

/** Longest stable-boot time (T), in seconds. */
#define FAULT_STABLE_BOOT_TIME_MAXIMUM_S 600U

/** Module order of a fault that no module caused. */
#define FAULT_MODULE_UNATTRIBUTABLE UINT32_MAX

/** Kind of a fault. */
enum fault_kind {
	/** No fault. */
	FAULT_KIND_NONE,
	/** Fatal error of Zephyr: CPU exception, stack overflow, assert, kernel panic or oops. */
	FAULT_KIND_FATAL_ERROR,
	/** A work item ran longer than its job time limit, found by the supervisor. */
	FAULT_KIND_JOB_TOO_LONG,
	/** A module did not run a ping within the ping response time, found by the supervisor. */
	FAULT_KIND_PING_NOT_ANSWERED,
	/** The hardware watchdog reset the device: the supervisor stopped. */
	FAULT_KIND_WATCHDOG_EXPIRY,
	/** The CPU locked up: a fault while it handled a fault. */
	FAULT_KIND_CPU_LOCKUP,
};

/** Identity of an image: the version and the size from its MCUboot header. */
struct fault_image_identity {
	/** Major version. */
	uint8_t major;
	/** Minor version. */
	uint8_t minor;
	/** Revision. */
	uint16_t revision;
	/** Build number. */
	uint32_t build_number;
	/** Size of the image, in bytes. 0, as the version, without MCUboot. */
	uint32_t size;
};

/**
 * Report of a fault. It holds no memory content and no data register, which could hold secrets:
 * it leaves the device through the management interface.
 */
struct fault_report {
	/** Kind of the fault. */
	enum fault_kind kind;
	/** Start order of the module that caused it (MODULE_RUNTIME_DEFINE()), or
	 * FAULT_MODULE_UNATTRIBUTABLE.
	 */
	uint32_t module_order;
	/** FAULT_KIND_FATAL_ERROR: reason given by Zephyr, an enum k_fatal_error_reason value or an
	 * ARM reason that tells the kind of the CPU exception.
	 */
	uint32_t reason;
	/** Supervision faults: time the work item had run, or since the ping, in milliseconds. */
	uint32_t elapsed;
	/** FAULT_KIND_FATAL_ERROR on ARM: program counter of the fault. */
	uint32_t program_counter;
	/** FAULT_KIND_FATAL_ERROR on ARM: link register of the fault. */
	uint32_t link_register;
	/** FAULT_KIND_FATAL_ERROR on ARM: program status register (xPSR) of the fault. */
	uint32_t program_status;
	/** Time since the start-up of the image, in milliseconds. 0 for a fault found from the
	 * reset reason.
	 */
	uint32_t uptime;
	/** Image that ran. */
	struct fault_image_identity image;
};

/** Fault state of this start-up. */
struct fault_status {
	/** Reset reason of this start-up: RESET_* flags of the hwinfo API. */
	uint32_t reset_cause;
	/** Start-ups since the record was created, this one included. */
	uint32_t boot_count;
	/** report holds the last fault, of this reset or of an earlier one. */
	bool report_valid;
	/** The last fault caused the reset of this start-up. */
	bool fault_caused_reset;
	/** Faults that no module caused, in consecutive unstable boots. */
	uint8_t unattributable_faults;
	/** Faults before quarantine in force (K), kept in the record. */
	uint8_t quarantine_faults;
	/** Stable-boot time in force (T), in seconds. */
	uint32_t stable_boot_time_s;
	/** Last fault. Valid when report_valid. */
	struct fault_report report;
};

/** Faults of a module in consecutive unstable boots. */
struct fault_counter {
	/** Start order of the module. */
	uint32_t module_order;
	/** Number of faults. */
	uint8_t faults;
};

/** Stack use of a thread, measured by the supervisor. */
struct fault_stack_usage {
	/** Start order of the module of the queue, or FAULT_MODULE_UNATTRIBUTABLE for the
	 * supervisor (the main thread).
	 */
	uint32_t module_order;
	/** Name of the module, or "supervisor". */
	const char *name;
	/** Size of the stack, in bytes. */
	uint32_t size;
	/** Least unused space since the start-up, in bytes. */
	uint32_t unused;
	/** Less than CONFIG_TESSERA_FAULT_STACK_LOW_PERCENT of the stack is free. */
	bool low;
};

/**
 * @brief Get the fault state of this start-up.
 *
 * @param[out] status Fault state.
 */
void fault_status_get(struct fault_status *status);

/**
 * @brief Get the modules that caused faults in consecutive unstable boots.
 *
 * @param[out] counters Counters, of the modules with at least one fault.
 * @param      size     Number of entries of counters.
 *
 * @return Number of counters written.
 */
size_t fault_counters_get(struct fault_counter *counters, size_t size);

/**
 * @brief Name of a module of this image, from its start order.
 *
 * @param module_order Start order of the module (MODULE_RUNTIME_DEFINE()).
 *
 * @return Name of the module, or NULL if no module of this image has the order: a fault that no
 *         module caused, or a module of another image.
 */
const char *fault_module_name(uint32_t module_order);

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
int fault_quarantine_faults_set(uint32_t faults);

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
int fault_stable_boot_time_set(uint32_t seconds);

/**
 * @brief Get the quarantined modules.
 *
 * @return Mask of the modules that caused K faults in consecutive unstable boots, one bit per
 *         module_runtime_index(). An essential module is never quarantined: its faults count as
 *         faults that no module caused.
 */
uint32_t fault_quarantined_modules(void);

/**
 * @brief Tell whether the faults that no module caused reached the quarantine limit.
 *
 * The faults of the essential modules count as faults that no module caused.
 *
 * @retval true  K faults that no module caused, in consecutive unstable boots: the application
 *               stays in Error.
 * @retval false Fewer.
 */
bool fault_unattributable_limit_reached(void);

/**
 * @brief Tell the service whether the application is in Run, for the stable boot.
 *
 * @param running true when the application enters Run, false when it leaves it.
 */
void fault_run_state_set(bool running);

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
bool fault_stable_boot_check(void);

/**
 * @brief Erase the fault record of the device, as part of the erase of the user data.
 *
 * The last report, the counters and the number of start-ups go, and this start-up no longer counts
 * as caused by a fault. The modules quarantined at this start-up stay so until the next one. The
 * faults before quarantine (K) go back to their default.
 */
void fault_erase(void);

/**
 * @brief Run the supervisor in the calling thread, the main thread: start the hardware watchdog,
 * then check the modules on every check period.
 *
 * Does not return: a fault reboots the device.
 */
FUNC_NORETURN void fault_supervisor_run(void);

/**
 * @brief Get the stack use of the module queues and of the supervisor, as last measured.
 *
 * @param[out] usages Stack uses.
 * @param      size   Number of entries of usages.
 *
 * @return Number of stack uses written, 0 before the first measurement.
 */
size_t fault_stack_usages_get(struct fault_stack_usage *usages, size_t size);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_FAULT_H_ */
