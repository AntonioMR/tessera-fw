/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup fault
 * @brief Fault service: internal interface of the record, the service and the fatal error handler.
 *
 * The record functions work on a record given by the caller, so that the unit tests run several
 * start-ups on a record of their own. The service keeps the record of the device in the retained
 * RAM region.
 */

#ifndef TESSERA_FAULT_INTERNAL_H_
#define TESSERA_FAULT_INTERNAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>

#include <tessera/fault.h>
#include <tessera/module_runtime.h>

/** Value of fault_record.magic in a record written by the service. */
#define FAULT_RECORD_MAGIC 0x544C4654U

/** Layout of the record: changed with every change of struct fault_record. */
#define FAULT_RECORD_LAYOUT 2U

/** Counters of the record: one per module that can be defined. */
#define FAULT_RECORD_COUNTER_COUNT MODULE_RUNTIME_MODULE_COUNT_MAX

/** Highest value of a fault counter: it stays there. */
#define FAULT_RECORD_FAULTS_MAX UINT8_MAX

/**
 * Record of the faults, kept in retained RAM. check is the CRC-32 of every byte before it: a
 * record whose magic, layout, size or check does not match is not valid.
 */
struct fault_record {
	/** FAULT_RECORD_MAGIC. */
	uint32_t magic;
	/** FAULT_RECORD_LAYOUT. */
	uint16_t layout;
	/** sizeof(struct fault_record). */
	uint16_t size;
	/** Image of the last start-up. */
	struct fault_image_identity image;
	/** Start-ups since the record was created. */
	uint32_t boot_count;
	/** Faults that no module caused, in consecutive unstable boots. */
	uint8_t unattributable_faults;
	/** report holds a fault. */
	uint8_t report_valid;
	/** report holds a fault not counted yet: it caused the next reset. */
	uint8_t report_pending;
	/** Faults before quarantine (K) of the counters. */
	uint8_t quarantine_faults;
	/** Last fault. */
	struct fault_report report;
	/** Module order of each counter. Meaningful when its faults are not 0. */
	uint32_t counter_module_orders[FAULT_RECORD_COUNTER_COUNT];
	/** Faults of each counter, 0 for a free counter. */
	uint8_t counter_faults[FAULT_RECORD_COUNTER_COUNT];
	/** CRC-32 (IEEE) of the bytes before this member. */
	uint32_t check;
};

/** Result of the start-up processing of a record. */
struct fault_record_boot_result {
	/** The reset of this start-up was a fault, counted now. */
	bool fault_caused_reset;
	/** The record was not valid, or a power-on reset cleared it: it starts again, empty. */
	bool record_created;
	/** A pin reset or another image cleared the counters. */
	bool counters_cleared;
};

/**
 * @brief Tell whether a record is valid: magic, layout, size and check.
 *
 * @param record Record.
 *
 * @retval true  The record is valid.
 * @retval false It is not.
 */
bool fault_record_is_valid(const struct fault_record *record);

/**
 * @brief Process a record at start-up: count the fault that caused the reset.
 *
 * @param      record      Record, valid or not.
 * @param      reset_cause Reset reason of this start-up: RESET_* flags of the hwinfo API.
 * @param      image       Image of this start-up.
 * @param[out] result      What the processing did.
 */
void fault_record_boot(struct fault_record *record, uint32_t reset_cause,
		       const struct fault_image_identity *image,
		       struct fault_record_boot_result *result);

/**
 * @brief Store the report of a fault, counted at the next start-up.
 *
 * @param record Valid record.
 * @param report Report of the fault.
 */
void fault_record_store_report(struct fault_record *record, const struct fault_report *report);

/**
 * @brief Faults of a module in a record.
 *
 * @param record       Valid record.
 * @param module_order Start order of the module.
 *
 * @return Number of faults of the module.
 */
uint8_t fault_record_module_faults(const struct fault_record *record, uint32_t module_order);

/**
 * @brief Clear the fault counters of a record, and keep its report.
 *
 * @param record Valid record.
 */
void fault_record_clear_counters(struct fault_record *record);

/**
 * @brief Erase a record: no report, no counter, a first start-up and the default faults before
 * quarantine. The image of the start-up stays, so that the next one is not taken for another image.
 *
 * @param record Valid record.
 */
void fault_record_erase(struct fault_record *record);

/**
 * @brief Set the faults before quarantine (K) of a record.
 *
 * @param record Valid record.
 * @param faults K.
 */
void fault_record_set_quarantine_faults(struct fault_record *record, uint8_t faults);

/**
 * @brief Process the record of the device at start-up.
 *
 * Run by the service at start-up with the reset reason of hwinfo, and by the unit tests to
 * simulate a start-up.
 *
 * @param reset_cause Reset reason of this start-up: RESET_* flags of the hwinfo API.
 */
void fault_service_boot(uint32_t reset_cause);

/**
 * @brief Store the report of a fault in the record of the device, before the reset.
 *
 * Safe in the fatal error handler: no lock but an interrupt lock. The service fills the image.
 *
 * @param report Report of the fault.
 */
void fault_service_store_report(const struct fault_report *report);

/**
 * @brief Record a fatal error of Zephyr, attributed to the module of the thread.
 *
 * @param reason Reason given by Zephyr.
 * @param esf    Exception stack frame, or NULL.
 * @param thread Thread that was running.
 */
void fault_handler_record(unsigned int reason, const struct arch_esf *esf, k_tid_t thread);

/** What the supervisor does for a module on a check period. */
enum fault_supervision_action {
	/** Nothing: the module is healthy. */
	FAULT_SUPERVISION_ACTION_NONE,
	/** Send a ping: the module has been idle for the maximum silence. */
	FAULT_SUPERVISION_ACTION_PING,
	/** Fault: a work item has run longer than its job time limit. */
	FAULT_SUPERVISION_ACTION_JOB_TOO_LONG,
	/** Fault: the ping has not run within the ping response time, and the queue has made no
	 * progress meanwhile.
	 */
	FAULT_SUPERVISION_ACTION_PING_NOT_ANSWERED,
};

/** Ping of the supervisor to a module. */
struct fault_supervision_ping {
	/** A ping was sent and has not been seen to run. */
	bool sent;
	/** When the ping was sent, a k_uptime_get_32() value. Valid when sent. */
	uint32_t time;
};

/**
 * @brief Decide the action of the supervisor for a module.
 *
 * @param      status  Supervision view of the module.
 * @param      ping    Ping of the supervisor to the module: cleared once the ping has run, or when
 *                     the module does not run.
 * @param      now     Time of the check, a k_uptime_get_32() value.
 * @param[out] elapsed For a fault: time the work item has run, or since the ping or the last
 *                     activity, in milliseconds.
 *
 * @return Action.
 */
enum fault_supervision_action fault_supervision_check(const struct module_runtime_status *status,
						      struct fault_supervision_ping *ping,
						      uint32_t now, uint32_t *elapsed);

/**
 * @brief Run one check period of the supervisor, without the watchdog: check every module that
 * runs, send the pings, and record the first fault.
 *
 * @retval true  A fault was recorded: the caller reboots the device.
 * @retval false Every module is healthy.
 */
bool fault_supervisor_step(void);

/**
 * @brief Forget the pings that the supervisor sent. For the unit tests.
 */
void fault_supervisor_reset(void);

/** State of the loop of the supervisor between two check periods. */
struct fault_supervisor_loop {
	/** The stacks have been measured since the start-up. */
	bool stacks_measured;
	/** Time of the last measurement of the stacks, a k_uptime_get_32() value. */
	uint32_t stacks_time;
};

/**
 * @brief Start the supervisor: the hardware watchdog, and the state of its loop.
 *
 * @param[out] loop State of the loop.
 */
void fault_supervisor_start(struct fault_supervisor_loop *loop);

/**
 * @brief Run one check period of the supervisor: check the modules, feed the watchdog, clear the
 * counters of a stable boot and measure the stacks when due.
 *
 * @param      loop   State of the loop.
 * @param[out] period Time until the next check period, in milliseconds.
 *
 * @retval true  A fault was recorded: the caller reboots the device.
 * @retval false Every module is healthy.
 */
bool fault_supervisor_iterate(struct fault_supervisor_loop *loop, uint32_t *period);

/**
 * @brief Tell whether a stack has less free space than CONFIG_TESSERA_FAULT_STACK_LOW_PERCENT.
 *
 * @param size   Size of the stack, in bytes.
 * @param unused Least unused space, in bytes.
 *
 * @retval true  The free space is below the limit.
 * @retval false It is not.
 */
bool fault_stack_is_low(size_t size, size_t unused);

/**
 * @brief Measure the unused space of the stacks of the module queues and of the calling thread,
 * the supervisor.
 */
void fault_supervisor_stacks_measure(void);

#endif /* TESSERA_FAULT_INTERNAL_H_ */
