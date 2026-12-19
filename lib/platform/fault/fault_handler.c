/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup fault
 * @brief Fault service: the fatal error handler.
 *
 * Every fatal error of Zephyr (CPU exception, stack overflow, assert, kernel panic or oops) is
 * recorded with the module of the thread that was running, then the device reboots, in debug and
 * release builds alike. Zephyr has already logged the error and, in debug builds, the core dump.
 * Zephyr clears the fault status registers of the CPU before it calls the handler: the reason it
 * gives tells the kind of the CPU exception.
 */

#include <stdint.h>

#include <zephyr/fatal.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/sys/reboot.h>

#include <tessera/fault.h>
#include <tessera/module_runtime.h>

#include "fault_internal.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(fault, CONFIG_TESSERA_FAULT_LOG_LEVEL);

#ifdef CONFIG_ARM
/** Exception number field of the program status register: not 0 in an interrupt handler. */
#define FAULT_HANDLER_EXCEPTION_NUMBER_MASK 0x1FFU
#endif

/**
 * @brief Record a fatal error of Zephyr, attributed to the module of the thread.
 *
 * @param reason Reason given by Zephyr.
 * @param esf    Exception stack frame, or NULL.
 * @param thread Thread that was running.
 *
 * @internal
 * A fault in an interrupt handler, or in a thread that is not the queue of a module (the
 * supervisor, the system work queue, the threads of the BLE and USB stacks), is not attributable.
 * On ARM the stacked program status register tells whether the fault happened in an interrupt
 * handler, and the frame gives the program counter and the link register. The data registers are
 * not recorded: they could hold secrets.
 * @endinternal
 */
void fault_handler_record(unsigned int reason, const struct arch_esf *esf, k_tid_t thread)
{
	struct fault_report report = {
		.kind = FAULT_KIND_FATAL_ERROR,
		.module_order = FAULT_MODULE_UNATTRIBUTABLE,
		.reason = reason,
		.uptime = k_uptime_get_32(),
	};
	const struct module_runtime_module *module = module_runtime_get_by_thread(thread);

#ifdef CONFIG_ARM
	if (esf != NULL) {
		report.program_counter = esf->basic.pc;
		report.link_register = esf->basic.lr;
		report.program_status = esf->basic.xpsr;
		if ((esf->basic.xpsr & FAULT_HANDLER_EXCEPTION_NUMBER_MASK) != 0U) {
			/* In an interrupt handler: the interrupted thread did not cause it. */
			module = NULL;
		}
	}
#else
	ARG_UNUSED(esf);
#endif

	if (module != NULL) {
		report.module_order = module->order;
	}

	fault_service_store_report(&report);
}

#ifdef CONFIG_TESSERA_FAULT_HANDLER
/**
 * @brief Fatal error handler of Zephyr: record the fault, then reboot.
 *
 * @param reason Reason given by Zephyr.
 * @param esf    Exception stack frame, or NULL.
 *
 * @internal
 * With CONFIG_TESSERA_FAULT_HALT_ON_FATAL the device stops instead, for a debug probe: the fault is
 * recorded all the same, and counted at the next reset.
 * @endinternal
 */
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	fault_handler_record(reason, esf, k_current_get());

	LOG_PANIC();

	if (IS_ENABLED(CONFIG_TESSERA_FAULT_HALT_ON_FATAL)) {
		LOG_ERR("Fatal error %u recorded: halted", reason);
		(void)arch_irq_lock();
		for (;;) {
			/* Halted for the debug probe. */
		}
	}

	LOG_ERR("Fatal error %u recorded: rebooting", reason);
	sys_reboot(SYS_REBOOT_COLD);
}
#endif
