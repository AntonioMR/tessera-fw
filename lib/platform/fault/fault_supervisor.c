/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup fault
 * @brief Fault service: the supervisor of the module queues and the hardware watchdog.
 *
 * See <tessera/fault.h>. The supervisor is a plain loop in the main thread, not a work queue: it
 * does not depend on the mechanism it supervises.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/watchdog.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/spinlock.h>
#include <zephyr/sys/iterable_sections.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/sys/util.h>

#ifdef CONFIG_TESSERA_POWER
#include <tessera/power.h>
#endif

#include <tessera/fault.h>
#include <tessera/module_runtime.h>

#include "fault_internal.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(fault, CONFIG_TESSERA_FAULT_LOG_LEVEL);

/** Milliseconds in a second. */
#define FAULT_SUPERVISOR_MILLISECONDS_PER_SECOND 1000U

/** Idle time of a module before the supervisor sends it a ping, in milliseconds. */
#define FAULT_SUPERVISOR_MAX_SILENCE_MS                                                            \
	((uint32_t)CONFIG_TESSERA_FAULT_SUPERVISOR_MAX_SILENCE_S *                                 \
	 FAULT_SUPERVISOR_MILLISECONDS_PER_SECOND)

/** Time between two measurements of the stacks, in milliseconds. */
#define FAULT_SUPERVISOR_STACK_CHECK_PERIOD_MS                                                     \
	((uint32_t)CONFIG_TESSERA_FAULT_STACK_CHECK_PERIOD_S *                                     \
	 FAULT_SUPERVISOR_MILLISECONDS_PER_SECOND)

/** Percentage of a whole. */
#define FAULT_SUPERVISOR_PERCENT 100U

/** Stack uses: one per module queue and one for the supervisor. */
#define FAULT_SUPERVISOR_STACK_USAGE_COUNT (MODULE_RUNTIME_MODULE_COUNT_MAX + 1U)

#ifdef CONFIG_TESSERA_FAULT_WATCHDOG
/* Fed once per check period: the timeout leaves room for two periods on battery. */
BUILD_ASSERT(CONFIG_TESSERA_FAULT_WATCHDOG_TIMEOUT_MS >
		     (2 * CONFIG_TESSERA_FAULT_SUPERVISOR_PERIOD_BATTERY_MS),
	     "the watchdog timeout must exceed two check periods");

/** Hardware watchdog of the board. */
static const struct device *const fault_supervisor_watchdog = DEVICE_DT_GET(DT_ALIAS(watchdog0));

/** Watchdog channel, negative when the watchdog is not running. */
static int fault_supervisor_watchdog_channel = -1;
#endif

/** Ping of the supervisor to each module, by module_runtime_index(). */
static struct fault_supervision_ping fault_supervisor_pings[MODULE_RUNTIME_MODULE_COUNT_MAX];

/** Last measured stack uses. */
static struct fault_stack_usage fault_supervisor_stack_usages[FAULT_SUPERVISOR_STACK_USAGE_COUNT];
/** Number of entries of fault_supervisor_stack_usages, 0 before the first measurement. */
static size_t fault_supervisor_stack_usage_count;
/** Lock of the stack uses, which the management interface reads. */
static struct k_spinlock fault_supervisor_stack_lock;

/**
 * @brief Tell whether a time is later than another, across the wrap of k_uptime_get_32().
 *
 * @param time      Time.
 * @param reference Reference time.
 *
 * @retval true  time is after reference.
 * @retval false It is not.
 */
static bool fault_supervisor_is_after(uint32_t time, uint32_t reference)
{
	return (int32_t)(time - reference) > 0;
}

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
 *
 * @internal
 * A busy module is judged by the job time limit of its running work item only: a ping waits in
 * the queue behind it. A pending ping is a fault only when no work item has ended since the ping
 * either, so that a queue with a backlog, which makes progress, is not flagged.
 * @endinternal
 */
enum fault_supervision_action fault_supervision_check(const struct module_runtime_status *status,
						      struct fault_supervision_ping *ping,
						      uint32_t now, uint32_t *elapsed)
{
	uint32_t progress_time;

	*elapsed = 0U;

	if (status->busy) {
		*elapsed = now - status->job_start_time;
		return (*elapsed > status->job_time_limit) ? FAULT_SUPERVISION_ACTION_JOB_TOO_LONG
							   : FAULT_SUPERVISION_ACTION_NONE;
	}

	if (!status->initialised) {
		ping->sent = false;
		return FAULT_SUPERVISION_ACTION_NONE;
	}

	if (ping->sent) {
		if (!status->ping_pending) {
			ping->sent = false;
			return FAULT_SUPERVISION_ACTION_NONE;
		}

		progress_time = fault_supervisor_is_after(status->last_activity_time, ping->time)
					? status->last_activity_time
					: ping->time;
		*elapsed = now - progress_time;

		return (*elapsed > CONFIG_TESSERA_FAULT_SUPERVISOR_PING_RESPONSE_MS)
			       ? FAULT_SUPERVISION_ACTION_PING_NOT_ANSWERED
			       : FAULT_SUPERVISION_ACTION_NONE;
	}

	return ((now - status->last_activity_time) > FAULT_SUPERVISOR_MAX_SILENCE_MS)
		       ? FAULT_SUPERVISION_ACTION_PING
		       : FAULT_SUPERVISION_ACTION_NONE;
}

/**
 * @brief Record a supervision fault of a module.
 *
 * @param kind    FAULT_KIND_JOB_TOO_LONG or FAULT_KIND_PING_NOT_ANSWERED.
 * @param module  Module.
 * @param elapsed Time the work item had run, or since the ping, in milliseconds.
 * @param now     Time of the check, a k_uptime_get_32() value.
 */
static void fault_supervisor_record(enum fault_kind kind,
				    const struct module_runtime_module *module, uint32_t elapsed,
				    uint32_t now)
{
	const struct fault_report report = {
		.kind = kind,
		.module_order = module->order,
		.elapsed = elapsed,
		.uptime = now,
	};

	fault_service_store_report(&report);
	LOG_ERR("Supervision fault of module %s: %s after %u ms", module->name,
		(kind == FAULT_KIND_JOB_TOO_LONG) ? "job too long" : "ping not answered", elapsed);
}

/**
 * @brief Send a ping to a module and remember it.
 *
 * @param module Module.
 * @param ping   Ping of the supervisor to the module.
 * @param now    Time of the check, a k_uptime_get_32() value.
 */
static void fault_supervisor_ping(const struct module_runtime_module *module,
				  struct fault_supervision_ping *ping, uint32_t now)
{
	const int result = module_runtime_ping(module);

	/* A ping already pending counts as sent now: its time runs from this check. */
	if ((result == 0) || (result == -EALREADY)) {
		ping->sent = true;
		ping->time = now;
	}
}

/**
 * @brief Run one check period of the supervisor, without the watchdog: check every module that
 * runs, send the pings, and record the first fault.
 *
 * @retval true  A fault was recorded: the caller reboots the device.
 * @retval false Every module is healthy.
 *
 * @internal
 * A module that is not prepared (quarantined, or not started) is not supervised.
 * @endinternal
 */
bool fault_supervisor_step(void)
{
	const uint32_t now = k_uptime_get_32();

	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		const size_t index = module_runtime_index(module);
		struct module_runtime_status status;
		uint32_t elapsed;

		/* A module beyond the mask is never prepared: module_runtime_prepare_all() refuses
		 * more than MODULE_RUNTIME_MODULE_COUNT_MAX modules.
		 */
		module_runtime_status_get(module, &status);
		if (!status.prepared || (index >= MODULE_RUNTIME_MODULE_COUNT_MAX)) {
			continue;
		}

		switch (fault_supervision_check(&status, &fault_supervisor_pings[index], now,
						&elapsed)) {
		case FAULT_SUPERVISION_ACTION_PING:
			fault_supervisor_ping(module, &fault_supervisor_pings[index], now);
			break;
		case FAULT_SUPERVISION_ACTION_JOB_TOO_LONG:
			fault_supervisor_record(FAULT_KIND_JOB_TOO_LONG, module, elapsed, now);
			return true;
		case FAULT_SUPERVISION_ACTION_PING_NOT_ANSWERED:
			fault_supervisor_record(FAULT_KIND_PING_NOT_ANSWERED, module, elapsed, now);
			return true;
		default:
			break;
		}
	}

	return false;
}

/**
 * @brief Forget the pings that the supervisor sent. For the unit tests.
 */
void fault_supervisor_reset(void)
{
	for (size_t index = 0U; index < ARRAY_SIZE(fault_supervisor_pings); index++) {
		fault_supervisor_pings[index].sent = false;
	}
}

/**
 * @brief Tell whether a stack has less free space than CONFIG_TESSERA_FAULT_STACK_LOW_PERCENT.
 *
 * @param size   Size of the stack, in bytes.
 * @param unused Least unused space, in bytes.
 *
 * @retval true  The free space is below the limit.
 * @retval false It is not.
 */
bool fault_stack_is_low(size_t size, size_t unused)
{
	return ((uint64_t)unused * FAULT_SUPERVISOR_PERCENT) <
	       ((uint64_t)size * CONFIG_TESSERA_FAULT_STACK_LOW_PERCENT);
}

/**
 * @brief Fill a stack use, and log a stack low on space.
 *
 * @param[out] usage        Stack use.
 * @param      module_order Start order of the module, or FAULT_MODULE_UNATTRIBUTABLE for the
 *                          supervisor.
 * @param      name         Name of the module, or "supervisor".
 * @param      size         Size of the stack, in bytes.
 * @param      unused       Least unused space, in bytes.
 */
static void fault_supervisor_stack_usage_fill(struct fault_stack_usage *usage,
					      uint32_t module_order, const char *name, size_t size,
					      size_t unused)
{
	usage->module_order = module_order;
	usage->name = name;
	usage->size = (uint32_t)size;
	usage->unused = (uint32_t)unused;
	usage->low = fault_stack_is_low(size, unused);

	if (usage->low) {
		LOG_WRN("Stack of %s low: %zu of %zu bytes unused", name, unused, size);
	}
}

/**
 * @brief Measure the unused space of the stacks of the module queues and of the calling thread,
 * the supervisor.
 */
void fault_supervisor_stacks_measure(void)
{
	struct fault_stack_usage usages[FAULT_SUPERVISOR_STACK_USAGE_COUNT];
	const struct k_thread *supervisor = k_current_get();
	size_t count = 0U;
	size_t unused;
	k_spinlock_key_t key;

	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		if ((count < MODULE_RUNTIME_MODULE_COUNT_MAX) &&
		    (module_runtime_stack_unused_get(module, &unused) == 0)) {
			fault_supervisor_stack_usage_fill(&usages[count], module->order,
							  module->name, module->stack_size, unused);
			count++;
		}
	}

	if (k_thread_stack_space_get(supervisor, &unused) == 0) {
		fault_supervisor_stack_usage_fill(&usages[count], FAULT_MODULE_UNATTRIBUTABLE,
						  "supervisor", supervisor->stack_info.size,
						  unused);
		count++;
	}

	key = k_spin_lock(&fault_supervisor_stack_lock);
	for (size_t index = 0U; index < count; index++) {
		fault_supervisor_stack_usages[index] = usages[index];
	}
	fault_supervisor_stack_usage_count = count;
	k_spin_unlock(&fault_supervisor_stack_lock, key);
}

/**
 * @brief Get the stack use of the module queues and of the supervisor, as last measured.
 *
 * @param[out] usages Stack uses.
 * @param      size   Number of entries of usages.
 *
 * @return Number of stack uses written, 0 before the first measurement.
 */
size_t fault_stack_usages_get(struct fault_stack_usage *usages, size_t size)
{
	k_spinlock_key_t key = k_spin_lock(&fault_supervisor_stack_lock);
	const size_t count = MIN(size, fault_supervisor_stack_usage_count);

	for (size_t index = 0U; index < count; index++) {
		usages[index] = fault_supervisor_stack_usages[index];
	}
	k_spin_unlock(&fault_supervisor_stack_lock, key);

	return count;
}

#ifdef CONFIG_TESSERA_FAULT_WATCHDOG
/**
 * @brief Start the hardware watchdog, or take over the one that runs since a soft reset.
 *
 * @internal
 * The watchdog of the nRF52840 keeps running across a soft reset with the configuration of the
 * previous image, which ignores a new one: the same timeout and channel take it over.
 * @endinternal
 */
static void fault_supervisor_watchdog_start(void)
{
	const struct wdt_timeout_cfg config = {
		.window.max = CONFIG_TESSERA_FAULT_WATCHDOG_TIMEOUT_MS,
		.flags = WDT_FLAG_RESET_SOC,
	};
	int result;

	if (!device_is_ready(fault_supervisor_watchdog)) {
		LOG_ERR("Watchdog not ready");
		return;
	}

	result = wdt_install_timeout(fault_supervisor_watchdog, &config);
	if (result < 0) {
		LOG_ERR("Watchdog timeout not installed (%d)", result);
		return;
	}

	fault_supervisor_watchdog_channel = result;
	result = wdt_setup(fault_supervisor_watchdog, WDT_OPT_PAUSE_HALTED_BY_DBG);
	if (result < 0) {
		LOG_ERR("Watchdog not started (%d)", result);
		fault_supervisor_watchdog_channel = -1;
		return;
	}

	LOG_INF("Watchdog started: %u ms", CONFIG_TESSERA_FAULT_WATCHDOG_TIMEOUT_MS);
}

/**
 * @brief Feed the hardware watchdog.
 */
static void fault_supervisor_watchdog_feed(void)
{
	if (fault_supervisor_watchdog_channel >= 0) {
		(void)wdt_feed(fault_supervisor_watchdog, fault_supervisor_watchdog_channel);
	}
}
#else
/**
 * @brief Start the hardware watchdog: none on this board.
 */
static void fault_supervisor_watchdog_start(void)
{
	LOG_INF("No hardware watchdog: modules supervised without it");
}

/**
 * @brief Feed the hardware watchdog: none on this board.
 */
static void fault_supervisor_watchdog_feed(void)
{
}
#endif

/**
 * @brief Check period of the supervisor, from the power source.
 *
 * @return Period in milliseconds: shorter on USB power than on battery.
 */
static uint32_t fault_supervisor_period(void)
{
#ifdef CONFIG_TESSERA_POWER
	struct power_state_message power_state;

	if ((zbus_chan_read(&power_state_channel, &power_state, K_NO_WAIT) == 0) &&
	    (power_state.source == POWER_SOURCE_USB)) {
		return CONFIG_TESSERA_FAULT_SUPERVISOR_PERIOD_USB_MS;
	}
#endif

	return CONFIG_TESSERA_FAULT_SUPERVISOR_PERIOD_BATTERY_MS;
}

/**
 * @brief Start the supervisor: the hardware watchdog, and the state of its loop.
 *
 * @param[out] loop State of the loop.
 */
void fault_supervisor_start(struct fault_supervisor_loop *loop)
{
	loop->stacks_measured = false;
	loop->stacks_time = 0U;
	fault_supervisor_watchdog_start();
}

/**
 * @brief Run one check period of the supervisor: check the modules, feed the watchdog, clear the
 * counters of a stable boot and measure the stacks when due.
 *
 * @param      loop   State of the loop.
 * @param[out] period Time until the next check period, in milliseconds.
 *
 * @retval true  A fault was recorded: the caller reboots the device.
 * @retval false Every module is healthy.
 *
 * @internal
 * The watchdog is fed only after a check without a fault. The stacks are measured once the boot is
 * stable, when the modules have run their usual work, and then every
 * CONFIG_TESSERA_FAULT_STACK_CHECK_PERIOD_S.
 * @endinternal
 */
bool fault_supervisor_iterate(struct fault_supervisor_loop *loop, uint32_t *period)
{
	*period = fault_supervisor_period();

	if (fault_supervisor_step()) {
		return true;
	}

	fault_supervisor_watchdog_feed();

	if (fault_stable_boot_check() ||
	    (loop->stacks_measured &&
	     ((k_uptime_get_32() - loop->stacks_time) >= FAULT_SUPERVISOR_STACK_CHECK_PERIOD_MS))) {
		fault_supervisor_stacks_measure();
		loop->stacks_measured = true;
		loop->stacks_time = k_uptime_get_32();
	}

	return false;
}

/**
 * @brief Run the supervisor in the calling thread, the main thread: start the hardware watchdog,
 * then check the modules on every check period.
 *
 * Does not return: a fault reboots the device.
 */
FUNC_NORETURN void fault_supervisor_run(void)
{
	struct fault_supervisor_loop loop;
	uint32_t period;

	fault_supervisor_start(&loop);

	for (;;) {
		if (fault_supervisor_iterate(&loop, &period)) {
			LOG_PANIC();
			sys_reboot(SYS_REBOOT_COLD);
		}

		k_sleep(K_MSEC(period));
	}
}
