/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup module_runtime
 * @brief Module runtime: one work queue per module, with supervision records.
 *
 * See <tessera/module_runtime.h>.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/iterable_sections.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/module_runtime.h>

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(module_runtime, CONFIG_TESSERA_MODULE_RUNTIME_LOG_LEVEL);

/** Bits of struct module_runtime_record.flags. */
enum module_runtime_flag {
	/** The queue runs and the init function is queued. */
	MODULE_RUNTIME_FLAG_PREPARED,
	/** The init function was released. */
	MODULE_RUNTIME_FLAG_STARTED,
	/** The init function returned 0. */
	MODULE_RUNTIME_FLAG_INITIALISED,
	/** A work item of the module is running. */
	MODULE_RUNTIME_FLAG_BUSY,
	/** A ping is queued and has not run yet. */
	MODULE_RUNTIME_FLAG_PING_PENDING,
};

/** State of the request in a request slot. */
enum module_runtime_request_state {
	/** Queued or running, and the caller waits: the caller releases the slot. */
	MODULE_RUNTIME_REQUEST_STATE_PENDING,
	/** Ended while the caller waited. */
	MODULE_RUNTIME_REQUEST_STATE_FINISHED,
	/** The caller gave up: the handler releases the slot. */
	MODULE_RUNTIME_REQUEST_STATE_ABANDONED,
};

/**
 * @brief Test a flag of a module record.
 *
 * @param record Module record.
 * @param flag   Flag to test.
 *
 * @retval true  The flag is set.
 * @retval false The flag is clear.
 */
static bool module_runtime_flag_test(const struct module_runtime_record *record,
				     enum module_runtime_flag flag)
{
	return atomic_test_bit(&record->flags, (int)flag);
}

/**
 * @brief Record the start of a work item of a module.
 *
 * @param record         Module record.
 * @param job_time_limit Job time limit of the work item, in milliseconds.
 */
static void module_runtime_job_begin(struct module_runtime_record *record, uint32_t job_time_limit)
{
	/* The start time and the limit are written before the busy flag, so they are valid
	 * whenever busy is seen.
	 */
	(void)atomic_set(&record->job_start_time, (atomic_val_t)k_uptime_get_32());
	(void)atomic_set(&record->job_time_limit, (atomic_val_t)job_time_limit);
	atomic_set_bit(&record->flags, (int)MODULE_RUNTIME_FLAG_BUSY);
}

/**
 * @brief Job time limit in milliseconds, from a limit given to the API.
 *
 * @param module         Module of the work item.
 * @param job_time_limit Limit given to the API: MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT for the
 *                       default limit of the module, otherwise a relative time.
 *
 * @return Job time limit in milliseconds, at least 1.
 */
static uint32_t module_runtime_job_time_limit_resolve(const struct module_runtime_module *module,
						      k_timeout_t job_time_limit)
{
	uint32_t milliseconds;

	__ASSERT_NO_MSG(!K_TIMEOUT_EQ(job_time_limit, K_FOREVER));

	if (K_TIMEOUT_EQ(job_time_limit, MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT)) {
		return module->job_time_limit;
	}

	milliseconds = k_ticks_to_ms_ceil32((uint32_t)job_time_limit.ticks);

	return MAX(milliseconds, 1U);
}

/**
 * @brief Record the end of a work item of a module.
 *
 * @param record Module record.
 */
static void module_runtime_job_end(struct module_runtime_record *record)
{
	(void)atomic_set(&record->last_activity_time, (atomic_val_t)k_uptime_get_32());
	atomic_clear_bit(&record->flags, (int)MODULE_RUNTIME_FLAG_BUSY);
}

/**
 * @brief Enable the listeners of a module on its queue, or disable them.
 *
 * @param module  Module whose listeners are changed.
 * @param enabled true to bind the listeners to the module queue and enable them, false to
 *                disable them.
 *
 * @retval 0  Success.
 * @retval <0 Error from zbus.
 */
static int module_runtime_listeners_set(const struct module_runtime_module *module, bool enabled)
{
	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_listener, listener) {
		int result;

		if (listener->module != module) {
			continue;
		}

		if (enabled) {
			result = zbus_async_listener_set_work_queue(listener->observer,
								    &module->record->queue);
			if (result < 0) {
				return result;
			}
		}

		result = zbus_obs_set_enable(listener->observer, enabled);
		if (result < 0) {
			return result;
		}
	}

	return 0;
}

/**
 * @brief First work item of a module: wait until the module is started, then run its init.
 *
 * On failure the module stays uninitialised and its listeners are disabled.
 *
 * @param work init_work of the module record.
 */
static void module_runtime_init_work_handler(struct k_work *work)
{
	struct module_runtime_record *record =
		CONTAINER_OF(work, struct module_runtime_record, init_work);
	const struct module_runtime_module *module = record->module;
	int result = 0;

	(void)k_sem_take(&record->start_signal, K_FOREVER);

	module_runtime_job_begin(record, module->job_time_limit);

	if (module->init != NULL) {
		result = module->init();
	}

	if (result == 0) {
		atomic_set_bit(&record->flags, (int)MODULE_RUNTIME_FLAG_INITIALISED);
		LOG_DBG("Module %s initialised", module->name);
	} else {
		LOG_ERR("Module %s: init failed (%d)", module->name, result);
		(void)module_runtime_listeners_set(module, false);
	}

	record->init_result = result;
	module_runtime_job_end(record);
	k_sem_give(&record->init_done);
}

/**
 * @brief Ping work item: record the activity of the module and clear the pending ping.
 *
 * @param work ping_work of the module record.
 */
static void module_runtime_ping_work_handler(struct k_work *work)
{
	struct module_runtime_record *record =
		CONTAINER_OF(work, struct module_runtime_record, ping_work);

	module_runtime_job_begin(record, record->module->job_time_limit);
	atomic_clear_bit(&record->flags, (int)MODULE_RUNTIME_FLAG_PING_PENDING);
	module_runtime_job_end(record);
}

/**
 * @brief Run the handler of a module work item, recording its start and end.
 *
 * The handler is not run if the module is not initialised.
 *
 * @param item work member of a struct module_runtime_work.
 */
static void module_runtime_work_handler(struct k_work *item)
{
	struct module_runtime_work *work = CONTAINER_OF(item, struct module_runtime_work, work);
	struct module_runtime_record *record = work->module->record;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_INITIALISED)) {
		return;
	}

	module_runtime_job_begin(record, work->job_time_limit);
	work->handler(work);
	module_runtime_job_end(record);
}

/**
 * @brief Run the handler of a module delayable work item, recording its start and end.
 *
 * The handler is not run if the module is not initialised.
 *
 * @param item work of the k_work_delayable member of a struct module_runtime_delayable_work.
 */
static void module_runtime_delayable_work_handler(struct k_work *item)
{
	struct k_work_delayable *delayable = k_work_delayable_from_work(item);
	struct module_runtime_delayable_work *work =
		CONTAINER_OF(delayable, struct module_runtime_delayable_work, work);
	struct module_runtime_record *record = work->module->record;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_INITIALISED)) {
		return;
	}

	module_runtime_job_begin(record, work->module->job_time_limit);
	work->handler(work);
	module_runtime_job_end(record);
}

/**
 * @brief Prepare a module: start its queue, hold its init function and enable its listeners.
 *
 * @param module Module to prepare.
 *
 * @retval 0  Success, or the module was already prepared.
 * @retval <0 Error from k_work_submit_to_queue() or from zbus while binding a listener.
 */
int module_runtime_prepare(const struct module_runtime_module *module)
{
	__ASSERT_NO_MSG(module != NULL);

	struct module_runtime_record *record = module->record;
	const struct k_work_queue_config config = {
		.name = module->name,
	};
	int result;

	if (module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_PREPARED)) {
		return 0;
	}

	record->module = module;
	(void)k_sem_init(&record->start_signal, 0, 1);
	(void)k_sem_init(&record->init_done, 0, 1);
	k_work_init(&record->init_work, module_runtime_init_work_handler);
	k_work_init(&record->ping_work, module_runtime_ping_work_handler);

	k_work_queue_init(&record->queue);
	k_work_queue_start(&record->queue, module->stack, module->stack_size, module->priority,
			   &config);

	/* First item of the queue: every later work item and message waits behind it. */
	result = k_work_submit_to_queue(&record->queue, &record->init_work);
	if (result < 0) {
		LOG_ERR("Module %s: cannot queue its init (%d)", module->name, result);
		return result;
	}

	atomic_set_bit(&record->flags, (int)MODULE_RUNTIME_FLAG_PREPARED);

	result = module_runtime_listeners_set(module, true);
	if (result < 0) {
		LOG_ERR("Module %s: cannot enable its listeners (%d)", module->name, result);
		return result;
	}

	return 0;
}

/**
 * @brief Prepare every module, in start order, except the skipped ones.
 *
 * @param skipped_modules Mask of the modules not to prepare, one bit per module_runtime_index().
 *
 * @retval 0       Success.
 * @retval -E2BIG  More than MODULE_RUNTIME_MODULE_COUNT_MAX modules are defined.
 * @retval -EINVAL Two modules share the same order.
 * @retval <0      Error from module_runtime_prepare().
 */
int module_runtime_prepare_all(uint32_t skipped_modules)
{
	const struct module_runtime_module *previous = NULL;

	if (module_runtime_count() > MODULE_RUNTIME_MODULE_COUNT_MAX) {
		LOG_ERR("%zu modules, at most %u", module_runtime_count(),
			MODULE_RUNTIME_MODULE_COUNT_MAX);
		return -E2BIG;
	}

	/* The linker sorts the modules by order: equal orders are adjacent. */
	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		if ((previous != NULL) && (module->order <= previous->order)) {
			LOG_ERR("Modules %s and %s share order %u", previous->name, module->name,
				module->order);
			return -EINVAL;
		}
		previous = module;
	}

	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		int result;

		if ((skipped_modules & BIT(module_runtime_index(module))) != 0U) {
			LOG_INF("Module %s skipped", module->name);
			continue;
		}

		result = module_runtime_prepare(module);
		if (result < 0) {
			return result;
		}
	}

	return 0;
}

/**
 * @brief Start a prepared module: release its init function and wait for the result.
 *
 * @param module  Module to start.
 * @param timeout Time to wait for the init function. With K_NO_WAIT the function only releases
 *                the init function.
 *
 * @retval 0         The init function returned 0.
 * @retval -EAGAIN   The init function has not finished within the timeout.
 * @retval -EALREADY The module was already started.
 * @retval -ENODEV   The module was not prepared.
 * @retval <0        Error returned by the init function.
 */
int module_runtime_start(const struct module_runtime_module *module, k_timeout_t timeout)
{
	__ASSERT_NO_MSG(module != NULL);

	struct module_runtime_record *record = module->record;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_PREPARED)) {
		return -ENODEV;
	}

	if (atomic_test_and_set_bit(&record->flags, (int)MODULE_RUNTIME_FLAG_STARTED)) {
		return -EALREADY;
	}

	k_sem_give(&record->start_signal);

	if (k_sem_take(&record->init_done, timeout) < 0) {
		return -EAGAIN;
	}

	return record->init_result;
}

/**
 * @brief Initialise a work item of a module, with the default job time limit of the module.
 *
 * @param work    Work item to initialise.
 * @param module  Module whose queue runs the work item.
 * @param handler Function run by the work item.
 */
void module_runtime_work_init(struct module_runtime_work *work,
			      const struct module_runtime_module *module,
			      module_runtime_work_handler_t handler)
{
	module_runtime_work_init_with_limit(work, module, handler,
					    MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT);
}

/**
 * @brief Initialise a work item of a module, with a job time limit of its own.
 *
 * @param work           Work item to initialise.
 * @param module         Module whose queue runs the work item.
 * @param handler        Function run by the work item.
 * @param job_time_limit Longest time the work item may run, or
 *                       MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT for the limit of the module. Not
 *                       K_FOREVER.
 */
void module_runtime_work_init_with_limit(struct module_runtime_work *work,
					 const struct module_runtime_module *module,
					 module_runtime_work_handler_t handler,
					 k_timeout_t job_time_limit)
{
	__ASSERT_NO_MSG((work != NULL) && (module != NULL) && (handler != NULL));

	k_work_init(&work->work, module_runtime_work_handler);
	work->module = module;
	work->handler = handler;
	work->job_time_limit = module_runtime_job_time_limit_resolve(module, job_time_limit);
}

/**
 * @brief Submit a work item to the queue of its module.
 *
 * @param work Work item, initialised with module_runtime_work_init().
 *
 * @retval 0, 1, 2 As k_work_submit_to_queue().
 * @retval -ENODEV The module was not prepared.
 * @retval <0      Error from k_work_submit_to_queue().
 */
int module_runtime_work_submit(struct module_runtime_work *work)
{
	struct module_runtime_record *record = work->module->record;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_PREPARED)) {
		return -ENODEV;
	}

	return k_work_submit_to_queue(&record->queue, &work->work);
}

/**
 * @brief Initialise a delayable work item of a module.
 *
 * @param work    Delayable work item to initialise.
 * @param module  Module whose queue runs the work item.
 * @param handler Function run by the work item.
 */
void module_runtime_delayable_work_init(struct module_runtime_delayable_work *work,
					const struct module_runtime_module *module,
					module_runtime_delayable_work_handler_t handler)
{
	__ASSERT_NO_MSG((work != NULL) && (module != NULL) && (handler != NULL));

	k_work_init_delayable(&work->work, module_runtime_delayable_work_handler);
	work->module = module;
	work->handler = handler;
}

/**
 * @brief Schedule a delayable work item on the queue of its module.
 *
 * @param work  Delayable work item, initialised with module_runtime_delayable_work_init().
 * @param delay Delay before the work item runs.
 *
 * @retval 0, 1    As k_work_schedule_for_queue().
 * @retval -ENODEV The module was not prepared.
 * @retval <0      Error from k_work_schedule_for_queue().
 */
int module_runtime_delayable_work_schedule(struct module_runtime_delayable_work *work,
					   k_timeout_t delay)
{
	struct module_runtime_record *record = work->module->record;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_PREPARED)) {
		return -ENODEV;
	}

	return k_work_schedule_for_queue(&record->queue, &work->work, delay);
}

/**
 * @brief Schedule a delayable work item, or move its deadline if it is already scheduled.
 *
 * @param work  Delayable work item, initialised with module_runtime_delayable_work_init().
 * @param delay Delay before the work item runs, from now.
 *
 * @retval 0, 1, 2 As k_work_reschedule_for_queue().
 * @retval -ENODEV The module was not prepared.
 * @retval <0      Error from k_work_reschedule_for_queue().
 */
int module_runtime_delayable_work_reschedule(struct module_runtime_delayable_work *work,
					     k_timeout_t delay)
{
	struct module_runtime_record *record = work->module->record;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_PREPARED)) {
		return -ENODEV;
	}

	return k_work_reschedule_for_queue(&record->queue, &work->work, delay);
}

/**
 * @brief Cancel a delayable work item.
 *
 * @param work Delayable work item.
 *
 * @return As k_work_cancel_delayable(): the busy state of the work item.
 */
int module_runtime_delayable_work_cancel(struct module_runtime_delayable_work *work)
{
	return k_work_cancel_delayable(&work->work);
}

/**
 * @brief Run a request and hand its end over: to the waiting caller, or release the slot.
 *
 * The state of the request decides who releases the slot.
 *
 * @param work work member of a struct module_runtime_request.
 */
static void module_runtime_request_work_handler(struct module_runtime_work *work)
{
	struct module_runtime_request *request =
		CONTAINER_OF(work, struct module_runtime_request, work);

	request->result = request->handler(request);

	if (atomic_cas(&request->state, MODULE_RUNTIME_REQUEST_STATE_PENDING,
		       MODULE_RUNTIME_REQUEST_STATE_FINISHED)) {
		k_sem_give(&request->done);
	} else {
		/* Abandoned by its caller. */
		k_sem_give(&request->slot);
	}
}

/**
 * @brief Initialise the request slot of a module.
 *
 * Call it from the init function of the module.
 *
 * @param request Request slot.
 * @param module  Module whose queue runs the requests.
 * @param handler Function that runs a request.
 */
void module_runtime_request_init(struct module_runtime_request *request,
				 const struct module_runtime_module *module,
				 module_runtime_request_handler_t handler)
{
	__ASSERT_NO_MSG((request != NULL) && (module != NULL) && (handler != NULL));

	(void)k_sem_init(&request->slot, 1, 1);
	(void)k_sem_init(&request->done, 0, 1);
	request->handler = handler;
	module_runtime_work_init(&request->work, module, module_runtime_request_work_handler);
}

/**
 * @brief Take the request slot of a module.
 *
 * @param request Request slot.
 * @param end     End of the time the caller waits.
 *
 * @retval 0       The caller holds the slot: it fills the request, then calls
 *                 module_runtime_request_run().
 * @retval -ENODEV The module is not initialised: it would never run the request.
 * @retval -EAGAIN The slot did not become free in time.
 */
int module_runtime_request_take(struct module_runtime_request *request, k_timepoint_t end)
{
	__ASSERT_NO_MSG(request != NULL);

	/* The slot is initialised by the init function of the module, before the module is
	 * marked initialised: a slot of a module whose init has not run has no module yet.
	 */
	if ((request->work.module == NULL) ||
	    !module_runtime_flag_test(request->work.module->record,
				      MODULE_RUNTIME_FLAG_INITIALISED)) {
		return -ENODEV;
	}

	return (k_sem_take(&request->slot, sys_timepoint_timeout(end)) == 0) ? 0 : -EAGAIN;
}

/**
 * @brief Queue the request of a held slot and wait for its end.
 *
 * @param request        Request slot, held by the caller and filled.
 * @param end            End of the time the caller waits.
 * @param job_time_limit Longest time the request may run on the queue of the module, or
 *                       MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT for the limit of the module. Not
 *                       K_FOREVER.
 *
 * @retval 0       The request ended: its result is in request->result, and the caller still
 *                 holds the slot and releases it with module_runtime_request_release().
 * @retval -EAGAIN The caller gave up: the request runs later and its handler releases the slot.
 */
int module_runtime_request_run(struct module_runtime_request *request, k_timepoint_t end,
			       k_timeout_t job_time_limit)
{
	int result;

	__ASSERT_NO_MSG(request != NULL);

	/* The caller holds the slot: the work item is not queued, its limit can change. */
	request->work.job_time_limit =
		module_runtime_job_time_limit_resolve(request->work.module, job_time_limit);
	atomic_set(&request->state, MODULE_RUNTIME_REQUEST_STATE_PENDING);
	k_sem_reset(&request->done);

	result = module_runtime_work_submit(&request->work);
	if (result < 0) {
		request->result = result;
		return 0;
	}

	if (k_sem_take(&request->done, sys_timepoint_timeout(end)) == 0) {
		return 0;
	}

	/* Give up, unless the request ended meanwhile. */
	return atomic_cas(&request->state, MODULE_RUNTIME_REQUEST_STATE_PENDING,
			  MODULE_RUNTIME_REQUEST_STATE_ABANDONED)
		       ? -EAGAIN
		       : 0;
}

/**
 * @brief Release the request slot after module_runtime_request_run() returned 0.
 *
 * @param request Request slot.
 */
void module_runtime_request_release(struct module_runtime_request *request)
{
	__ASSERT_NO_MSG(request != NULL);

	k_sem_give(&request->slot);
}

/**
 * @brief Send a ping to a module: an empty work item that records activity when it runs.
 *
 * @param module Module to ping.
 *
 * @retval 0         Ping queued.
 * @retval -EALREADY A ping is already pending.
 * @retval -ENODEV   The module is not initialised.
 * @retval <0        Error from k_work_submit_to_queue().
 */
int module_runtime_ping(const struct module_runtime_module *module)
{
	struct module_runtime_record *record = module->record;
	int result;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_INITIALISED)) {
		return -ENODEV;
	}

	if (atomic_test_and_set_bit(&record->flags, (int)MODULE_RUNTIME_FLAG_PING_PENDING)) {
		return -EALREADY;
	}

	result = k_work_submit_to_queue(&record->queue, &record->ping_work);
	if (result < 0) {
		atomic_clear_bit(&record->flags, (int)MODULE_RUNTIME_FLAG_PING_PENDING);
		return result;
	}

	return 0;
}

/**
 * @brief Get the supervision view of a module.
 *
 * @param module Module to read.
 * @param status Filled with the state and the activity times of the module.
 */
void module_runtime_status_get(const struct module_runtime_module *module,
			       struct module_runtime_status *status)
{
	__ASSERT_NO_MSG((module != NULL) && (status != NULL));

	const struct module_runtime_record *record = module->record;
	const atomic_val_t flags = atomic_get(&record->flags);

	status->prepared = (flags & BIT(MODULE_RUNTIME_FLAG_PREPARED)) != 0;
	status->initialised = (flags & BIT(MODULE_RUNTIME_FLAG_INITIALISED)) != 0;
	status->busy = (flags & BIT(MODULE_RUNTIME_FLAG_BUSY)) != 0;
	status->ping_pending = (flags & BIT(MODULE_RUNTIME_FLAG_PING_PENDING)) != 0;
	status->job_start_time = (uint32_t)atomic_get(&record->job_start_time);
	status->job_time_limit = (uint32_t)atomic_get(&record->job_time_limit);
	status->last_activity_time = (uint32_t)atomic_get(&record->last_activity_time);
}

/**
 * @brief Get the unused stack space of a prepared module queue.
 *
 * @param module Module to read.
 * @param unused Filled with the unused stack space, in bytes.
 *
 * @retval 0       Success.
 * @retval -ENODEV The module was not prepared.
 * @retval <0      Error from k_thread_stack_space_get().
 */
int module_runtime_stack_unused_get(const struct module_runtime_module *module, size_t *unused)
{
	__ASSERT_NO_MSG((module != NULL) && (unused != NULL));

	struct module_runtime_record *record = module->record;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_PREPARED)) {
		return -ENODEV;
	}

	return k_thread_stack_space_get(&record->queue.thread, unused);
}

/**
 * @brief Index of a module in start order.
 *
 * @param module Module.
 *
 * @return Index from 0: the bit of the module in a module mask.
 */
size_t module_runtime_index(const struct module_runtime_module *module)
{
	STRUCT_SECTION_START_EXTERN(module_runtime_module);

	return (size_t)(module - STRUCT_SECTION_START(module_runtime_module));
}

/**
 * @brief Number of defined modules.
 *
 * @return Number of MODULE_RUNTIME_DEFINE() entries.
 */
size_t module_runtime_count(void)
{
	size_t count;

	STRUCT_SECTION_COUNT(module_runtime_module, &count);

	return count;
}

/**
 * @brief Find a module by its name.
 *
 * @param name Module name, as given to MODULE_RUNTIME_DEFINE().
 *
 * @return The module, or NULL if no module has that name.
 */
const struct module_runtime_module *module_runtime_get_by_name(const char *name)
{
	__ASSERT_NO_MSG(name != NULL);

	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		if (strcmp(module->name, name) == 0) {
			return module;
		}
	}

	return NULL;
}

/**
 * @brief Find the module whose queue runs in a thread.
 *
 * @param thread Thread.
 *
 * @return The module, or NULL if the thread is not the queue of a prepared module.
 *
 * @internal
 * Reads the flags and the queue of each record only, without locks: safe in the fatal error
 * handler.
 * @endinternal
 */
const struct module_runtime_module *module_runtime_get_by_thread(k_tid_t thread)
{
	/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-2: Zephyr section macro */
	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		const struct module_runtime_record *record = module->record;

		if (module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_PREPARED) &&
		    (thread == &record->queue.thread)) {
			return module;
		}
	}

	return NULL;
}

/**
 * @brief Run a listener callback as a work item of its module.
 *
 * Used by MODULE_RUNTIME_LISTENER_DEFINE(), not called directly. The callback is not run if the
 * module is not initialised.
 *
 * @param module   Module that owns the listener.
 * @param callback Listener callback.
 * @param channel  Channel of the message.
 * @param message  Copy of the message.
 */
void module_runtime_listener_dispatch(const struct module_runtime_module *module,
				      void (*callback)(const struct zbus_channel *channel,
						       const void *message),
				      const struct zbus_channel *channel, const void *message)
{
	struct module_runtime_record *record = module->record;

	if (!module_runtime_flag_test(record, MODULE_RUNTIME_FLAG_INITIALISED)) {
		return;
	}

	module_runtime_job_begin(record, module->job_time_limit);
	callback(channel, message);
	module_runtime_job_end(record);
}
