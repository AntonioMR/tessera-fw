/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup module_runtime
 * @brief Module runtime: public interface.
 */

#ifndef TESSERA_MODULE_RUNTIME_H_
#define TESSERA_MODULE_RUNTIME_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/iterable_sections.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup module_runtime Module runtime
 * @ingroup platform_layer
 * @brief One work queue per module, with supervision records.
 *
 * Every module with its own logic is defined with MODULE_RUNTIME_DEFINE(). It gets a dedicated
 * work queue, and everything it does runs on that queue as a work item: its init function, its
 * work items (struct module_runtime_work, struct module_runtime_delayable_work) and its zbus
 * listeners (MODULE_RUNTIME_LISTENER_DEFINE()). The runtime records the start and end of every
 * work item, so modules never report their activity themselves.
 *
 * Start-up runs in two phases, driven by the application Init:
 *
 * 1. module_runtime_prepare() or module_runtime_prepare_all() starts the module queue, queues the
 *    init function as its first work item, held until the module is started, and enables the
 *    module listeners. From then on, messages published to the module wait in its queue behind
 *    the init function: none is lost and none is handled before the module is initialised.
 * 2. module_runtime_start() releases the init function and waits for its result. Modules are
 *    started one at a time, in their order.
 *
 * Messages published before a module is prepared are not delivered to it. A module reads the
 * current value of the state channels it observes in its init function.
 *
 * If the init function fails, the module stays uninitialised: its listeners are disabled and its
 * pending work items and messages are discarded.
 *
 * API calls from another module run as requests on the queue of the module (struct
 * module_runtime_request): one request at a time, in a static request slot of the module.
 *
 * Every work item has a job time limit, which the supervisor checks: the default limit of its
 * module (MODULE_RUNTIME_DEFINE()), or its own limit, given when the work item is initialised
 * (module_runtime_work_init_with_limit()) or, for a request, when it is run
 * (module_runtime_request_run()). The runtime records the limit of the running work item with its
 * start time.
 *
 * STRUCT_SECTION_FOREACH(module_runtime_module, module) iterates over the modules in start order.
 * @{
 */

/** Maximum number of modules: one bit each in a module mask. */
#define MODULE_RUNTIME_MODULE_COUNT_MAX 32

/**
 * Job time limit that stands for the default limit of the module, in the functions that take a
 * limit.
 */
#define MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT K_NO_WAIT

/** Run-time data of a module. Owned by the runtime: modules do not access its members. */
struct module_runtime_record {
	/** Work queue of the module. */
	struct k_work_q queue;
	/** Work item that runs the init function, the first item of the queue. */
	struct k_work init_work;
	/** Work item of a ping: it records activity when it runs. */
	struct k_work ping_work;
	/** Given by module_runtime_start() to release the init function. */
	struct k_sem start_signal;
	/** Given when the init function has returned. */
	struct k_sem init_done;
	/** Module of the record. */
	const struct module_runtime_module *module;
	/** State bits of the module: prepared, started, initialised, busy, ping pending. */
	atomic_t flags;
	/** Start of the running work item, a k_uptime_get_32() value. */
	atomic_t job_start_time;
	/** Job time limit of the running work item, in milliseconds. */
	atomic_t job_time_limit;
	/** End of the last work item, a k_uptime_get_32() value. */
	atomic_t last_activity_time;
	/** Value returned by the init function. */
	int init_result;
};

/** Constant description of a module. Defined by MODULE_RUNTIME_DEFINE(). */
struct module_runtime_module {
	/** Module name, a C identifier. It also names the queue thread. */
	const char *name;
	/** Run-time data of the module. */
	struct module_runtime_record *record;
	/** Stack of the queue thread. */
	k_thread_stack_t *stack;
	/** Stack size of the queue thread, in bytes. */
	size_t stack_size;
	/** Priority of the queue thread. */
	int priority;
	/** Start order: lower orders are prepared and started first. */
	uint32_t order;
	/** true if the system cannot run without the module. */
	bool essential;
	/** Init function, run as the first work item of the module, or NULL. */
	int (*init)(void);
	/**
	 * Default job time limit, in milliseconds: of the init function, the listener callbacks,
	 * the pings and the work items without a limit of their own.
	 */
	uint32_t job_time_limit;
};

/** Link between a zbus async listener and the module that owns it. */
struct module_runtime_listener {
	/** The zbus async listener. */
	const struct zbus_observer *observer;
	/** Module whose queue runs the callbacks of the listener. */
	const struct module_runtime_module *module;
};

/** Supervision view of a module. Times are k_uptime_get_32() values, in milliseconds. */
struct module_runtime_status {
	/** The module was prepared: its queue runs. */
	bool prepared;
	/** The init function returned 0. */
	bool initialised;
	/** A work item of the module is running. */
	bool busy;
	/** A ping was sent and has not run yet. */
	bool ping_pending;
	/** Start of the running work item. Valid while busy. */
	uint32_t job_start_time;
	/** Job time limit of the running work item, in milliseconds. Valid while busy. */
	uint32_t job_time_limit;
	/** End of the last work item. */
	uint32_t last_activity_time;
};

/**
 * @brief Define a module with its work queue.
 *
 * @param _name       Module name, a C identifier. It also names the queue thread.
 * @param _order      Start order, a decimal integer literal from 0 to 99999, unique per module.
 *                    Lower orders are prepared and started first.
 * @param _priority   Priority of the queue thread.
 * @param _stack_size Stack size of the queue thread, in bytes.
 * @param _essential  true if the system cannot run without the module.
 * @param _init       Init function, run as the first work item of the module, or NULL. It
 *                    returns 0 on success or a negative errno value.
 * @param _job_time_limit_ms Default job time limit, in milliseconds, greater than 0: of the init
 *                    function, the listener callbacks, the pings and the work items without a
 *                    limit of their own.
 */
/* clang-format off */
#define MODULE_RUNTIME_DEFINE(_name, _order, _priority, _stack_size, _essential, _init,            \
			      _job_time_limit_ms)                                                  \
	BUILD_ASSERT((_order) <= 99999, "module order out of range: 0 to 99999");                  \
	BUILD_ASSERT((_job_time_limit_ms) > 0, "job time limit of a module must be positive");     \
	static K_THREAD_STACK_DEFINE(_CONCAT(module_runtime_stack_, _name), _stack_size);          \
	static struct module_runtime_record _CONCAT(module_runtime_record_, _name);                \
	const STRUCT_SECTION_ITERABLE_NAMED(module_runtime_module, _CONCAT(_, _order),             \
					    _CONCAT(module_runtime_module_, _name)) = {            \
		.name = STRINGIFY(_name),                                                          \
		.record = &_CONCAT(module_runtime_record_, _name),                                 \
		.stack = _CONCAT(module_runtime_stack_, _name),                                    \
		.stack_size = K_THREAD_STACK_SIZEOF(_CONCAT(module_runtime_stack_, _name)),        \
		.priority = (_priority),                                                           \
		.order = (_order),                                                                 \
		.essential = (_essential),                                                         \
		.init = (_init),                                                                   \
		.job_time_limit = (_job_time_limit_ms),                                            \
	}
/* clang-format on */

/**
 * @brief Declare a module defined in another file.
 *
 * @param _name Module name, as given to MODULE_RUNTIME_DEFINE().
 */
#define MODULE_RUNTIME_DECLARE(_name)                                                              \
	extern const struct module_runtime_module _CONCAT(module_runtime_module_, _name)

/**
 * @brief Get a pointer to a module.
 *
 * @param _name Module name, as given to MODULE_RUNTIME_DEFINE().
 *
 * @return Pointer to the struct module_runtime_module of the module.
 */
#define MODULE_RUNTIME_GET(_name) (&_CONCAT(module_runtime_module_, _name))

/**
 * @brief Define a zbus async listener that runs on the work queue of a module.
 *
 * The listener is created disabled. Preparing the module binds it to the module queue and enables
 * it. Each callback runs as a work item of the module. Attach the listener to its channels with
 * ZBUS_CHAN_ADD_OBS() or in ZBUS_CHAN_DEFINE().
 *
 * @param _module   Module name, as given to MODULE_RUNTIME_DEFINE().
 * @param _name     Listener name: the zbus observer.
 * @param _callback void (*)(const struct zbus_channel *channel, const void *message).
 */
#define MODULE_RUNTIME_LISTENER_DEFINE(_module, _name, _callback)                                  \
	MODULE_RUNTIME_DECLARE(_module);                                                           \
	static void _CONCAT(_name, _dispatch)(const struct zbus_channel *channel,                  \
					      const void *message)                                 \
	{                                                                                          \
		module_runtime_listener_dispatch(MODULE_RUNTIME_GET(_module), (_callback),         \
						 channel, message);                                \
	}                                                                                          \
	ZBUS_ASYNC_LISTENER_DEFINE_WITH_ENABLE(_name, _CONCAT(_name, _dispatch), false);           \
	static const STRUCT_SECTION_ITERABLE(module_runtime_listener,                              \
					     _CONCAT(_name, _registration)) = {                    \
		.observer = &(_name),                                                              \
		.module = MODULE_RUNTIME_GET(_module),                                             \
	}

struct module_runtime_work;
struct module_runtime_delayable_work;

/** Handler of a module work item. */
typedef void (*module_runtime_work_handler_t)(struct module_runtime_work *work);

/** Handler of a module delayable work item. */
typedef void (*module_runtime_delayable_work_handler_t)(struct module_runtime_delayable_work *work);

/** Work item that runs on the queue of its module. Embed it and use CONTAINER_OF(). */
struct module_runtime_work {
	/** Kernel work item. */
	struct k_work work;
	/** Module whose queue runs the work item. */
	const struct module_runtime_module *module;
	/** Function run by the work item. */
	module_runtime_work_handler_t handler;
	/** Job time limit of the work item, in milliseconds. */
	uint32_t job_time_limit;
};

/**
 * Delayable work item that runs on the queue of its module, with the default job time limit of the
 * module. Embed it and use CONTAINER_OF().
 */
struct module_runtime_delayable_work {
	/** Kernel delayable work item. */
	struct k_work_delayable work;
	/** Module whose queue runs the work item. */
	const struct module_runtime_module *module;
	/** Function run by the work item. */
	module_runtime_delayable_work_handler_t handler;
};

struct module_runtime_request;

/**
 * Handler of a module request. Runs the request on the module queue.
 *
 * @return Result of the request, given to its caller.
 */
typedef int (*module_runtime_request_handler_t)(struct module_runtime_request *request);

/**
 * Request slot of a module: an API call from another module, run on the module queue.
 *
 * Embed it in a static structure with the data of the request and use CONTAINER_OF(). The
 * caller takes the slot, copies its data into the module, runs the request and waits for its end,
 * reads the result and releases the slot. If the caller gives up, the request still runs and its
 * handler releases the slot: the caller must not touch the request again.
 *
 * Owned by the runtime, except result.
 */
struct module_runtime_request {
	/** Work item that runs the request on the module queue. */
	struct module_runtime_work work;
	/** Available while no caller holds the slot. */
	struct k_sem slot;
	/** Given when the request ended while its caller waits. */
	struct k_sem done;
	/** State of the request: pending, finished, or abandoned by its caller. */
	atomic_t state;
	/** Function that runs the request. */
	module_runtime_request_handler_t handler;
	/** Result of the handler. Valid when module_runtime_request_run() returned 0. */
	int result;
};

/**
 * @brief Prepare a module: start its queue, hold its init function and enable its listeners.
 *
 * @param module Module to prepare.
 *
 * @retval 0  Success, or the module was already prepared.
 * @retval <0 Error from k_work_submit_to_queue() or from zbus while binding a listener.
 */
int module_runtime_prepare(const struct module_runtime_module *module);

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
int module_runtime_prepare_all(uint32_t skipped_modules);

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
int module_runtime_start(const struct module_runtime_module *module, k_timeout_t timeout);

/**
 * @brief Initialise a work item of a module, with the default job time limit of the module.
 *
 * @param work    Work item to initialise.
 * @param module  Module whose queue runs the work item.
 * @param handler Function run by the work item.
 */
void module_runtime_work_init(struct module_runtime_work *work,
			      const struct module_runtime_module *module,
			      module_runtime_work_handler_t handler);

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
					 k_timeout_t job_time_limit);

/**
 * @brief Submit a work item to the queue of its module.
 *
 * @param work Work item, initialised with module_runtime_work_init().
 *
 * @retval 0, 1, 2 As k_work_submit_to_queue().
 * @retval -ENODEV The module was not prepared.
 * @retval <0      Error from k_work_submit_to_queue().
 */
int module_runtime_work_submit(struct module_runtime_work *work);

/**
 * @brief Initialise a delayable work item of a module.
 *
 * @param work    Delayable work item to initialise.
 * @param module  Module whose queue runs the work item.
 * @param handler Function run by the work item.
 */
void module_runtime_delayable_work_init(struct module_runtime_delayable_work *work,
					const struct module_runtime_module *module,
					module_runtime_delayable_work_handler_t handler);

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
					   k_timeout_t delay);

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
					     k_timeout_t delay);

/**
 * @brief Cancel a delayable work item.
 *
 * @param work Delayable work item.
 *
 * @return As k_work_cancel_delayable(): the busy state of the work item.
 */
int module_runtime_delayable_work_cancel(struct module_runtime_delayable_work *work);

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
				 module_runtime_request_handler_t handler);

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
int module_runtime_request_take(struct module_runtime_request *request, k_timepoint_t end);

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
			       k_timeout_t job_time_limit);

/**
 * @brief Release the request slot after module_runtime_request_run() returned 0.
 *
 * @param request Request slot.
 */
void module_runtime_request_release(struct module_runtime_request *request);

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
int module_runtime_ping(const struct module_runtime_module *module);

/**
 * @brief Get the supervision view of a module.
 *
 * @param module Module to read.
 * @param status Filled with the state and the activity times of the module.
 */
void module_runtime_status_get(const struct module_runtime_module *module,
			       struct module_runtime_status *status);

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
int module_runtime_stack_unused_get(const struct module_runtime_module *module, size_t *unused);

/**
 * @brief Index of a module in start order.
 *
 * @param module Module.
 *
 * @return Index from 0: the bit of the module in a module mask.
 */
size_t module_runtime_index(const struct module_runtime_module *module);

/**
 * @brief Number of defined modules.
 *
 * @return Number of MODULE_RUNTIME_DEFINE() entries.
 */
size_t module_runtime_count(void);

/**
 * @brief Find a module by its name.
 *
 * @param name Module name, as given to MODULE_RUNTIME_DEFINE().
 *
 * @return The module, or NULL if no module has that name.
 */
const struct module_runtime_module *module_runtime_get_by_name(const char *name);

/**
 * @brief Find the module whose queue runs in a thread.
 *
 * @param thread Thread.
 *
 * @return The module, or NULL if the thread is not the queue of a prepared module.
 */
const struct module_runtime_module *module_runtime_get_by_thread(k_tid_t thread);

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
				      const struct zbus_channel *channel, const void *message);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_MODULE_RUNTIME_H_ */
