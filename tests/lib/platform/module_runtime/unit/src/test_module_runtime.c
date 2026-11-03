/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the module runtime: queue per module, two-phase start, work items, listeners,
 * request slots and supervision records.
 *
 * The suite setup runs the start-up sequence of the application Init once: it prepares every
 * module except "skipped", publishes a message, then starts the modules in order. The tests
 * check the result. The Ztest thread is cooperative, so a work item queued by a test only runs
 * when the test blocks.
 */

#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/sys/iterable_sections.h>
#include <zephyr/ztest.h>

#include <tessera/module_runtime.h>

#define TEST_QUEUE_PRIORITY   5
#define TEST_QUEUE_STACK_SIZE 2048
#define TEST_START_TIMEOUT    K_MSEC(500)
#define TEST_SLOW_INIT_TIME   K_MSEC(50)
#define TEST_MESSAGE_VALUE    7

/** Message of the test channel. */
struct test_message {
	uint32_t value;
};

/** What a module saw: init and listener threads, received messages. */
struct test_module_observation {
	k_tid_t init_thread;
	k_tid_t listener_thread;
	uint32_t messages_at_init;
	uint32_t messages_received;
	uint32_t last_value;
};

static struct test_module_observation charlie_observation;
static struct test_module_observation failing_observation;
static struct test_module_observation skipped_observation;

/** Results of module_runtime_start() in the suite setup, by module index. */
static int start_results[MODULE_RUNTIME_MODULE_COUNT_MAX];

/**
 * @brief Record a message received by a module listener.
 *
 * @param observation Observation of the module.
 * @param message     Received test message.
 */
static void test_observe_message(struct test_module_observation *observation,
				 const struct test_message *message)
{
	observation->listener_thread = k_current_get();
	observation->messages_received++;
	observation->last_value = message->value;
}

/**
 * @brief Init of "charlie": record its thread and the messages already handled.
 *
 * @retval 0 Always.
 */
static int charlie_init(void)
{
	charlie_observation.init_thread = k_current_get();
	charlie_observation.messages_at_init = charlie_observation.messages_received;

	return 0;
}

/**
 * @brief Init of "failing": always fails.
 *
 * @retval -EIO Always.
 */
static int failing_init(void)
{
	failing_observation.init_thread = k_current_get();

	return -EIO;
}

/**
 * @brief Init of "slow": takes longer than the start timeout used for it.
 *
 * @retval 0 Always.
 */
static int slow_init(void)
{
	k_sleep(TEST_SLOW_INIT_TIME);

	return 0;
}

/** Request slot of "responder" and the data of its request. */
struct test_request {
	struct module_runtime_request request;
	/** Input of the request: the handler returns twice its value. */
	int input;
	/** The handler waits for release_handler before it returns. */
	bool hold;
	/** Given by the test to let a held handler return. */
	struct k_sem release_handler;
	/** Thread that ran the handler. */
	k_tid_t thread;
	/** Number of handled requests. */
	unsigned int handled;
};

static struct test_request responder_request;

/**
 * @brief Request handler of "responder": twice the input, after the release if held.
 *
 * @param request Request slot of responder_request.
 *
 * @return Twice the input of the request.
 */
static int responder_handle_request(struct module_runtime_request *request)
{
	struct test_request *test_request = CONTAINER_OF(request, struct test_request, request);

	if (test_request->hold) {
		(void)k_sem_take(&test_request->release_handler, K_FOREVER);
	}

	test_request->thread = k_current_get();
	test_request->handled++;

	return 2 * test_request->input;
}

static int responder_init(void);

/*
 * Orders 1, 2, 10, 20, 25, 30, 40, with the names of the first three in reverse alphabetical
 * order, so that neither a text sort of the orders (1, 10, 2) nor a sort by name gives the
 * expected order.
 */
MODULE_RUNTIME_DEFINE(charlie, 1, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, true, charlie_init);
MODULE_RUNTIME_DEFINE(bravo, 2, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false, NULL);
MODULE_RUNTIME_DEFINE(alpha, 10, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false, NULL);
MODULE_RUNTIME_DEFINE(failing, 20, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false, failing_init);
MODULE_RUNTIME_DEFINE(slow, 25, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false, slow_init);
MODULE_RUNTIME_DEFINE(skipped, 30, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false, NULL);
MODULE_RUNTIME_DEFINE(responder, 40, TEST_QUEUE_PRIORITY, TEST_QUEUE_STACK_SIZE, false,
		      responder_init);

/**
 * @brief Init of "responder": initialise its request slot.
 *
 * @retval 0 Always.
 */
static int responder_init(void)
{
	k_sem_init(&responder_request.release_handler, 0, 1);
	module_runtime_request_init(&responder_request.request, MODULE_RUNTIME_GET(responder),
				    responder_handle_request);

	return 0;
}

/**
 * @brief Listener callback of "charlie".
 *
 * @param channel Channel of the message.
 * @param message Test message.
 */
static void charlie_on_message(const struct zbus_channel *channel, const void *message)
{
	ARG_UNUSED(channel);
	test_observe_message(&charlie_observation, message);
}

/**
 * @brief Listener callback of "failing".
 *
 * @param channel Channel of the message.
 * @param message Test message.
 */
static void failing_on_message(const struct zbus_channel *channel, const void *message)
{
	ARG_UNUSED(channel);
	test_observe_message(&failing_observation, message);
}

/**
 * @brief Listener callback of "skipped".
 *
 * @param channel Channel of the message.
 * @param message Test message.
 */
static void skipped_on_message(const struct zbus_channel *channel, const void *message)
{
	ARG_UNUSED(channel);
	test_observe_message(&skipped_observation, message);
}

MODULE_RUNTIME_LISTENER_DEFINE(charlie, charlie_listener, charlie_on_message);
MODULE_RUNTIME_LISTENER_DEFINE(failing, failing_listener, failing_on_message);
MODULE_RUNTIME_LISTENER_DEFINE(skipped, skipped_listener, skipped_on_message);

ZBUS_CHAN_DEFINE(test_channel, struct test_message, NULL, NULL,
		 ZBUS_OBSERVERS(charlie_listener, failing_listener, skipped_listener),
		 ZBUS_MSG_INIT(0));

/* Observed by "failing" only, so that its tests do not reach the other modules. */
ZBUS_CHAN_DEFINE(failing_channel, struct test_message, NULL, NULL, ZBUS_OBSERVERS(failing_listener),
		 ZBUS_MSG_INIT(0));

/** Work items of the tests, run on "bravo". */
struct test_work_context {
	struct module_runtime_work work;
	struct module_runtime_delayable_work delayable_work;
	struct k_sem done;
	k_tid_t thread;
	bool busy_while_running;
};

static struct test_work_context work_context;

/**
 * @brief Work handler: record the running thread and the busy state of the module.
 *
 * @param work Work item of work_context.
 */
static void test_work_handler(struct module_runtime_work *work)
{
	struct test_work_context *context = CONTAINER_OF(work, struct test_work_context, work);
	struct module_runtime_status status;

	module_runtime_status_get(MODULE_RUNTIME_GET(bravo), &status);
	context->thread = k_current_get();
	context->busy_while_running = status.busy;
	k_sem_give(&context->done);
}

/**
 * @brief Delayable work handler: record the running thread.
 *
 * @param work Delayable work item of work_context.
 */
static void test_delayable_work_handler(struct module_runtime_delayable_work *work)
{
	struct test_work_context *context =
		CONTAINER_OF(work, struct test_work_context, delayable_work);

	context->thread = k_current_get();
	k_sem_give(&context->done);
}

/**
 * @brief Thread of the queue of a module.
 *
 * @param module Module.
 *
 * @return Thread ID of the module queue.
 */
static k_tid_t test_queue_thread(const struct module_runtime_module *module)
{
	return &module->record->queue.thread;
}

/**
 * @brief Suite setup: the start-up sequence of the application Init.
 *
 * @return NULL: no suite fixture.
 */
static void *module_runtime_setup(void)
{
	const struct test_message message = {.value = TEST_MESSAGE_VALUE};
	const uint32_t skipped_modules = BIT(module_runtime_index(MODULE_RUNTIME_GET(skipped)));

	zassert_ok(module_runtime_prepare_all(skipped_modules));

	/* Published between the two phases: must wait behind the init functions. */
	zassert_ok(zbus_chan_pub(&test_channel, &message, K_MSEC(100)));

	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		const k_timeout_t timeout =
			(module == MODULE_RUNTIME_GET(slow)) ? K_MSEC(1) : TEST_START_TIMEOUT;

		start_results[module_runtime_index(module)] = module_runtime_start(module, timeout);
	}

	/* Let the queues handle the retained message and the slow init finish. */
	k_sleep(K_MSEC(100));

	k_sem_init(&work_context.done, 0, 1);
	module_runtime_work_init(&work_context.work, MODULE_RUNTIME_GET(bravo), test_work_handler);
	module_runtime_delayable_work_init(&work_context.delayable_work, MODULE_RUNTIME_GET(bravo),
					   test_delayable_work_handler);

	return NULL;
}

ZTEST_SUITE(module_runtime, NULL, module_runtime_setup, NULL, NULL, NULL);

ZTEST(module_runtime, test_modules_iterate_in_numeric_order)
{
	const uint32_t expected_orders[] = {1, 2, 10, 20, 25, 30, 40};
	size_t index = 0;

	zassert_equal(module_runtime_count(), ARRAY_SIZE(expected_orders));

	STRUCT_SECTION_FOREACH(module_runtime_module, module) {
		zassert_equal(module->order, expected_orders[index], "position %zu", index);
		zassert_equal(module_runtime_index(module), index);
		index++;
	}
}

/** @verifies FW-03 */
ZTEST(module_runtime, test_init_runs_on_module_queue)
{
	zassert_ok(start_results[module_runtime_index(MODULE_RUNTIME_GET(charlie))]);
	zassert_equal(charlie_observation.init_thread,
		      test_queue_thread(MODULE_RUNTIME_GET(charlie)));
}

/** @verifies FW-03 */
ZTEST(module_runtime, test_message_published_before_start_is_handled_after_init)
{
	zassert_equal(charlie_observation.messages_at_init, 0);
	zassert_equal(charlie_observation.messages_received, 1);
	zassert_equal(charlie_observation.last_value, TEST_MESSAGE_VALUE);
	zassert_equal(charlie_observation.listener_thread,
		      test_queue_thread(MODULE_RUNTIME_GET(charlie)));
}

ZTEST(module_runtime, test_module_without_init_starts)
{
	struct module_runtime_status status;

	zassert_ok(start_results[module_runtime_index(MODULE_RUNTIME_GET(bravo))]);
	module_runtime_status_get(MODULE_RUNTIME_GET(bravo), &status);
	zassert_true(status.prepared);
	zassert_true(status.initialised);
}

ZTEST(module_runtime, test_failed_init_discards_messages)
{
	const struct test_message message = {.value = TEST_MESSAGE_VALUE + 1};
	struct module_runtime_status status;

	zassert_equal(start_results[module_runtime_index(MODULE_RUNTIME_GET(failing))], -EIO);
	module_runtime_status_get(MODULE_RUNTIME_GET(failing), &status);
	zassert_true(status.prepared);
	zassert_false(status.initialised);

	zassert_ok(zbus_chan_pub(&failing_channel, &message, K_MSEC(100)));
	k_sleep(K_MSEC(10));

	zassert_equal(failing_observation.init_thread,
		      test_queue_thread(MODULE_RUNTIME_GET(failing)));
	zassert_equal(failing_observation.messages_received, 0);
	zassert_equal(module_runtime_ping(MODULE_RUNTIME_GET(failing)), -ENODEV);
}

ZTEST(module_runtime, test_start_timeout_reports_again)
{
	struct module_runtime_status status;

	zassert_equal(start_results[module_runtime_index(MODULE_RUNTIME_GET(slow))], -EAGAIN);
	module_runtime_status_get(MODULE_RUNTIME_GET(slow), &status);
	zassert_true(status.initialised, "init finishes after the timeout");
}

ZTEST(module_runtime, test_skipped_module_is_not_prepared)
{
	const struct module_runtime_module *skipped = MODULE_RUNTIME_GET(skipped);
	struct module_runtime_work work;
	struct module_runtime_delayable_work delayable_work;
	size_t unused;
	struct module_runtime_status status;

	module_runtime_status_get(skipped, &status);
	zassert_false(status.prepared);
	zassert_equal(start_results[module_runtime_index(skipped)], -ENODEV);
	zassert_equal(skipped_observation.messages_received, 0);

	module_runtime_work_init(&work, skipped, test_work_handler);
	zassert_equal(module_runtime_work_submit(&work), -ENODEV);
	module_runtime_delayable_work_init(&delayable_work, skipped, test_delayable_work_handler);
	zassert_equal(module_runtime_delayable_work_schedule(&delayable_work, K_NO_WAIT), -ENODEV);
	zassert_equal(module_runtime_delayable_work_reschedule(&delayable_work, K_NO_WAIT),
		      -ENODEV);
	zassert_equal(module_runtime_ping(skipped), -ENODEV);
	zassert_equal(module_runtime_stack_unused_get(skipped, &unused), -ENODEV);
}

ZTEST(module_runtime, test_second_start_is_rejected)
{
	zassert_equal(module_runtime_start(MODULE_RUNTIME_GET(charlie), K_NO_WAIT), -EALREADY);
}

ZTEST(module_runtime, test_second_prepare_is_ignored)
{
	zassert_ok(module_runtime_prepare(MODULE_RUNTIME_GET(charlie)));
}

/** @verifies FW-03 */
ZTEST(module_runtime, test_work_runs_on_module_queue_and_records_activity)
{
	const struct module_runtime_module *bravo = MODULE_RUNTIME_GET(bravo);
	struct module_runtime_status status;
	uint32_t submitted_time;

	k_sleep(K_MSEC(2));
	submitted_time = k_uptime_get_32();
	zassert_true(module_runtime_work_submit(&work_context.work) >= 0);
	zassert_ok(k_sem_take(&work_context.done, K_MSEC(100)));
	k_sleep(K_MSEC(1));

	zassert_equal(work_context.thread, test_queue_thread(bravo));
	zassert_true(work_context.busy_while_running);
	module_runtime_status_get(bravo, &status);
	zassert_false(status.busy);
	zassert_true(status.last_activity_time >= submitted_time);
	zassert_true(status.job_start_time >= submitted_time);
}

/** @verifies FW-03 */
ZTEST(module_runtime, test_delayable_work_runs_on_module_queue)
{
	work_context.thread = NULL;
	zassert_true(module_runtime_delayable_work_schedule(&work_context.delayable_work,
							    K_MSEC(10)) >= 0);
	zassert_equal(k_sem_take(&work_context.done, K_MSEC(5)), -EAGAIN, "ran before its delay");
	zassert_ok(k_sem_take(&work_context.done, K_MSEC(100)));
	zassert_equal(work_context.thread, test_queue_thread(MODULE_RUNTIME_GET(bravo)));
}

/** @verifies FW-03 */
ZTEST(module_runtime, test_rescheduled_delayable_work_runs_at_the_new_deadline)
{
	zassert_true(module_runtime_delayable_work_schedule(&work_context.delayable_work,
							    K_MSEC(20)) >= 0);
	k_sleep(K_MSEC(10));
	zassert_true(module_runtime_delayable_work_reschedule(&work_context.delayable_work,
							      K_MSEC(20)) >= 0);
	zassert_equal(k_sem_take(&work_context.done, K_MSEC(15)), -EAGAIN,
		      "ran at the old deadline");
	zassert_ok(k_sem_take(&work_context.done, K_MSEC(100)));
	zassert_equal(work_context.thread, test_queue_thread(MODULE_RUNTIME_GET(bravo)));
}

ZTEST(module_runtime, test_cancelled_delayable_work_does_not_run)
{
	zassert_true(module_runtime_delayable_work_schedule(&work_context.delayable_work,
							    K_MSEC(10)) >= 0);
	zassert_ok(module_runtime_delayable_work_cancel(&work_context.delayable_work));
	zassert_equal(k_sem_take(&work_context.done, K_MSEC(50)), -EAGAIN);
}

ZTEST(module_runtime, test_ping_records_activity)
{
	const struct module_runtime_module *alpha = MODULE_RUNTIME_GET(alpha);
	struct module_runtime_status status;
	uint32_t ping_time;

	k_sleep(K_MSEC(2));
	ping_time = k_uptime_get_32();
	zassert_ok(module_runtime_ping(alpha));

	/* The cooperative test thread has not yielded: the ping is still pending. */
	module_runtime_status_get(alpha, &status);
	zassert_true(status.ping_pending);
	zassert_equal(module_runtime_ping(alpha), -EALREADY);

	k_sleep(K_MSEC(10));
	module_runtime_status_get(alpha, &status);
	zassert_false(status.ping_pending);
	zassert_true(status.last_activity_time >= ping_time);
}

ZTEST(module_runtime, test_stack_unused_is_reported)
{
	const struct module_runtime_module *charlie = MODULE_RUNTIME_GET(charlie);
	size_t unused = 0;

	zassert_ok(module_runtime_stack_unused_get(charlie, &unused));
	zassert_true(unused > 0);
	zassert_true(unused < charlie->stack_size);
}

/**
 * @brief Run a request of "responder" in a held slot and release the slot.
 *
 * @param input Input of the request.
 *
 * @return Result of the request.
 */
static int test_run_responder_request(int input)
{
	const k_timepoint_t end = sys_timepoint_calc(K_MSEC(100));
	int result;

	responder_request.input = input;
	zassert_ok(module_runtime_request_run(&responder_request.request, end));
	result = responder_request.request.result;
	module_runtime_request_release(&responder_request.request);

	return result;
}

/** @verifies FW-03 */
ZTEST(module_runtime, test_request_runs_on_module_queue)
{
	zassert_ok(module_runtime_request_take(&responder_request.request,
					       sys_timepoint_calc(K_NO_WAIT)));
	zassert_equal(test_run_responder_request(21), 42);
	zassert_equal(responder_request.thread, test_queue_thread(MODULE_RUNTIME_GET(responder)));
}

ZTEST(module_runtime, test_held_slot_refuses_another_request)
{
	const k_timepoint_t end = sys_timepoint_calc(K_MSEC(10));

	zassert_ok(module_runtime_request_take(&responder_request.request, end));
	zassert_equal(module_runtime_request_take(&responder_request.request, end), -EAGAIN);
	zassert_equal(test_run_responder_request(1), 2);

	zassert_ok(module_runtime_request_take(&responder_request.request,
					       sys_timepoint_calc(K_NO_WAIT)));
	module_runtime_request_release(&responder_request.request);
}

ZTEST(module_runtime, test_abandoned_request_still_runs_and_frees_the_slot)
{
	const unsigned int handled = responder_request.handled;

	responder_request.hold = true;
	zassert_ok(module_runtime_request_take(&responder_request.request,
					       sys_timepoint_calc(K_NO_WAIT)));
	zassert_equal(module_runtime_request_run(&responder_request.request,
						 sys_timepoint_calc(K_MSEC(10))),
		      -EAGAIN);

	/* The abandoned request still holds the slot. */
	zassert_equal(module_runtime_request_take(&responder_request.request,
						  sys_timepoint_calc(K_MSEC(10))),
		      -EAGAIN);
	zassert_equal(responder_request.handled, handled);

	/* Its handler ends and releases the slot itself. */
	responder_request.hold = false;
	k_sem_give(&responder_request.release_handler);
	zassert_ok(module_runtime_request_take(&responder_request.request,
					       sys_timepoint_calc(K_MSEC(100))));
	zassert_equal(responder_request.handled, handled + 1U);
	module_runtime_request_release(&responder_request.request);
}

ZTEST(module_runtime, test_request_to_module_not_initialised_is_refused)
{
	static struct test_request never_initialised;
	static struct test_request of_failing;
	static struct test_request of_skipped;
	const k_timepoint_t end = sys_timepoint_calc(K_NO_WAIT);

	module_runtime_request_init(&of_failing.request, MODULE_RUNTIME_GET(failing),
				    responder_handle_request);
	module_runtime_request_init(&of_skipped.request, MODULE_RUNTIME_GET(skipped),
				    responder_handle_request);

	zassert_equal(module_runtime_request_take(&never_initialised.request, end), -ENODEV);
	zassert_equal(module_runtime_request_take(&of_failing.request, end), -ENODEV);
	zassert_equal(module_runtime_request_take(&of_skipped.request, end), -ENODEV);
}

ZTEST(module_runtime, test_module_is_found_by_name)
{
	zassert_equal_ptr(module_runtime_get_by_name("bravo"), MODULE_RUNTIME_GET(bravo));
	zassert_equal_ptr(module_runtime_get_by_name("skipped"), MODULE_RUNTIME_GET(skipped));
	zassert_is_null(module_runtime_get_by_name("bravo2"));
	zassert_is_null(module_runtime_get_by_name(""));
}
