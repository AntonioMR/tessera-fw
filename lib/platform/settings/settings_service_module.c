/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup settings_service
 * @brief Settings service: module, requests and state.
 *
 * See <tessera/settings_service.h>.
 *
 * Everything that changes the values or touches the storage runs on the module queue: the load
 * at start-up, the requests of the API (module runtime request slot), the writes and the
 * reaction to the application state. The values in use are read from any context
 * (settings_service_values.c).
 *
 * The storage is written only once the application has entered Run, where the image is
 * confirmed: until then the changes, the schema of a new storage, the result of a migration and
 * the recovery of an unreadable storage wait. An image in test mode that is reverted leaves the
 * storage as it found it.
 *
 * In the erase of the user data (<tessera/user_data_erase.h>) the storage is erased in the storage
 * step, also when the application has not entered Run since the start-up: only a confirmed image
 * erases the user data. The changes of the parameters are refused during the whole erase.
 *
 * A change of a parameter by a request, a set or a reset that changes a value, is recorded in the
 * security event log.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>
#include <tessera/user_data_erase.h>

#include "settings_service_internal.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(settings_service, CONFIG_TESSERA_SETTINGS_SERVICE_LOG_LEVEL);

/**
 * Start order of the settings module: a platform service, before the others, so that the
 * values are read when the application starts the services that use them.
 */
#define SETTINGS_SERVICE_MODULE_ORDER 50

/** Notification priority of the module listener on each channel. */
#define SETTINGS_SERVICE_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define SETTINGS_SERVICE_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Job time limit of the work items that write or erase the storage. */
#define SETTINGS_SERVICE_MODULE_STORAGE_TIME_LIMIT                                                 \
	K_MSEC(CONFIG_TESSERA_SETTINGS_SERVICE_STORAGE_TIME_LIMIT_MS)

BUILD_ASSERT((unsigned int)SETTINGS_SERVICE_PARAMETER_COUNT <= (UINT8_MAX + 1U),
	     "A parameter identifier is not a detail of the security event log");

/** Operation of a request. */
enum settings_service_module_operation {
	/** Set a parameter: settings_service_parameter_set(). */
	SETTINGS_SERVICE_MODULE_OPERATION_SET,
	/** Give a parameter its default back: settings_service_parameter_reset(). */
	SETTINGS_SERVICE_MODULE_OPERATION_RESET,
	/** Give every parameter its default back: settings_service_parameter_reset_all(). */
	SETTINGS_SERVICE_MODULE_OPERATION_RESET_ALL,
	/** Write the pending changes: settings_service_flush(). */
	SETTINGS_SERVICE_MODULE_OPERATION_FLUSH,
	/** Erase the storage: settings_service_erase(). */
	SETTINGS_SERVICE_MODULE_OPERATION_ERASE,
};

/** The request slot and the data of its request. */
struct settings_service_module_request {
	/** Request slot of the module runtime. */
	struct module_runtime_request request;
	/** Operation. */
	enum settings_service_module_operation operation;
	/** Parameter of a set or of a reset. */
	enum settings_service_parameter parameter;
	/** Value of a set. */
	uint32_t value;
};

static int settings_service_module_init(void);

/** The settings service module: not essential. */
MODULE_RUNTIME_DEFINE(settings_service, SETTINGS_SERVICE_MODULE_ORDER,
		      CONFIG_TESSERA_SETTINGS_SERVICE_QUEUE_PRIORITY,
		      CONFIG_TESSERA_SETTINGS_SERVICE_QUEUE_STACK_SIZE, false,
		      settings_service_module_init,
		      CONFIG_TESSERA_SETTINGS_SERVICE_JOB_TIME_LIMIT_MS);

/** The request slot of the module, with the data of its request. */
static struct settings_service_module_request settings_service_module_request;

/** Waits the write delay after a change, then submits settings_service_module_storage_work. */
static struct module_runtime_delayable_work settings_service_module_write_delay_work;

/** Writes the pending changes, and recovers an unreadable storage first. */
static struct module_runtime_work settings_service_module_storage_work;

/** Erases the storage in the erase of the user data. */
static struct module_runtime_work settings_service_module_erase_work;

/**
 * Step of the erase of the user data, USER_DATA_ERASE_STEP_NONE outside the Erase state. Used on
 * the module queue only.
 */
static enum user_data_erase_step settings_service_module_erase_step = USER_DATA_ERASE_STEP_NONE;

/** State published on settings_state_channel. Changed on the module queue only. */
static struct settings_state_message settings_service_module_state = {
	.healthy = true,
	.storage = SETTINGS_SERVICE_STORAGE_EMPTY,
	.erase_count = 0U,
	.writes_pending = false,
	.quiesced = false,
	.self_test_done = false,
	.erase_result = USER_DATA_ERASE_RESULT_NONE,
};

/** The application has entered Run: the image is confirmed and the storage may be written. */
static bool settings_service_module_writes_allowed;

/**
 * Parameters whose value in the storage differs from the value in use, one bit per parameter:
 * a stored value to write, or a value to delete.
 */
static uint32_t settings_service_module_dirty;

/** The schema version waits to be written: a new, migrated, recovered or erased storage. */
static bool settings_service_module_schema_dirty;

/** The application quiesces the services: reboot, bootloader request, System OFF or revert. */
static bool settings_service_module_quiescing;

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 * @param always Publish even if the state did not change.
 */
static void settings_service_module_set_state(const struct settings_state_message *state,
					      bool always)
{
	int result;

	if (!always && (state->healthy == settings_service_module_state.healthy) &&
	    (state->storage == settings_service_module_state.storage) &&
	    (state->erase_count == settings_service_module_state.erase_count) &&
	    (state->writes_pending == settings_service_module_state.writes_pending) &&
	    (state->quiesced == settings_service_module_state.quiesced) &&
	    (state->self_test_done == settings_service_module_state.self_test_done) &&
	    (state->erase_result == settings_service_module_state.erase_result)) {
		return;
	}

	settings_service_module_state = *state;

	result = zbus_chan_pub(&settings_state_channel, &settings_service_module_state,
			       SETTINGS_SERVICE_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the state (%d)", result);
	}
}

/**
 * @brief Publish the state with writes_pending up to date.
 */
static void settings_service_module_update_pending(void)
{
	struct settings_state_message state = settings_service_module_state;

	state.writes_pending =
		(settings_service_module_dirty != 0U) || settings_service_module_schema_dirty;
	settings_service_module_set_state(&state, false);
}

/**
 * @brief Publish a change of a parameter.
 *
 * @param parameter Changed parameter.
 */
static void settings_service_module_publish_change(enum settings_service_parameter parameter)
{
	const struct parameter_change_message message = {.parameter = parameter};
	int result;

	result = zbus_chan_pub(&parameter_change_channel, &message,
			       SETTINGS_SERVICE_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the change of parameter %d (%d)", (int)parameter, result);
	}
}

/**
 * @brief Make values the ones in use and publish the parameters whose value changed.
 *
 * @param values New values.
 */
static void settings_service_module_apply(const struct settings_service_values *values)
{
	struct settings_service_values previous;

	settings_service_values_read(&previous);
	settings_service_values_apply(values);

	for (size_t index = 0U; index < ARRAY_SIZE(values->values); index++) {
		if (values->values[index] != previous.values[index]) {
			settings_service_module_publish_change(
				(enum settings_service_parameter)index);
		}
	}
}

/**
 * @brief Erase the unreadable storage, so that the values in use can be written to it.
 *
 * @retval 0  The storage is erased and mounted.
 * @retval <0 Error of the erase: the storage stays unreadable.
 */
static int settings_service_module_recover(void)
{
	struct settings_state_message state = settings_service_module_state;
	struct settings_service_values values;
	int result = settings_service_storage_erase();

	if (result != 0) {
		LOG_ERR("Cannot erase the unreadable settings storage (%d)", result);
		state.healthy = false;
		settings_service_module_set_state(&state, false);
		return result;
	}

	LOG_WRN("Unreadable settings storage erased");
	settings_service_values_read(&values);
	settings_service_module_dirty = values.stored;
	settings_service_module_schema_dirty = true;
	state.storage = SETTINGS_SERVICE_STORAGE_RECOVERED;
	settings_service_module_set_state(&state, false);

	return 0;
}

/**
 * @brief Write the pending changes to the storage, if it may be written.
 *
 * An unreadable storage is erased first. A change that fails stays pending.
 *
 * @retval 0    Written, or nothing to write, or the storage may not be written yet.
 * @retval -EIO A write or the recovery failed.
 */
static int settings_service_module_write_pending(void)
{
	struct settings_state_message state;
	struct settings_service_values values;
	bool failed = false;
	int result;

	if (!settings_service_module_writes_allowed) {
		return 0;
	}

	if ((settings_service_module_state.storage == SETTINGS_SERVICE_STORAGE_UNREADABLE) &&
	    (settings_service_module_recover() != 0)) {
		state = settings_service_module_state;
		state.quiesced = settings_service_module_quiescing;
		settings_service_module_set_state(&state, false);
		settings_service_module_update_pending();
		return -EIO;
	}

	if (settings_service_module_schema_dirty) {
		result = settings_service_storage_write_schema(SETTINGS_SERVICE_SCHEMA_VERSION);
		if (result == 0) {
			settings_service_module_schema_dirty = false;
		} else {
			LOG_ERR("Cannot write the schema version (%d)", result);
			failed = true;
		}
	}

	settings_service_values_read(&values);
	for (size_t index = 0U; index < ARRAY_SIZE(values.values); index++) {
		const enum settings_service_parameter parameter =
			(enum settings_service_parameter)index;

		if ((settings_service_module_dirty & BIT(index)) == 0U) {
			continue;
		}

		if ((values.stored & BIT(index)) != 0U) {
			result = settings_service_storage_write_parameter(parameter,
									  values.values[index]);
		} else {
			result = settings_service_storage_delete_parameter(parameter);
		}

		if (result == 0) {
			settings_service_module_dirty &= ~BIT(index);
		} else {
			LOG_ERR("Cannot write parameter %zu (%d)", index, result);
			failed = true;
		}
	}

	state = settings_service_module_state;
	state.healthy = !failed;
	/* A quiesce waits for this write only: a failed one is not tried again before the end. */
	state.quiesced = settings_service_module_quiescing;
	settings_service_module_set_state(&state, false);
	settings_service_module_update_pending();

	return failed ? -EIO : 0;
}

/**
 * @brief Write the pending changes. Handler of the storage work item.
 *
 * @param work Unused.
 */
static void settings_service_module_write_now(struct module_runtime_work *work)
{
	ARG_UNUSED(work);

	(void)settings_service_module_write_pending();
}

/**
 * @brief End of the write delay. Handler of the delayable work item.
 *
 * Submits the storage work item, which has the job time limit of a write of the storage.
 *
 * @param work Unused.
 */
static void settings_service_module_write_delay_ended(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);

	(void)module_runtime_work_submit(&settings_service_module_storage_work);
}

/**
 * @brief Note a change of the stored values and start the write delay, if it is not running.
 *
 * @param parameter Parameter whose stored value changes.
 */
static void settings_service_module_mark_dirty(enum settings_service_parameter parameter)
{
	settings_service_module_dirty |= BIT(parameter);
	settings_service_module_update_pending();
	(void)module_runtime_delayable_work_schedule(
		&settings_service_module_write_delay_work,
		K_MSEC(CONFIG_TESSERA_SETTINGS_SERVICE_WRITE_DELAY_MS));
}

/**
 * @brief Set the value of a parameter, and record a change in the security event log.
 *
 * @param parameter Parameter, valid.
 * @param value Value, in range.
 *
 * @retval 0 Always.
 */
static int settings_service_module_set(enum settings_service_parameter parameter, uint32_t value)
{
	struct settings_service_values values;

	settings_service_values_read(&values);
	if (((values.stored & BIT(parameter)) != 0U) && (values.values[parameter] == value)) {
		return 0;
	}

	values.values[parameter] = value;
	values.stored |= BIT(parameter);
	settings_service_module_apply(&values);
	settings_service_module_mark_dirty(parameter);
	security_log_record(SECURITY_LOG_EVENT_PARAMETER_CHANGED, (uint8_t)parameter, value,
			    SECURITY_LOG_PARAMETER_CHANGE_SET);

	return 0;
}

/**
 * @brief Give a parameter its default back, and record a change in the security event log.
 *
 * @param parameter Parameter, valid.
 *
 * @retval 0 Always.
 */
static int settings_service_module_reset(enum settings_service_parameter parameter)
{
	struct settings_service_values defaults;
	struct settings_service_values values;

	settings_service_values_read(&values);
	if ((values.stored & BIT(parameter)) == 0U) {
		return 0;
	}

	settings_service_values_set_defaults(&defaults);
	values.values[parameter] = defaults.values[parameter];
	values.stored &= ~BIT(parameter);
	settings_service_module_apply(&values);
	settings_service_module_mark_dirty(parameter);
	security_log_record(SECURITY_LOG_EVENT_PARAMETER_CHANGED, (uint8_t)parameter,
			    defaults.values[parameter], SECURITY_LOG_PARAMETER_CHANGE_DEFAULT);

	return 0;
}

/**
 * @brief Erase the storage and give every parameter its default back. The schema version then waits
 * to be written.
 *
 * @retval 0    Success.
 * @retval -EIO The erase failed.
 */
static int settings_service_module_erase_storage(void)
{
	struct settings_state_message state = settings_service_module_state;
	struct settings_service_values defaults;
	int result;

	(void)module_runtime_delayable_work_cancel(&settings_service_module_write_delay_work);

	result = settings_service_storage_erase();
	if (result != 0) {
		LOG_ERR("Cannot erase the settings storage (%d)", result);
		state.healthy = false;
		settings_service_module_set_state(&state, false);
		return -EIO;
	}

	LOG_INF("Settings storage erased");
	settings_service_values_set_defaults(&defaults);
	settings_service_module_apply(&defaults);
	settings_service_module_dirty = 0U;
	settings_service_module_schema_dirty = true;
	state.healthy = true;
	state.storage = SETTINGS_SERVICE_STORAGE_ERASED;
	state.erase_count++;
	settings_service_module_set_state(&state, false);

	return 0;
}

/**
 * @brief Erase the storage, give every parameter its default back, and prepare the storage again.
 *
 * @retval 0    Success.
 * @retval -EIO The erase or the write of the schema version failed.
 */
static int settings_service_module_erase(void)
{
	const int result = settings_service_module_erase_storage();

	return (result == 0) ? settings_service_module_write_pending() : result;
}

/**
 * @brief Erase the storage in the erase of the user data, and report the result. Handler of the
 * erase work item.
 *
 * The result tells whether the data are gone: a schema version that cannot be written does not
 * change it.
 *
 * @param work Unused.
 */
static void settings_service_module_erase_user_data(struct module_runtime_work *work)
{
	struct settings_state_message state;
	int result;

	ARG_UNUSED(work);

	/* The application went on without the result. */
	if (settings_service_module_erase_step != USER_DATA_ERASE_STEP_STORAGE) {
		return;
	}

	result = settings_service_module_erase_storage();
	state = settings_service_module_state;
	state.erase_result =
		(result == 0) ? USER_DATA_ERASE_RESULT_DONE : USER_DATA_ERASE_RESULT_FAILED;
	settings_service_module_set_state(&state, false);

	if (result == 0) {
		/* The image is confirmed, also when the application has not entered Run yet. */
		settings_service_module_writes_allowed = true;
		(void)settings_service_module_write_pending();
	}
}

/**
 * @brief Run the request of the slot. Handler of the request slot.
 *
 * No parameter changes while the user data are being erased: the change would stay after it.
 *
 * @param request Request slot.
 *
 * @retval -ESHUTDOWN A change of a parameter during the erase of the user data.
 * @return Otherwise the result of the operation.
 */
static int settings_service_module_handle_request(struct module_runtime_request *request)
{
	struct settings_service_module_request *settings_request =
		CONTAINER_OF(request, struct settings_service_module_request, request);
	const bool changes_parameters =
		(settings_request->operation == SETTINGS_SERVICE_MODULE_OPERATION_SET) ||
		(settings_request->operation == SETTINGS_SERVICE_MODULE_OPERATION_RESET) ||
		(settings_request->operation == SETTINGS_SERVICE_MODULE_OPERATION_RESET_ALL);

	if (changes_parameters &&
	    (settings_service_module_erase_step != USER_DATA_ERASE_STEP_NONE)) {
		return -ESHUTDOWN;
	}

	switch (settings_request->operation) {
	case SETTINGS_SERVICE_MODULE_OPERATION_SET:
		return settings_service_module_set(settings_request->parameter,
						   settings_request->value);
	case SETTINGS_SERVICE_MODULE_OPERATION_RESET:
		return settings_service_module_reset(settings_request->parameter);
	case SETTINGS_SERVICE_MODULE_OPERATION_RESET_ALL:
		for (size_t index = 0U; index < (size_t)SETTINGS_SERVICE_PARAMETER_COUNT; index++) {
			(void)settings_service_module_reset((enum settings_service_parameter)index);
		}
		return 0;
	case SETTINGS_SERVICE_MODULE_OPERATION_FLUSH:
		(void)module_runtime_delayable_work_cancel(
			&settings_service_module_write_delay_work);
		return settings_service_module_write_pending();
	case SETTINGS_SERVICE_MODULE_OPERATION_ERASE:
		return settings_service_module_erase();
	default:
		return -EINVAL;
	}
}

/**
 * @brief Take the request slot, run a request and wait for its end.
 *
 * @param operation Operation.
 * @param parameter Parameter of a set or of a reset.
 * @param value Value of a set.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 * @return Otherwise the result of the operation.
 */
static int settings_service_module_run(enum settings_service_module_operation operation,
				       enum settings_service_parameter parameter, uint32_t value,
				       k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	const bool writes_storage = (operation == SETTINGS_SERVICE_MODULE_OPERATION_FLUSH) ||
				    (operation == SETTINGS_SERVICE_MODULE_OPERATION_ERASE);
	int result;

	result = module_runtime_request_take(&settings_service_module_request.request, end);
	if (result != 0) {
		return result;
	}

	settings_service_module_request.operation = operation;
	settings_service_module_request.parameter = parameter;
	settings_service_module_request.value = value;

	if (module_runtime_request_run(&settings_service_module_request.request, end,
				       writes_storage
					       ? SETTINGS_SERVICE_MODULE_STORAGE_TIME_LIMIT
					       : MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT) != 0) {
		return -EAGAIN;
	}

	result = settings_service_module_request.request.result;
	module_runtime_request_release(&settings_service_module_request.request);

	return result;
}

/**
 * @brief Set the value of a parameter.
 *
 * The value is applied at once and published on parameter_change_channel if it changed, then
 * written to the storage after the write delay. A value equal to the stored one changes nothing.
 * A change is recorded in the security event log.
 *
 * @param parameter Parameter.
 * @param value New value.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such parameter.
 * @retval -ERANGE The value is outside the range of the parameter.
 * @retval -ESHUTDOWN The user data are being erased.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_parameter_set(enum settings_service_parameter parameter, uint32_t value,
				   k_timeout_t timeout)
{
	if (settings_service_parameter_information(parameter) == NULL) {
		return -EINVAL;
	}
	if (!settings_service_values_is_valid(parameter, value)) {
		return -ERANGE;
	}

	return settings_service_module_run(SETTINGS_SERVICE_MODULE_OPERATION_SET, parameter, value,
					   timeout);
}

/**
 * @brief Give a parameter its default back.
 *
 * The stored value is deleted after the write delay, so that the parameter follows its default,
 * also when a later firmware changes it. A change is recorded in the security event log.
 *
 * @param parameter Parameter.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such parameter.
 * @retval -ESHUTDOWN The user data are being erased.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_parameter_reset(enum settings_service_parameter parameter, k_timeout_t timeout)
{
	if (settings_service_parameter_information(parameter) == NULL) {
		return -EINVAL;
	}

	return settings_service_module_run(SETTINGS_SERVICE_MODULE_OPERATION_RESET, parameter, 0U,
					   timeout);
}

/**
 * @brief Give every parameter its default back.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -ESHUTDOWN The user data are being erased.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_parameter_reset_all(k_timeout_t timeout)
{
	return settings_service_module_run(SETTINGS_SERVICE_MODULE_OPERATION_RESET_ALL,
					   SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 0U,
					   timeout);
}

/**
 * @brief Write the pending changes to the storage now.
 *
 * Before the application has entered Run, nothing is written and the changes stay pending.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Nothing waits to be written, or nothing may be written yet.
 * @retval -EIO    A write failed: the changes stay pending.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_flush(k_timeout_t timeout)
{
	return settings_service_module_run(SETTINGS_SERVICE_MODULE_OPERATION_FLUSH,
					   SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 0U,
					   timeout);
}

/**
 * @brief Erase the settings storage: every value that it holds, of every user.
 *
 * Erases every page of the storage partition, so that no copy of an earlier value remains, and
 * gives every parameter its default back. The other users of the storage (the BLE bonds) lose
 * their values: the caller stops them first. A save, delete or load of another user during the
 * erase waits for its end.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -EIO    The erase failed.
 * @retval -ENODEV The service is not initialised.
 * @retval -EAGAIN The request did not end in time. It still runs.
 */
int settings_service_erase(k_timeout_t timeout)
{
	return settings_service_module_run(SETTINGS_SERVICE_MODULE_OPERATION_ERASE,
					   SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE, 0U,
					   timeout);
}

/**
 * @brief React to the application state: self-test of an image in test mode, first writes once
 * the application runs, and the quiesce before a reboot, a bootloader request, System OFF or a
 * revert.
 *
 * The service is quiesced once nothing that may be written waits: nothing is pending, the image
 * may not write yet, or the write of the quiesce has ended.
 *
 * @param message Application state.
 */
static void
settings_service_module_on_application_state(const struct application_state_message *message)
{
	struct settings_state_message state = settings_service_module_state;
	bool write_now = false;
	bool quiescing = false;

	if (message->lifecycle_state != APPLICATION_LIFECYCLE_STATE_INIT) {
		state.self_test_done = false;
	}

	switch (message->lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_INIT:
		if (message->image_in_test_mode && !state.self_test_done) {
			state.healthy = (state.storage != SETTINGS_SERVICE_STORAGE_UNREADABLE);
			state.self_test_done = true;
			if (!state.healthy) {
				LOG_ERR("Self-test: the settings storage cannot be read");
			}
		}
		break;
	case APPLICATION_LIFECYCLE_STATE_RUN:
		if (!settings_service_module_writes_allowed) {
			settings_service_module_writes_allowed = true;
			write_now = true;
		}
		break;
	case APPLICATION_LIFECYCLE_STATE_REVERT:
	case APPLICATION_LIFECYCLE_STATE_REBOOT:
	case APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER:
	case APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF:
		quiescing = true;
		write_now = true;
		break;
	default:
		break;
	}

	write_now =
		write_now && settings_service_module_writes_allowed &&
		(state.writes_pending || (state.storage == SETTINGS_SERVICE_STORAGE_UNREADABLE));
	settings_service_module_quiescing = quiescing;
	state.quiesced = quiescing && !write_now;
	settings_service_module_set_state(&state, false);

	if (write_now) {
		(void)module_runtime_delayable_work_cancel(
			&settings_service_module_write_delay_work);
		(void)module_runtime_work_submit(&settings_service_module_storage_work);
	}
}

/**
 * @brief React to the application state in the erase of the user data: erase the storage in the
 * storage step, and forget the result after it.
 *
 * @param message Application state.
 */
static void settings_service_module_on_erase_step(const struct application_state_message *message)
{
	const enum user_data_erase_step step =
		(message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERASE)
			? (enum user_data_erase_step)message->user_data_erase_step
			: USER_DATA_ERASE_STEP_NONE;
	struct settings_state_message state = settings_service_module_state;

	if (step == settings_service_module_erase_step) {
		return;
	}

	settings_service_module_erase_step = step;
	state.erase_result = USER_DATA_ERASE_RESULT_NONE;
	settings_service_module_set_state(&state, false);

	if (step == USER_DATA_ERASE_STEP_STORAGE) {
		(void)module_runtime_work_submit(&settings_service_module_erase_work);
	}
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void settings_service_module_on_message(const struct zbus_channel *channel,
					       const void *message)
{
	if (channel == &application_state_channel) {
		settings_service_module_on_erase_step(message);
		settings_service_module_on_application_state(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the application state, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(settings_service, settings_service_listener,
			       settings_service_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, settings_service_listener,
		  SETTINGS_SERVICE_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Read the values from the storage and decide what its schema needs.
 *
 * @return Origin of the values.
 */
static enum settings_service_storage settings_service_module_load(void)
{
	struct settings_service_loaded loaded;
	struct settings_service_values migrated;
	int result = settings_service_storage_mount();

	if (result == 0) {
		result = settings_service_storage_load(&loaded);
	}
	if (result != 0) {
		LOG_ERR("Cannot read the settings storage (%d): defaults, erased once the "
			"application runs",
			result);
		return SETTINGS_SERVICE_STORAGE_UNREADABLE;
	}

	if (loaded.ignored != 0U) {
		LOG_WRN("Stored values ignored: 0x%08x", loaded.ignored);
	}

	switch (settings_service_schema_action(loaded.schema_found, loaded.schema,
					       SETTINGS_SERVICE_SCHEMA_VERSION)) {
	case SETTINGS_SERVICE_SCHEMA_ACTION_CREATE:
		settings_service_module_schema_dirty = true;
		break;
	case SETTINGS_SERVICE_SCHEMA_ACTION_MIGRATE:
		LOG_INF("Settings schema %u migrated to %u", loaded.schema,
			SETTINGS_SERVICE_SCHEMA_VERSION);
		migrated = loaded.values;
		/* Schema 1, the first one, has no migration step. */
		settings_service_schema_migrate(&migrated, loaded.schema,
						SETTINGS_SERVICE_SCHEMA_VERSION, NULL, 0U);
		settings_service_module_dirty |=
			settings_service_schema_changed(&loaded.values, &migrated);
		loaded.values = migrated;
		settings_service_module_schema_dirty = true;
		break;
	case SETTINGS_SERVICE_SCHEMA_ACTION_NEWER:
		LOG_INF("Settings schema %u of a later firmware: kept as it is", loaded.schema);
		break;
	default:
		break;
	}

	settings_service_values_apply(&loaded.values);
	LOG_INF("Settings loaded: schema %s, stored parameters 0x%08x",
		loaded.schema_found ? "found" : "new", loaded.values.stored);

	return ((loaded.values.stored != 0U) || loaded.schema_found)
		       ? SETTINGS_SERVICE_STORAGE_LOADED
		       : SETTINGS_SERVICE_STORAGE_EMPTY;
}

/**
 * @brief Init of the settings module: read the values from the storage.
 *
 * A storage that cannot be read is not an error of the module: the defaults are used, and the
 * storage is erased once the application runs.
 *
 * @retval 0 Always.
 */
static int settings_service_module_init(void)
{
	struct application_state_message application_state;
	struct settings_state_message state = settings_service_module_state;

	module_runtime_request_init(&settings_service_module_request.request,
				    MODULE_RUNTIME_GET(settings_service),
				    settings_service_module_handle_request);
	module_runtime_delayable_work_init(&settings_service_module_write_delay_work,
					   MODULE_RUNTIME_GET(settings_service),
					   settings_service_module_write_delay_ended);
	module_runtime_work_init_with_limit(
		&settings_service_module_storage_work, MODULE_RUNTIME_GET(settings_service),
		settings_service_module_write_now, SETTINGS_SERVICE_MODULE_STORAGE_TIME_LIMIT);
	module_runtime_work_init_with_limit(&settings_service_module_erase_work,
					    MODULE_RUNTIME_GET(settings_service),
					    settings_service_module_erase_user_data,
					    SETTINGS_SERVICE_MODULE_STORAGE_TIME_LIMIT);

	state.storage = settings_service_module_load();
	state.writes_pending =
		(settings_service_module_dirty != 0U) || settings_service_module_schema_dirty;
	settings_service_module_set_state(&state, true);

	if (zbus_chan_read(&application_state_channel, &application_state,
			   SETTINGS_SERVICE_MODULE_CHANNEL_TIMEOUT) == 0) {
		settings_service_module_on_erase_step(&application_state);
		settings_service_module_on_application_state(&application_state);
	}

	return 0;
}
