/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Crypto service: module, requests, power and state. See <tessera/crypto.h> and
 * <tessera/crypto_interface.h>.
 *
 * The service owns the STSAFE-A120: its operations run on the module queue, one at a time, as
 * requests of the module runtime. The service holds a power reference on the device from the
 * start of an operation, and releases it after CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS without
 * an operation, so that close operations share one power-up. In the Error state and in the
 * transient application states it switches the device off and refuses new operations.
 */

#include <errno.h>
#include <stdbool.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto.h>
#include <tessera/crypto_interface.h>
#include <tessera/drivers/stsafe_a120.h>
#include <tessera/module_runtime.h>

#include "crypto_status.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(crypto, CONFIG_TESSERA_CRYPTO_LOG_LEVEL);

/** Start order of the crypto module: a domain service, before Token, which calls it. */
#define CRYPTO_MODULE_ORDER 210

/** Notification priority of the module listener on each channel. */
#define CRYPTO_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define CRYPTO_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Operation of a request. */
enum crypto_module_operation {
	CRYPTO_MODULE_OPERATION_PAIR,
	CRYPTO_MODULE_OPERATION_CHECK_PAIRING,
};

/** The request slot and the data of its request. */
struct crypto_module_request {
	/** Request slot of the module runtime. */
	struct module_runtime_request request;
	/** Operation. */
	enum crypto_module_operation operation;
};

static int crypto_module_init(void);

MODULE_RUNTIME_DEFINE(crypto, CRYPTO_MODULE_ORDER, CONFIG_TESSERA_CRYPTO_QUEUE_PRIORITY,
		      CONFIG_TESSERA_CRYPTO_QUEUE_STACK_SIZE, false, crypto_module_init);

/** The secure element. */
static const struct device *const crypto_module_device = DEVICE_DT_GET_ONE(st_stsafe_a120);

static struct crypto_module_request crypto_module_request;

/* Switches the secure element off after the idle time. */
static struct module_runtime_delayable_work crypto_module_power_off_work;

/* The service holds a power reference on the secure element. Module queue only. */
static bool crypto_module_powered;

/* The application is in the Error state or a transient state: no new operation. Module queue
 * only.
 */
static bool crypto_module_stopped;

/* State published on crypto_state_channel. Changed on the module queue only. */
static struct crypto_state_message crypto_module_state = {
	.activity = CRYPTO_ACTIVITY_IDLE,
	.healthy = true,
	.quiesced = false,
};

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 */
static void crypto_module_set_state(const struct crypto_state_message *state)
{
	int result;

	if ((state->activity == crypto_module_state.activity) &&
	    (state->healthy == crypto_module_state.healthy) &&
	    (state->quiesced == crypto_module_state.quiesced)) {
		return;
	}

	crypto_module_state = *state;

	result = zbus_chan_pub(&crypto_state_channel, &crypto_module_state,
			       CRYPTO_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the state (%d)", result);
	}
}

/**
 * @brief Tell whether the result of an operation shows a fault of the secure element.
 *
 * @param result Result of the operation.
 *
 * @retval true  No answer, not an STSAFE-A120, or a power or bus error.
 * @retval false Success, or an answer of the secure element: a refusal, a missing key, an
 *               invalid argument, a corrupted response (the next one may be right), or an
 *               operation refused because the service is stopped.
 */
static bool crypto_module_is_fault(int result)
{
	switch (result) {
	case 0:
	case -EACCES:
	case -ENOENT:
	case -ENOTCONN:
	case -EALREADY:
	case -EINVAL:
	case -ENOTSUP:
	case -EBADMSG:
	case -ESHUTDOWN:
		return false;
	default:
		return true;
	}
}

/**
 * @brief Health after an operation.
 *
 * A success clears a fault, and a fault sets it. Other results leave the health unchanged.
 *
 * @param result Result of the operation.
 *
 * @return New health.
 */
static bool crypto_module_health_after(int result)
{
	if (result == 0) {
		return true;
	}

	if (crypto_module_is_fault(result)) {
		LOG_ERR("Secure element fault (%d)", result);
		return false;
	}

	return crypto_module_state.healthy;
}

/**
 * @brief Take a power reference on the secure element, unless the service holds one.
 *
 * @retval 0  The secure element is powered.
 * @retval <0 Error from pm_device_runtime_get().
 */
static int crypto_module_power_on(void)
{
	int result;

	if (crypto_module_powered) {
		return 0;
	}

	result = pm_device_runtime_get(crypto_module_device);
	if (result < 0) {
		LOG_ERR("Cannot power the secure element (%d)", result);
		return result;
	}

	crypto_module_powered = true;

	return 0;
}

/**
 * @brief Release the power reference of the service on the secure element.
 *
 * @retval 0  The service holds no power reference.
 * @retval <0 Error from pm_device_runtime_put(): the device did not switch off, and the service
 *            still holds the reference.
 */
static int crypto_module_power_off(void)
{
	int result;

	(void)module_runtime_delayable_work_cancel(&crypto_module_power_off_work);

	if (!crypto_module_powered) {
		return 0;
	}

	result = pm_device_runtime_put(crypto_module_device);
	if (result < 0) {
		LOG_ERR("Cannot switch the secure element off (%d)", result);
		return result;
	}

	crypto_module_powered = false;

	return 0;
}

/**
 * @brief Switch the secure element off after the idle time. Handler of the power-off work item.
 *
 * @param work Unused.
 */
static void crypto_module_switch_off(struct module_runtime_delayable_work *work)
{
	struct crypto_state_message state = crypto_module_state;

	ARG_UNUSED(work);

	if (crypto_module_power_off() < 0) {
		state.healthy = false;
		crypto_module_set_state(&state);
	}
}

/**
 * @brief Run an operation of the secure element, which stays powered until the idle time after it.
 *
 * Publishes the service as busy for the time of the operation.
 *
 * @param operation Operation.
 *
 * @retval -ESHUTDOWN The application is in the Error state or a transient state.
 * @return Otherwise the result of the operation, or the error of the power-up.
 */
static int crypto_module_run_operation(enum crypto_module_operation operation)
{
	struct crypto_state_message state = crypto_module_state;
	int result;

	if (crypto_module_stopped) {
		return -ESHUTDOWN;
	}

	state.activity = CRYPTO_ACTIVITY_BUSY;
	crypto_module_set_state(&state);

	result = crypto_module_power_on();
	if (result == 0) {
		switch (operation) {
		case CRYPTO_MODULE_OPERATION_PAIR:
			result = stsafe_a120_pair(crypto_module_device);
			if (result == 0) {
				LOG_INF("Secure element paired");
			}
			break;
		case CRYPTO_MODULE_OPERATION_CHECK_PAIRING:
			result = stsafe_a120_check_pairing(crypto_module_device);
			break;
		default:
			result = -EINVAL;
			break;
		}

		(void)module_runtime_delayable_work_reschedule(
			&crypto_module_power_off_work,
			K_MSEC(CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS));
	}

	state.activity = CRYPTO_ACTIVITY_IDLE;
	state.healthy = crypto_module_health_after(result);
	crypto_module_set_state(&state);

	return result;
}

/**
 * @brief Run the request of the slot. Handler of the request slot.
 *
 * @param request Request slot.
 *
 * @return Result of the operation.
 */
static int crypto_module_handle_request(struct module_runtime_request *request)
{
	const struct crypto_module_request *crypto_request =
		CONTAINER_OF(request, struct crypto_module_request, request);

	return crypto_module_run_operation(crypto_request->operation);
}

/**
 * @brief Run an operation as a request on the module queue and wait for its end.
 *
 * @param operation Operation.
 *
 * @retval PSA_ERROR_BAD_STATE The module is not initialised.
 * @return Otherwise the status of the operation.
 */
static psa_status_t crypto_module_call(enum crypto_module_operation operation)
{
	const k_timepoint_t end =
		sys_timepoint_calc(K_MSEC(CONFIG_TESSERA_CRYPTO_REQUEST_TIMEOUT_MS));
	int result;

	result = module_runtime_request_take(&crypto_module_request.request, end);
	if (result == -ENODEV) {
		return PSA_ERROR_BAD_STATE;
	}
	if (result != 0) {
		return crypto_status_from_error(result);
	}

	crypto_module_request.operation = operation;

	result = module_runtime_request_run(&crypto_module_request.request, end);
	if (result != 0) {
		return crypto_status_from_error(result);
	}

	result = crypto_module_request.request.result;
	module_runtime_request_release(&crypto_module_request.request);

	return crypto_status_from_error(result);
}

/**
 * @brief Pair the secure element with the unit, as a request on the module queue.
 *
 * @return Status of the pairing, see <tessera/crypto_interface.h>.
 */
psa_status_t tessera_crypto_pair_secure_element(void)
{
	return crypto_module_call(CRYPTO_MODULE_OPERATION_PAIR);
}

/**
 * @brief Check the pairing of the secure element, as a request on the module queue.
 *
 * @return Status of the check, see <tessera/crypto_interface.h>.
 */
psa_status_t tessera_crypto_check_secure_element_pairing(void)
{
	return crypto_module_call(CRYPTO_MODULE_OPERATION_CHECK_PAIRING);
}

/**
 * @brief React to the application state: stop in the Error state and quiesce in the transient
 * states.
 *
 * The operation in progress has ended: the reaction runs on the module queue after it. The
 * service is quiesced once the secure element is switched off.
 *
 * @param message Application state.
 */
static void crypto_module_on_application_state(const struct application_state_message *message)
{
	struct crypto_state_message state = crypto_module_state;

	switch (message->lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_ERROR:
	case APPLICATION_LIFECYCLE_STATE_REVERT:
	case APPLICATION_LIFECYCLE_STATE_REBOOT:
	case APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER:
	case APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF:
		crypto_module_stopped = true;
		if (crypto_module_power_off() < 0) {
			state.healthy = false;
		}
		state.quiesced = !crypto_module_powered;
		break;
	default:
		crypto_module_stopped = false;
		state.quiesced = false;
		break;
	}

	crypto_module_set_state(&state);
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void crypto_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &application_state_channel) {
		crypto_module_on_application_state(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(crypto, crypto_listener, crypto_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, crypto_listener, CRYPTO_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Init of the crypto module.
 *
 * Does no I2C transfer: the first operation powers and identifies the secure element.
 *
 * @retval 0       Success.
 * @retval -ENODEV The STSAFE-A120 device did not initialise.
 */
static int crypto_module_init(void)
{
	struct application_state_message application_state;

	if (!device_is_ready(crypto_module_device)) {
		LOG_ERR("STSAFE-A120 not ready");
		return -ENODEV;
	}

	module_runtime_request_init(&crypto_module_request.request, MODULE_RUNTIME_GET(crypto),
				    crypto_module_handle_request);
	module_runtime_delayable_work_init(&crypto_module_power_off_work,
					   MODULE_RUNTIME_GET(crypto), crypto_module_switch_off);

	if (zbus_chan_read(&application_state_channel, &application_state,
			   CRYPTO_MODULE_CHANNEL_TIMEOUT) == 0) {
		crypto_module_on_application_state(&application_state);
	}

	return 0;
}
