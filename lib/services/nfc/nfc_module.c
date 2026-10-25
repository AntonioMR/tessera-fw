/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * NFC content service: module, requests and state. See <tessera/nfc.h>.
 *
 * Everything that touches the tag runs on the module queue: the start-up check of the tag
 * configuration, the requests of the API and the reaction to the application state.
 *
 * Requests: one request runs at a time, in a static request slot. The caller takes the slot,
 * copies its data into the module, queues the request and waits for its end. If the caller gives
 * up, the request still runs, so the caller must not touch the request again: the handler then
 * releases the slot itself. The state of the request decides who releases it.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>

#include "nfc_tag.h"
#include "nfc_tag_content.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(nfc, CONFIG_TESSERA_NFC_LOG_LEVEL);

/** Start order of the NFC content module: a domain service. */
#define NFC_MODULE_ORDER 200

/** Notification priority of the module listener on each channel. */
#define NFC_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define NFC_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

BUILD_ASSERT(NFC_VCARD_SIZE_MAX == NFC_TAG_CONTENT_VCARD_SIZE_MAX,
	     "NFC_VCARD_SIZE_MAX does not match the tag content");

/** Operation of a request. */
enum nfc_module_operation {
	NFC_MODULE_OPERATION_CONFIGURE_TAG,
	NFC_MODULE_OPERATION_WRITE_VCARD,
	NFC_MODULE_OPERATION_READ_VCARD,
};

/** State of the request in the slot. */
enum nfc_module_request_state {
	/** Queued or running, and the caller waits: the caller releases the slot. */
	NFC_MODULE_REQUEST_STATE_PENDING,
	/** Ended while the caller waited. */
	NFC_MODULE_REQUEST_STATE_FINISHED,
	/** The caller gave up: the handler releases the slot. */
	NFC_MODULE_REQUEST_STATE_ABANDONED,
};

/** The request slot. */
struct nfc_module_request {
	/** Work item that runs the request on the module queue. */
	struct module_runtime_work work;
	/** Given by the handler when the request ends while the caller waits. */
	struct k_sem done;
	/** enum nfc_module_request_state. */
	atomic_t state;
	/** Operation. */
	enum nfc_module_operation operation;
	/** Length of the vCard in nfc_module_vcard: written, or read. */
	size_t length;
	/** Result of the operation. */
	int result;
};

static int nfc_module_init(void);

MODULE_RUNTIME_DEFINE(nfc, NFC_MODULE_ORDER, CONFIG_TESSERA_NFC_QUEUE_PRIORITY,
		      CONFIG_TESSERA_NFC_QUEUE_STACK_SIZE, false, nfc_module_init);

/* Taken by the caller of a request, released when the request ends. */
static K_SEM_DEFINE(nfc_module_request_slot, 1, 1);

static struct nfc_module_request nfc_module_request;

/* vCard of the request in the slot. */
static uint8_t nfc_module_vcard[NFC_VCARD_SIZE_MAX];

/* Start-up check of the tag configuration. */
static struct module_runtime_work nfc_module_startup_work;

/* State published on nfc_state_channel. Changed on the module queue only. */
static struct nfc_state_message nfc_module_state = {
	.healthy = true,
	.quiesced = false,
	.configured = false,
};

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 */
static void nfc_module_set_state(const struct nfc_state_message *state)
{
	int result;

	if ((state->healthy == nfc_module_state.healthy) &&
	    (state->quiesced == nfc_module_state.quiesced) &&
	    (state->configured == nfc_module_state.configured)) {
		return;
	}

	nfc_module_state = *state;

	result = zbus_chan_pub(&nfc_state_channel, &nfc_module_state, NFC_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the state (%d)", result);
	}
}

/**
 * @brief Tell whether the result of a tag operation shows a fault of the tag.
 *
 * @param result Result of the operation.
 *
 * @retval true  Not an ST25DV, I2C error, write cycle that does not end, or data that does not
 *               read back.
 * @retval false Success, or a condition of the tag or of the unit that is not a fault: busy RF
 *               interface, refused password or write, no password, content not written by the
 *               service.
 */
static bool nfc_module_is_fault(int result)
{
	switch (result) {
	case 0:
	case -EBUSY:
	case -EACCES:
	case -ENOENT:
	case -ENODATA:
	case -EBADMSG:
		return false;
	default:
		return true;
	}
}

/**
 * @brief Update the health after a tag operation.
 *
 * A success clears a fault, and a fault sets it. Other results leave the health unchanged.
 *
 * @param result Result of the operation.
 */
static void nfc_module_record_result(int result)
{
	struct nfc_state_message state = nfc_module_state;

	if (result == 0) {
		state.healthy = true;
	} else if (nfc_module_is_fault(result)) {
		LOG_ERR("Tag fault (%d)", result);
		state.healthy = false;
	} else {
		/* Not a fault: the health stays as it is. */
	}

	nfc_module_set_state(&state);
}

/**
 * @brief Check the tag configuration, write what differs and publish the result.
 *
 * @return Result of nfc_tag_configure().
 */
static int nfc_module_configure_tag(void)
{
	struct nfc_state_message state;
	int result;

	result = nfc_tag_configure();

	switch (result) {
	case 0:
		break;
	case -ENOENT:
		LOG_WRN("No ST25DV password in the provisioning data: tag not configured");
		break;
	case -EACCES:
		LOG_ERR("The tag refused the ST25DV password: tag not configured");
		break;
	default:
		LOG_WRN("Tag configuration not checked (%d)", result);
		break;
	}

	nfc_module_record_result(result);

	state = nfc_module_state;
	state.configured = (result == 0);
	nfc_module_set_state(&state);

	return result;
}

/**
 * @brief Write the vCard of the request slot to the tag.
 *
 * @param length Length of the vCard in nfc_module_vcard.
 *
 * @return Result of the write, see nfc_write_vcard().
 */
static int nfc_module_write_vcard(size_t length)
{
	int result;

	/* The start-up check may have failed, for example on a busy RF interface. */
	if (!nfc_module_state.configured) {
		(void)nfc_module_configure_tag();
	}

	result = nfc_tag_unlock_capability_container();
	if (result == 0) {
		result = nfc_tag_write_vcard(nfc_module_vcard, length);
	}

	if (result == 0) {
		LOG_INF("vCard written (%zu bytes)", length);
	} else {
		LOG_WRN("vCard not written (%d)", result);
	}

	nfc_module_record_result(result);

	return result;
}

/**
 * @brief Run an operation on the tag, which stays powered until the operation ends.
 *
 * @param operation Operation.
 * @param[in,out] length Length of the vCard in nfc_module_vcard: to write, or read.
 *
 * @retval -ESHUTDOWN A write or a configuration while the service is quiesced.
 * @return Otherwise the result of the operation.
 */
static int nfc_module_run_operation(enum nfc_module_operation operation, size_t *length)
{
	int result;

	if (nfc_module_state.quiesced && (operation != NFC_MODULE_OPERATION_READ_VCARD)) {
		return -ESHUTDOWN;
	}

	result = nfc_tag_power_on();
	if (result < 0) {
		nfc_module_record_result(result);
		return result;
	}

	switch (operation) {
	case NFC_MODULE_OPERATION_CONFIGURE_TAG:
		result = nfc_module_configure_tag();
		break;
	case NFC_MODULE_OPERATION_WRITE_VCARD:
		result = nfc_module_write_vcard(*length);
		break;
	case NFC_MODULE_OPERATION_READ_VCARD:
		result = nfc_tag_read_vcard(nfc_module_vcard, length);
		nfc_module_record_result(result);
		break;
	default:
		result = -EINVAL;
		break;
	}

	nfc_tag_power_off();

	return result;
}

/**
 * @brief Run the request of the slot. Handler of the request work item.
 *
 * @param work Work item of the request.
 */
static void nfc_module_handle_request(struct module_runtime_work *work)
{
	struct nfc_module_request *request = CONTAINER_OF(work, struct nfc_module_request, work);

	request->result = nfc_module_run_operation(request->operation, &request->length);

	if (atomic_cas(&request->state, NFC_MODULE_REQUEST_STATE_PENDING,
		       NFC_MODULE_REQUEST_STATE_FINISHED)) {
		k_sem_give(&request->done);
	} else {
		/* Abandoned by its caller. */
		k_sem_give(&nfc_module_request_slot);
	}
}

/**
 * @brief Take the request slot.
 *
 * @param end End of the time the caller waits.
 *
 * @retval 0       The caller holds the slot.
 * @retval -ENODEV The module is not initialised: it would never run the request.
 * @retval -EAGAIN The slot did not become free in time.
 */
static int nfc_module_take_slot(k_timepoint_t end)
{
	struct module_runtime_status status;

	module_runtime_status_get(MODULE_RUNTIME_GET(nfc), &status);
	if (!status.initialised) {
		return -ENODEV;
	}

	return (k_sem_take(&nfc_module_request_slot, sys_timepoint_timeout(end)) == 0) ? 0
										       : -EAGAIN;
}

/**
 * @brief Queue the request of the slot and wait for its end.
 *
 * The caller holds the slot and has filled the request.
 *
 * @param operation Operation of the request.
 * @param end End of the time the caller waits.
 *
 * @retval true  The request ended: its result is in nfc_module_request.result, and the caller
 *               still holds the slot and releases it.
 * @retval false The caller gave up: the request runs later and releases the slot.
 */
static bool nfc_module_run_request(enum nfc_module_operation operation, k_timepoint_t end)
{
	int result;

	nfc_module_request.operation = operation;
	atomic_set(&nfc_module_request.state, NFC_MODULE_REQUEST_STATE_PENDING);
	k_sem_reset(&nfc_module_request.done);

	result = module_runtime_work_submit(&nfc_module_request.work);
	if (result < 0) {
		nfc_module_request.result = result;
		return true;
	}

	if (k_sem_take(&nfc_module_request.done, sys_timepoint_timeout(end)) == 0) {
		return true;
	}

	/* Give up, unless the request ended meanwhile. */
	return !atomic_cas(&nfc_module_request.state, NFC_MODULE_REQUEST_STATE_PENDING,
			   NFC_MODULE_REQUEST_STATE_ABANDONED);
}

int nfc_configure_tag(k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	result = nfc_module_take_slot(end);
	if (result != 0) {
		return result;
	}

	if (!nfc_module_run_request(NFC_MODULE_OPERATION_CONFIGURE_TAG, end)) {
		return -EAGAIN;
	}

	result = nfc_module_request.result;
	k_sem_give(&nfc_module_request_slot);

	return result;
}

int nfc_write_vcard(const uint8_t *vcard, size_t length, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	if ((vcard == NULL) && (length != 0U)) {
		return -EINVAL;
	}
	if (length > NFC_VCARD_SIZE_MAX) {
		return -EMSGSIZE;
	}

	result = nfc_module_take_slot(end);
	if (result != 0) {
		return result;
	}

	if (length != 0U) {
		(void)memcpy(nfc_module_vcard, vcard, length);
	}
	nfc_module_request.length = length;

	if (!nfc_module_run_request(NFC_MODULE_OPERATION_WRITE_VCARD, end)) {
		return -EAGAIN;
	}

	result = nfc_module_request.result;
	k_sem_give(&nfc_module_request_slot);

	return result;
}

int nfc_read_vcard(uint8_t *buffer, size_t size, size_t *length, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	result = nfc_module_take_slot(end);
	if (result != 0) {
		return result;
	}

	if (!nfc_module_run_request(NFC_MODULE_OPERATION_READ_VCARD, end)) {
		return -EAGAIN;
	}

	result = nfc_module_request.result;
	if (result == 0) {
		*length = nfc_module_request.length;
		if (*length > size) {
			result = -ENOBUFS;
		} else {
			(void)memcpy(buffer, nfc_module_vcard, *length);
		}
	}
	k_sem_give(&nfc_module_request_slot);

	return result;
}

/**
 * @brief React to the application state: quiesce in the transient states.
 *
 * The tag is quiesced between two work items: no I2C security session stays open, and in low
 * power down the GPO follows the static configuration, which signals the RF field once the tag
 * configuration is applied.
 *
 * @param message Application state.
 */
static void nfc_module_on_application_state(const struct application_state_message *message)
{
	struct nfc_state_message state = nfc_module_state;

	switch (message->lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_REVERT:
	case APPLICATION_LIFECYCLE_STATE_REBOOT:
	case APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER:
	case APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF:
		if (!nfc_module_state.configured) {
			LOG_WRN("Tag not configured: an RF field does not wake the badge");
		}
		state.quiesced = true;
		break;
	default:
		state.quiesced = false;
		break;
	}

	nfc_module_set_state(&state);
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void nfc_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &application_state_channel) {
		nfc_module_on_application_state(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(nfc, nfc_listener, nfc_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, nfc_listener, NFC_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Start-up check of the tag configuration. Handler of the start-up work item.
 *
 * @param work Unused.
 */
static void nfc_module_check_at_startup(struct module_runtime_work *work)
{
	size_t unused_length = 0;

	ARG_UNUSED(work);

	(void)nfc_module_run_operation(NFC_MODULE_OPERATION_CONFIGURE_TAG, &unused_length);
}

/**
 * @brief Init of the NFC content module.
 *
 * Does no I2C transfer, so that the start-up of the badge does not wait for the tag: the check
 * of the tag configuration runs as the next work item of the module.
 *
 * @retval 0       Success.
 * @retval -ENODEV The ST25DV device did not initialise.
 * @retval <0      Error from module_runtime_work_submit().
 */
static int nfc_module_init(void)
{
	struct application_state_message application_state;
	int result;

	if (!nfc_tag_is_ready()) {
		LOG_ERR("ST25DV not ready");
		return -ENODEV;
	}

	k_sem_init(&nfc_module_request.done, 0, 1);
	module_runtime_work_init(&nfc_module_request.work, MODULE_RUNTIME_GET(nfc),
				 nfc_module_handle_request);
	module_runtime_work_init(&nfc_module_startup_work, MODULE_RUNTIME_GET(nfc),
				 nfc_module_check_at_startup);

	if (zbus_chan_read(&application_state_channel, &application_state,
			   NFC_MODULE_CHANNEL_TIMEOUT) == 0) {
		nfc_module_on_application_state(&application_state);
	}

	result = module_runtime_work_submit(&nfc_module_startup_work);

	return (result < 0) ? result : 0;
}
