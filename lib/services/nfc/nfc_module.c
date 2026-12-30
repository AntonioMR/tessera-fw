/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service: module, requests and state.
 *
 * See <tessera/nfc.h>.
 *
 * Everything that touches the tag runs on the module queue: the start-up check of the tag
 * configuration, the requests of the API (module runtime request slot) and the reaction to the
 * application state. The RF field events run there too: the GPO interrupt only submits a work
 * item, which debounces the pulse and publishes the event without any I2C transfer, so that the
 * reader that has just appeared finds the tag free.
 *
 * In the erase of the user data (<tessera/user_data_erase.h>) the service erases the vCard in the
 * services step, and refuses to write another one until the erase ends.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>
#include <tessera/security_log.h>
#include <tessera/user_data_erase.h>

#include "nfc_event_debounce.h"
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

/** Pause between two attempts of an operation while the RF interface keeps the tag busy. */
#define NFC_MODULE_RF_BUSY_RETRY_INTERVAL_MS 20

/**
 * Longest attempt of an operation on the tag: a vCard write that changes every row, with its
 * reads, takes about 210 ms at 400 kHz.
 */
#define NFC_MODULE_OPERATION_TIME_MAX_MS 300

/**
 * Runs of the erase of the vCard while an RF reader keeps the tag busy, each one with the retry
 * time of an operation: a phone left on the badge does not fail the erase at once.
 */
#define NFC_MODULE_ERASE_RUNS_MAX 5U

/** Result of the check of the tag configuration before an attempt has checked it. */
#define NFC_MODULE_CONFIGURATION_NOT_CHECKED 1

BUILD_ASSERT((CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS + NFC_MODULE_RF_BUSY_RETRY_INTERVAL_MS +
	      NFC_MODULE_OPERATION_TIME_MAX_MS) < CONFIG_TESSERA_NFC_JOB_TIME_LIMIT_MS,
	     "the retries of an operation must end within the job time limit");

BUILD_ASSERT(NFC_VCARD_SIZE_MAX == NFC_TAG_CONTENT_VCARD_SIZE_MAX,
	     "NFC_VCARD_SIZE_MAX does not match the tag content");

/** Operation of a request. */
enum nfc_module_operation {
	/** Configure the tag: nfc_configure_tag(). */
	NFC_MODULE_OPERATION_CONFIGURE_TAG,
	/** Write the vCard: nfc_write_vcard(). */
	NFC_MODULE_OPERATION_WRITE_VCARD,
	/** Read the vCard: nfc_read_vcard(). */
	NFC_MODULE_OPERATION_READ_VCARD,
};

/** The request slot and the data of its request. */
struct nfc_module_request {
	/** Request slot of the module runtime. */
	struct module_runtime_request request;
	/** Operation. */
	enum nfc_module_operation operation;
	/** Length of the vCard in nfc_module_vcard: written, or read. */
	size_t length;
};

static int nfc_module_init(void);

/** The NFC content service module: not essential. */
MODULE_RUNTIME_DEFINE(nfc, NFC_MODULE_ORDER, CONFIG_TESSERA_NFC_QUEUE_PRIORITY,
		      CONFIG_TESSERA_NFC_QUEUE_STACK_SIZE, false, nfc_module_init,
		      CONFIG_TESSERA_NFC_JOB_TIME_LIMIT_MS);

/** The request slot of the module, with the data of its request. */
static struct nfc_module_request nfc_module_request;

/** vCard of the request in the slot. */
static uint8_t nfc_module_vcard[NFC_VCARD_SIZE_MAX];

/** Start-up check of the tag configuration. */
static struct module_runtime_work nfc_module_startup_work;

/**
 * GPO pulse handed over by the interrupt. Pulses that arrive while it is pending merge into one
 * run.
 */
static struct module_runtime_work nfc_module_event_work;

/** Erases the vCard in the erase of the user data. */
static struct module_runtime_work nfc_module_erase_work;

/**
 * Step of the erase of the user data, USER_DATA_ERASE_STEP_NONE outside the Erase state. Used on
 * the module queue only.
 */
static enum user_data_erase_step nfc_module_erase_step = USER_DATA_ERASE_STEP_NONE;

/** Runs of the erase of the vCard in this step. Used on the module queue only. */
static unsigned int nfc_module_erase_runs;

/** Debounce of the RF field events. Used on the module queue only. */
static struct nfc_event_debounce nfc_module_debounce;

/** State published on nfc_state_channel. Changed on the module queue only. */
static struct nfc_state_message nfc_module_state = {
	.healthy = true,
	.quiesced = false,
	.configured = false,
	.erase_result = USER_DATA_ERASE_RESULT_NONE,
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
	    (state->configured == nfc_module_state.configured) &&
	    (state->erase_result == nfc_module_state.erase_result)) {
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
 * @retval true  Not an ST25DV, I2C error, or data that does not read back.
 * @retval false Success, or a condition of the tag or of the unit that is not a fault: busy RF
 *               interface (also a tag silent after a write), refused password or write, no
 *               password, content not written by the service. The next operation may succeed.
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
 * @brief Report a check of the tag configuration: log, health and configured flag.
 *
 * @param result Result of nfc_tag_configure().
 */
static void nfc_module_report_configuration(int result)
{
	struct nfc_state_message state;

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
}

/**
 * @brief Report the end of a write or a read: log of a write, the security event log of a
 * written or erased vCard, and health.
 *
 * @param operation Operation: NFC_MODULE_OPERATION_WRITE_VCARD or
 *                  NFC_MODULE_OPERATION_READ_VCARD.
 * @param length Length of the vCard written.
 * @param result Result of the last attempt.
 */
static void nfc_module_report_operation(enum nfc_module_operation operation, size_t length,
					int result)
{
	if (operation == NFC_MODULE_OPERATION_WRITE_VCARD) {
		if (result == 0) {
			LOG_INF("vCard written (%zu bytes)", length);
			security_log_record(SECURITY_LOG_EVENT_VCARD_CHANGED,
					    (length == 0U) ? SECURITY_LOG_CHANGE_ERASED
							   : SECURITY_LOG_CHANGE_WRITTEN,
					    0U, 0U);
		} else {
			LOG_WRN("vCard not written (%d)", result);
		}
	}

	nfc_module_record_result(result);
}

/**
 * @brief Run one attempt of an operation on the powered tag.
 *
 * Changes neither the state nor the log, so that an attempt refused by a busy RF interface can be
 * repeated: every operation gives the same tag when it runs again. A write first applies the tag
 * configuration if it is not applied, since the start-up check may have failed, and unlocks the
 * blocks of the capability container if an RF reader has locked them.
 *
 * @param operation Operation.
 * @param[in,out] length Length of the vCard in nfc_module_vcard: to write, or read.
 * @param[out] configuration_result Result of nfc_tag_configure() if the attempt checked the tag
 *                                  configuration, unchanged otherwise.
 *
 * @retval -EBUSY The RF interface kept the tag busy: the attempt may be repeated.
 * @return Otherwise the result of the operation.
 */
static int nfc_module_attempt(enum nfc_module_operation operation, size_t *length,
			      int *configuration_result)
{
	int result;

	switch (operation) {
	case NFC_MODULE_OPERATION_CONFIGURE_TAG:
		result = nfc_tag_configure();
		*configuration_result = result;
		break;
	case NFC_MODULE_OPERATION_WRITE_VCARD:
		result = 0;
		if (!nfc_module_state.configured) {
			result = nfc_tag_configure();
			*configuration_result = result;
		}
		/* A tag left without its configuration takes the vCard all the same. */
		if (result != -EBUSY) {
			result = nfc_tag_unlock_capability_container();
		}
		if (result == 0) {
			result = nfc_tag_write_vcard(nfc_module_vcard, *length);
		}
		break;
	case NFC_MODULE_OPERATION_READ_VCARD:
		result = nfc_tag_read_vcard(nfc_module_vcard, length);
		break;
	default:
		result = -EINVAL;
		break;
	}

	return result;
}

/**
 * @brief Run an operation on the tag, which stays powered until the operation ends.
 *
 * While the RF interface keeps the tag busy, the operation runs again every
 * NFC_MODULE_RF_BUSY_RETRY_INTERVAL_MS, and no new attempt starts once
 * CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS have passed since the start. The state and the log
 * report the last attempt only.
 *
 * @param operation Operation.
 * @param[in,out] length Length of the vCard in nfc_module_vcard: to write, or read.
 *
 * @retval -ESHUTDOWN A write or a configuration while the service is quiesced.
 * @retval -EBUSY     The RF interface kept the tag busy during the whole retry time.
 * @return Otherwise the result of the operation.
 */
static int nfc_module_run_operation(enum nfc_module_operation operation, size_t *length)
{
	const k_timepoint_t retry_end =
		sys_timepoint_calc(K_MSEC(CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS));
	int configuration_result = NFC_MODULE_CONFIGURATION_NOT_CHECKED;
	int result;

	if (nfc_module_state.quiesced && (operation != NFC_MODULE_OPERATION_READ_VCARD)) {
		return -ESHUTDOWN;
	}

	result = nfc_tag_power_on();
	if (result < 0) {
		nfc_module_record_result(result);
		return result;
	}

	result = nfc_module_attempt(operation, length, &configuration_result);
	while ((result == -EBUSY) && !sys_timepoint_expired(retry_end)) {
		LOG_DBG("RF interface busy: new attempt in %d ms",
			NFC_MODULE_RF_BUSY_RETRY_INTERVAL_MS);
		k_sleep(K_MSEC(NFC_MODULE_RF_BUSY_RETRY_INTERVAL_MS));
		result = nfc_module_attempt(operation, length, &configuration_result);
	}

	nfc_tag_power_off();

	if (configuration_result != NFC_MODULE_CONFIGURATION_NOT_CHECKED) {
		nfc_module_report_configuration(configuration_result);
	}
	if (operation != NFC_MODULE_OPERATION_CONFIGURE_TAG) {
		nfc_module_report_operation(operation, *length, result);
	}

	return result;
}

/**
 * @brief Run the request of the slot. Handler of the request slot.
 *
 * No request writes a vCard while the user data are being erased: it would stay after the erase.
 *
 * @param request Request slot.
 *
 * @retval -ESHUTDOWN A write during the erase of the user data.
 * @return Otherwise the result of the operation.
 */
static int nfc_module_handle_request(struct module_runtime_request *request)
{
	struct nfc_module_request *nfc_request =
		CONTAINER_OF(request, struct nfc_module_request, request);

	if ((nfc_module_erase_step != USER_DATA_ERASE_STEP_NONE) &&
	    (nfc_request->operation == NFC_MODULE_OPERATION_WRITE_VCARD)) {
		return -ESHUTDOWN;
	}

	return nfc_module_run_operation(nfc_request->operation, &nfc_request->length);
}

/**
 * @brief Queue the request of the held slot and wait for its end.
 *
 * The caller holds the slot and has filled the data of the request.
 *
 * @param operation Operation of the request.
 * @param end End of the time the caller waits.
 *
 * @retval true  The request ended: its result is in nfc_module_request.request.result, and the
 *               caller still holds the slot and releases it.
 * @retval false The caller gave up: the request runs later and releases the slot.
 */
static bool nfc_module_run_request(enum nfc_module_operation operation, k_timepoint_t end)
{
	nfc_module_request.operation = operation;

	return module_runtime_request_run(&nfc_module_request.request, end,
					  MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT) == 0;
}

/**
 * @brief Check the tag configuration and write what differs.
 *
 * Writes nothing when the tag is already configured. The state channel reports the result.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0          The tag is configured.
 * @retval -ENOENT    The provisioning data holds no ST25DV password: the tag is left as it is.
 * @retval -EACCES    The tag refused the password: the tag is left as it is.
 * @retval -ESHUTDOWN The service is quiesced for a reboot or System OFF.
 * @retval -ENODEV    See the common errors.
 * @retval -EAGAIN    See the common errors.
 * @retval -EBUSY     See the common errors. The configuration may be partly written.
 * @retval <0         Other error from the ST25DV driver.
 */
int nfc_configure_tag(k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	result = module_runtime_request_take(&nfc_module_request.request, end);
	if (result != 0) {
		return result;
	}

	if (!nfc_module_run_request(NFC_MODULE_OPERATION_CONFIGURE_TAG, end)) {
		return -EAGAIN;
	}

	result = nfc_module_request.request.result;
	module_runtime_request_release(&nfc_module_request.request);

	return result;
}

/**
 * @brief Write the vCard to the tag.
 *
 * The service copies the vCard, so the caller may reuse its buffer as soon as the call returns.
 * The content is not checked: the caller supplies a vCard (text/vcard).
 *
 * The tag shows either the previous vCard or, while the new one is written, an empty NDEF
 * message: RF readers never see a partial vCard. If the write fails, the tag may hold the empty
 * message. Before the write, the service applies the tag configuration if it is not applied, and
 * unlocks the blocks of the capability container if an RF reader has locked them.
 *
 * @param vcard vCard. May be NULL if length is 0.
 * @param length Length of the vCard, 0 to NFC_VCARD_SIZE_MAX. 0 erases the vCard: the tag holds
 *               an empty NDEF message.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0          The tag holds the vCard and it reads back.
 * @retval -EINVAL    vcard is NULL with a length other than 0.
 * @retval -EMSGSIZE  The vCard is longer than NFC_VCARD_SIZE_MAX.
 * @retval -EACCES    The tag refused the write, for example blocks locked by an RF reader that
 *                    the service cannot unlock without the ST25DV password.
 * @retval -EIO       The tag content does not read back as written.
 * @retval -ESHUTDOWN The service is quiesced for a reboot or System OFF, or the user data are being
 *                    erased.
 * @retval -ENODEV    See the common errors.
 * @retval -EAGAIN    See the common errors.
 * @retval -EBUSY     See the common errors.
 * @retval <0         Other error from the ST25DV driver.
 */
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

	result = module_runtime_request_take(&nfc_module_request.request, end);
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

	result = nfc_module_request.request.result;
	module_runtime_request_release(&nfc_module_request.request);

	return result;
}

/**
 * @brief Read the vCard of the tag.
 *
 * @param[out] buffer vCard.
 * @param size Size of the buffer. NFC_VCARD_SIZE_MAX holds every vCard.
 * @param[out] length Length of the vCard, also on -ENOBUFS. 0 if the tag holds an empty NDEF
 *                    message.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0        Success.
 * @retval -ENOBUFS The buffer is smaller than the vCard. Nothing is copied.
 * @retval -ENODATA The tag holds no NDEF content, as a factory-new tag.
 * @retval -EBADMSG The tag holds content that the service did not write.
 * @retval -ENODEV  See the common errors.
 * @retval -EAGAIN  See the common errors.
 * @retval -EBUSY   See the common errors.
 * @retval <0       Other error from the ST25DV driver.
 */
int nfc_read_vcard(uint8_t *buffer, size_t size, size_t *length, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	result = module_runtime_request_take(&nfc_module_request.request, end);
	if (result != 0) {
		return result;
	}

	if (!nfc_module_run_request(NFC_MODULE_OPERATION_READ_VCARD, end)) {
		return -EAGAIN;
	}

	result = nfc_module_request.request.result;
	if (result == 0) {
		*length = nfc_module_request.length;
		if (*length > size) {
			result = -ENOBUFS;
		} else {
			(void)memcpy(buffer, nfc_module_vcard, *length);
		}
	}
	module_runtime_request_release(&nfc_module_request.request);

	return result;
}

/**
 * @brief Erase the vCard in the erase of the user data, and report the result. Handler of the erase
 * work item.
 *
 * While an RF reader keeps the tag busy the work item runs again, so that each run stays within the
 * job time limit.
 *
 * @param work Erase work item.
 */
static void nfc_module_erase_vcard(struct module_runtime_work *work)
{
	struct nfc_state_message state;
	size_t length = 0U;
	int result;

	/* The application went on without the result. */
	if (nfc_module_erase_step != USER_DATA_ERASE_STEP_SERVICES) {
		return;
	}

	result = nfc_module_run_operation(NFC_MODULE_OPERATION_WRITE_VCARD, &length);
	nfc_module_erase_runs++;
	if ((result == -EBUSY) && (nfc_module_erase_runs < NFC_MODULE_ERASE_RUNS_MAX)) {
		(void)module_runtime_work_submit(work);
		return;
	}

	/* The copy of the last request. */
	(void)memset(nfc_module_vcard, 0, sizeof(nfc_module_vcard));

	state = nfc_module_state;
	state.erase_result =
		(result == 0) ? USER_DATA_ERASE_RESULT_DONE : USER_DATA_ERASE_RESULT_FAILED;
	nfc_module_set_state(&state);
}

/**
 * @brief React to a step of the erase of the user data: erase the vCard in the services step.
 *
 * @param step Step, USER_DATA_ERASE_STEP_NONE outside the Erase state.
 * @param[in,out] state State to publish: no result before the end of the services step, or outside
 *                      it.
 */
static void nfc_module_on_erase_step(enum user_data_erase_step step,
				     struct nfc_state_message *state)
{
	if (step == nfc_module_erase_step) {
		return;
	}

	nfc_module_erase_step = step;
	state->erase_result = USER_DATA_ERASE_RESULT_NONE;
	if (step == USER_DATA_ERASE_STEP_SERVICES) {
		nfc_module_erase_runs = 0U;
		(void)module_runtime_work_submit(&nfc_module_erase_work);
	}
}

/**
 * @brief React to the application state: quiesce in the transient states, and take part in the
 * erase of the user data.
 *
 * The tag is quiesced between two work items: no I2C security session stays open, and in low
 * power down the GPO follows its static configuration, which signals the RF field: the GPO setting
 * of the tag configuration is also the factory value. On a tag without the configuration, an RF
 * reader may have changed it with the factory RF password. While quiesced, the service publishes
 * no RF field event.
 *
 * @param message Application state.
 */
static void nfc_module_on_application_state(const struct application_state_message *message)
{
	struct nfc_state_message state = nfc_module_state;

	nfc_module_on_erase_step((message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERASE)
					 ? (enum user_data_erase_step)message->user_data_erase_step
					 : USER_DATA_ERASE_STEP_NONE,
				 &state);

	switch (message->lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_REVERT:
	case APPLICATION_LIFECYCLE_STATE_REBOOT:
	case APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER:
	case APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF:
		if (!nfc_module_state.configured) {
			LOG_WRN("Tag not configured: the wake-up by an RF field relies on the "
				"factory GPO setting, which an RF reader may have changed");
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

/** Listener of the application state, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(nfc, nfc_listener, nfc_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, nfc_listener, NFC_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Callback of the GPO pulses of the tag: hand the pulse over to the module queue.
 *
 * Interrupt context.
 *
 * @param dev Unused: the ST25DV device.
 * @param user_data Unused.
 */
static void nfc_module_on_gpo(const struct device *dev, void *user_data)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(user_data);

	(void)module_runtime_work_submit(&nfc_module_event_work);
}

/**
 * @brief Publish the RF field event of a GPO pulse. Handler of the event work item.
 *
 * The configured tag pulses its GPO when the RF field appears. It also pulses when the field
 * disappears while one of the operations of the module powers it; that pulse counts as a field
 * event too, and the debounce merges it with the appearance most of the time. The pulse is not
 * published when it belongs to a burst, or while the service is quiesced. No I2C transfer: the
 * reader that has just appeared would find the tag busy.
 *
 * @param work Unused.
 */
static void nfc_module_publish_field_event(struct module_runtime_work *work)
{
	const struct nfc_event_message message = {.event = NFC_EVENT_RF_FIELD_DETECTED};
	int result;

	ARG_UNUSED(work);

	if (!nfc_event_debounce_accept(&nfc_module_debounce, k_uptime_get(),
				       CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS)) {
		LOG_DBG("RF field pulse within the quiet time");
		return;
	}

	if (nfc_module_state.quiesced) {
		LOG_DBG("RF field pulse while quiesced");
		return;
	}

	result = zbus_chan_pub(&nfc_event_channel, &message, NFC_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the RF field event (%d)", result);
		return;
	}

	LOG_INF("RF field detected");
}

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
 * of the tag configuration runs as the next work item of the module. Arms the GPO interrupt for
 * the RF field events, which stays armed until the next reset.
 *
 * @retval 0       Success. Without a GPO line in the devicetree, the module runs without RF
 *                 field events.
 * @retval -ENODEV The ST25DV device did not initialise.
 * @retval <0      Error from the ST25DV driver while arming the GPO interrupt, or from
 *                 module_runtime_work_submit().
 */
static int nfc_module_init(void)
{
	struct application_state_message application_state;
	int result;

	if (!nfc_tag_is_ready()) {
		LOG_ERR("ST25DV not ready");
		return -ENODEV;
	}

	module_runtime_request_init(&nfc_module_request.request, MODULE_RUNTIME_GET(nfc),
				    nfc_module_handle_request);
	module_runtime_work_init(&nfc_module_startup_work, MODULE_RUNTIME_GET(nfc),
				 nfc_module_check_at_startup);
	module_runtime_work_init(&nfc_module_event_work, MODULE_RUNTIME_GET(nfc),
				 nfc_module_publish_field_event);
	module_runtime_work_init(&nfc_module_erase_work, MODULE_RUNTIME_GET(nfc),
				 nfc_module_erase_vcard);

	/* Armed until the next reset. */
	result = nfc_tag_set_event_callback(nfc_module_on_gpo, NULL);
	if ((result < 0) && (result != -ENOTSUP)) {
		LOG_ERR("Cannot arm the GPO interrupt (%d)", result);
		return result;
	}
	if (result == -ENOTSUP) {
		LOG_WRN("No GPO line: no RF field events");
	}

	if (zbus_chan_read(&application_state_channel, &application_state,
			   NFC_MODULE_CHANNEL_TIMEOUT) == 0) {
		nfc_module_on_application_state(&application_state);
	}

	result = module_runtime_work_submit(&nfc_module_startup_work);

	return (result < 0) ? result : 0;
}
