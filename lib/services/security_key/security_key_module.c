/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service: module, CTAPHID transactions and user presence.
 *
 * See <tessera/security_key.h>.
 *
 * Everything runs on the module queue. The callbacks of the HID interface run in the context of
 * the USB device stack: they copy the output reports into a message queue and queue work items.
 *
 * - **Receiving.** The receiver of security_key_ctaphid.c reassembles the requests from the output
 *   reports. One request runs at a time, until its response is sent.
 * - **Sending.** One input report is in flight at a time, in a buffer of the module, since the
 *   HID class keeps a reference to it. Short messages (the response of INIT, errors, keepalives)
 *   wait in a small queue and go before the next report of a response, so that a host asking
 *   for a channel is answered during a long transaction. A report that is not sent in time drops
 *   the transaction (a suspended bus).
 * - **User presence.** A command that needs it is announced on security_key_state_channel; the
 *   application answers on application_event_channel. Meanwhile a KEEPALIVE message tells the
 *   host that the badge waits for the user. CANCEL of the host, INIT on the channel, or the end of
 *   the interface withdraw the request.
 * - **Power cycle.** The end of a configuration of the interface is a power cycle for ClientPIN:
 *   a new key agreement key, and no token. A new configuration opens the window of
 *   authenticatorReset.
 * - **Erase of the user data** (<tessera/user_data_erase.h>). The service erases the credentials,
 *   the PIN and the settings in the services step. During the whole erase it refuses the CTAP
 *   commands, which could write a credential or a PIN after it, and a command that waited for the
 *   user presence ends as cancelled.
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
#include <tessera/security_key.h>
#include <tessera/user_data_erase.h>

#include "security_key_client_pin.h"
#include "security_key_ctap.h"
#include "security_key_ctaphid.h"
#include "security_key_hid.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(security_key, CONFIG_TESSERA_SECURITY_KEY_LOG_LEVEL);

/** Start order of the security key module: a domain service, after the password keyboard. */
#define SECURITY_KEY_MODULE_ORDER 240

/** Notification priority of the module listener on each channel. */
#define SECURITY_KEY_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define SECURITY_KEY_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Short messages waiting to be sent: responses of INIT, errors and keepalives. */
#define SECURITY_KEY_MODULE_SHORT_MESSAGE_COUNT 4U

/** Longest short message: the response of INIT. */
#define SECURITY_KEY_MODULE_SHORT_MESSAGE_SIZE SECURITY_KEY_CTAPHID_INIT_RESPONSE_SIZE

/** Capabilities announced by INIT: CTAP 2 only, no CTAP1/U2F, no WINK. */
#define SECURITY_KEY_MODULE_CAPABILITIES                                                           \
	(SECURITY_KEY_CTAPHID_CAPABILITY_CBOR | SECURITY_KEY_CTAPHID_CAPABILITY_NO_MSG)

BUILD_ASSERT(SECURITY_KEY_MODULE_SHORT_MESSAGE_SIZE <=
		     SECURITY_KEY_CTAPHID_INITIALIZATION_DATA_SIZE,
	     "A short message is one report");

/** A message of one report, waiting to be sent. */
struct security_key_module_short_message {
	/** Channel. */
	uint32_t channel;
	/** Command. */
	uint8_t command;
	/** Length of the data. */
	uint8_t length;
	/** Data. */
	uint8_t data[SECURITY_KEY_MODULE_SHORT_MESSAGE_SIZE];
};

/** The response being sent, one report at a time. */
struct security_key_module_response {
	/** A response is being sent. */
	bool active;
	/** Channel. */
	uint32_t channel;
	/** Command: the command of the request. */
	uint8_t command;
	/** Data: the response buffer, or the request buffer for the echo of PING. */
	const uint8_t *data;
	/** Length of the data. */
	size_t length;
	/** Index of the next report. */
	size_t next_report;
};

static int security_key_module_init(void);

/** The security key module: not essential. */
MODULE_RUNTIME_DEFINE(security_key, SECURITY_KEY_MODULE_ORDER,
		      CONFIG_TESSERA_SECURITY_KEY_QUEUE_PRIORITY,
		      CONFIG_TESSERA_SECURITY_KEY_QUEUE_STACK_SIZE, false, security_key_module_init,
		      CONFIG_TESSERA_SECURITY_KEY_JOB_TIME_LIMIT_MS);

/**
 * Output reports received from the host, waiting for the module queue. Initialised by the init of
 * the module, before the interface is registered: K_MSGQ_DEFINE() would define a reserved
 * identifier in this file (rule 21.2).
 */
static struct k_msgq security_key_module_received_reports;

/** Buffer of security_key_module_received_reports. */
static uint8_t
	security_key_module_received_buffer[CONFIG_TESSERA_SECURITY_KEY_RECEIVE_QUEUE_LENGTH *
					    SECURITY_KEY_CTAPHID_REPORT_SIZE]
	__aligned(sizeof(uint32_t));

/** The request being reassembled or run. */
static uint8_t security_key_module_request[CONFIG_TESSERA_SECURITY_KEY_MESSAGE_SIZE_MAX];

/** The response of the CBOR command being sent. */
static uint8_t security_key_module_response_buffer[CONFIG_TESSERA_SECURITY_KEY_MESSAGE_SIZE_MAX];

/** Reassembly of the requests. */
static struct security_key_ctaphid_receiver security_key_module_receiver;

/** The CTAP command that waits for the user presence. */
static struct security_key_ctap_context security_key_module_ctap;

/** The report in flight, aligned as the HID class requires. */
static uint8_t security_key_module_report[SECURITY_KEY_CTAPHID_REPORT_SIZE]
	__aligned(sizeof(void *));

/** Short messages waiting, in order from security_key_module_short_head. */
static struct security_key_module_short_message
	security_key_module_short_messages[SECURITY_KEY_MODULE_SHORT_MESSAGE_COUNT];

/** Index of the oldest short message waiting. */
static size_t security_key_module_short_head;

/** Number of short messages waiting. */
static size_t security_key_module_short_count;

/** The response being sent. */
static struct security_key_module_response security_key_module_response;

/** A report is in flight: given to the interface, report_done not called yet. */
static atomic_t security_key_module_report_in_flight;

/** Last readiness of the interface given by its callback. */
static atomic_t security_key_module_ready_flag;

/**
 * The interface stopped being ready since the last readiness work: set by the callback, so that a
 * quick reconfiguration still drops the transactions of the previous configuration.
 */
static atomic_t security_key_module_stopped_flag;

/** Output reports lost because the queue was full. */
static atomic_t security_key_module_lost_reports;

/** The interface is configured. Changed on the module queue only. */
static bool security_key_module_interface_ready;

/** A command waits for the user presence. Changed on the module queue only. */
static bool security_key_module_waiting;

/** Channel of the command that waits for the user presence. */
static uint32_t security_key_module_waiting_channel;

/** Last channel allocated by INIT. */
static uint32_t security_key_module_last_channel;

/** State published on security_key_state_channel. Changed on the module queue only. */
static struct security_key_state_message security_key_module_state = {
	.healthy = true,
	.confirmation_request = APPLICATION_CONFIRMATION_REQUEST_NONE,
	.erase_result = USER_DATA_ERASE_RESULT_NONE,
};

/**
 * Step of the erase of the user data, USER_DATA_ERASE_STEP_NONE outside the Erase state. Changed
 * on the module queue only.
 */
static enum user_data_erase_step security_key_module_erase_step = USER_DATA_ERASE_STEP_NONE;

/** Handles the received reports. */
static struct module_runtime_work security_key_module_receive_work;

/** Applies a change of readiness of the interface. */
static struct module_runtime_work security_key_module_ready_work;

/** Sends the next report after one was sent. */
static struct module_runtime_work security_key_module_report_done_work;

/** Erases the credentials, the PIN and the settings in the erase of the user data. */
static struct module_runtime_work security_key_module_erase_work;

/** Drops a request whose continuation packets stopped coming. */
static struct module_runtime_delayable_work security_key_module_packet_timeout_work;

/** Sends a keepalive while a command waits for the user presence. */
static struct module_runtime_delayable_work security_key_module_keepalive_work;

/** Drops the transaction when a report is not sent in time. */
static struct module_runtime_delayable_work security_key_module_report_timeout_work;

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 */
static void security_key_module_set_state(const struct security_key_state_message *state)
{
	int result;

	if ((state->healthy == security_key_module_state.healthy) &&
	    (state->confirmation_request == security_key_module_state.confirmation_request) &&
	    (state->erase_result == security_key_module_state.erase_result)) {
		return;
	}

	security_key_module_state = *state;

	result = zbus_chan_pub(&security_key_state_channel, &security_key_module_state,
			       SECURITY_KEY_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the state (%d)", result);
	}
}

/**
 * @brief Announce the request that waits for the user, if it changed.
 *
 * @param request Request, APPLICATION_CONFIRMATION_REQUEST_NONE to withdraw it.
 */
static void security_key_module_announce(enum application_confirmation_request request)
{
	struct security_key_state_message state = security_key_module_state;

	state.confirmation_request = request;
	security_key_module_set_state(&state);
}

/**
 * @brief Apply the health of the secure element that the last step of a command saw.
 */
static void security_key_module_apply_health(void)
{
	struct security_key_state_message state = security_key_module_state;

	switch (security_key_module_ctap.health) {
	case SECURITY_KEY_CTAP_HEALTH_HEALTHY:
		state.healthy = true;
		break;
	case SECURITY_KEY_CTAP_HEALTH_FAULTY:
		LOG_WRN("Credential operation failed");
		state.healthy = false;
		break;
	case SECURITY_KEY_CTAP_HEALTH_UNCHANGED:
	default:
		return;
	}

	security_key_module_set_state(&state);
}

/**
 * @brief Send the next report if none is in flight: a short message first, then the next report
 * of the response.
 *
 * The request ends when the last report of its response is handed to the interface: the receiver
 * then accepts the next one.
 */
static void security_key_module_send_next(void)
{
	struct security_key_module_response *const response = &security_key_module_response;
	int result;

	if (!security_key_module_interface_ready ||
	    (atomic_get(&security_key_module_report_in_flight) != 0)) {
		return;
	}

	if (security_key_module_short_count != 0U) {
		const struct security_key_module_short_message *const message =
			&security_key_module_short_messages[security_key_module_short_head];

		(void)security_key_ctaphid_write_report(message->channel, message->command,
							message->data, message->length, 0U,
							security_key_module_report);
		security_key_module_short_head = (security_key_module_short_head + 1U) %
						 SECURITY_KEY_MODULE_SHORT_MESSAGE_COUNT;
		security_key_module_short_count--;
	} else if (response->active) {
		(void)security_key_ctaphid_write_report(
			response->channel, response->command, response->data, response->length,
			response->next_report, security_key_module_report);
		response->next_report++;
		if (response->next_report == security_key_ctaphid_report_count(response->length)) {
			response->active = false;
			security_key_ctaphid_receiver_finish(&security_key_module_receiver);
		}
	} else {
		return;
	}

	atomic_set(&security_key_module_report_in_flight, 1);
	result = security_key_hid_send(security_key_module_report);
	if (result != 0) {
		atomic_set(&security_key_module_report_in_flight, 0);
		LOG_WRN("Report not sent (%d)", result);
		return;
	}

	(void)module_runtime_delayable_work_reschedule(
		&security_key_module_report_timeout_work,
		K_MSEC(CONFIG_TESSERA_SECURITY_KEY_REPORT_TIMEOUT_MS));
}

/**
 * @brief Queue a message of one report.
 *
 * @param channel Channel.
 * @param command Command.
 * @param data Data. May be NULL if length is 0.
 * @param length Length, at most SECURITY_KEY_MODULE_SHORT_MESSAGE_SIZE.
 */
static void security_key_module_queue_short(uint32_t channel, uint8_t command, const uint8_t *data,
					    uint8_t length)
{
	struct security_key_module_short_message *message;

	if (security_key_module_short_count == SECURITY_KEY_MODULE_SHORT_MESSAGE_COUNT) {
		LOG_WRN("Message 0x%02x to channel 0x%08x dropped", command, channel);
		return;
	}

	message = &security_key_module_short_messages[(security_key_module_short_head +
						       security_key_module_short_count) %
						      SECURITY_KEY_MODULE_SHORT_MESSAGE_COUNT];
	message->channel = channel;
	message->command = command;
	message->length = length;
	if (length != 0U) {
		(void)memcpy(message->data, data, length);
	}
	security_key_module_short_count++;

	security_key_module_send_next();
}

/**
 * @brief Queue an error of CTAPHID.
 *
 * @param channel Channel.
 * @param error Error.
 */
static void security_key_module_queue_error(uint32_t channel, enum security_key_ctaphid_error error)
{
	const uint8_t code = (uint8_t)error;

	LOG_DBG("Error 0x%02x on channel 0x%08x", code, channel);
	security_key_module_queue_short(channel, SECURITY_KEY_CTAPHID_COMMAND_ERROR, &code, 1U);
}

/**
 * @brief Start sending the response of the running request.
 *
 * @param channel Channel.
 * @param command Command.
 * @param data Data, valid until the response is sent.
 * @param length Length.
 */
static void security_key_module_respond(uint32_t channel, uint8_t command, const uint8_t *data,
					size_t length)
{
	security_key_module_response.active = true;
	security_key_module_response.channel = channel;
	security_key_module_response.command = command;
	security_key_module_response.data = data;
	security_key_module_response.length = length;
	security_key_module_response.next_report = 0U;

	security_key_module_send_next();
}

/**
 * @brief Stop waiting for the user presence, without an answer to the host.
 */
static void security_key_module_withdraw(void)
{
	if (!security_key_module_waiting) {
		return;
	}

	security_key_module_waiting = false;
	(void)module_runtime_delayable_work_cancel(&security_key_module_keepalive_work);
	security_key_module_announce(APPLICATION_CONFIRMATION_REQUEST_NONE);
	LOG_INF("User presence withdrawn");
}

/**
 * @brief Answer the command that waited for the user presence.
 *
 * @param presence Outcome of the user presence.
 */
static void security_key_module_finish_presence(enum security_key_ctap_presence presence)
{
	size_t length = 0U;

	security_key_module_waiting = false;
	(void)module_runtime_delayable_work_cancel(&security_key_module_keepalive_work);
	security_key_module_announce(APPLICATION_CONFIRMATION_REQUEST_NONE);

	security_key_ctap_continue(&security_key_module_ctap, presence,
				   security_key_module_response_buffer,
				   sizeof(security_key_module_response_buffer), &length);
	security_key_module_apply_health();
	security_key_module_respond(security_key_module_waiting_channel,
				    SECURITY_KEY_CTAPHID_COMMAND_CBOR,
				    security_key_module_response_buffer, length);
}

/**
 * @brief Ask the application for the user presence of the running command.
 *
 * A confirmation of another requester already pending answers the command as busy at once.
 *
 * @param channel Channel of the command.
 */
static void security_key_module_ask_presence(uint32_t channel)
{
	struct application_state_message application_state = {
		.confirmation_requester = APPLICATION_CONFIRMATION_REQUESTER_NONE,
	};

	security_key_module_waiting_channel = channel;

	(void)zbus_chan_read(&application_state_channel, &application_state,
			     SECURITY_KEY_MODULE_CHANNEL_TIMEOUT);
	if (application_state.confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_NONE) {
		LOG_INF("User presence busy: another confirmation is pending");
		security_key_module_finish_presence(SECURITY_KEY_CTAP_PRESENCE_BUSY);
		return;
	}

	security_key_module_waiting = true;
	security_key_module_announce(APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE);
	(void)module_runtime_delayable_work_reschedule(&security_key_module_keepalive_work,
						       K_NO_WAIT);
	LOG_INF("User presence asked");
}

/**
 * @brief Run a complete request.
 *
 * A CTAP command during the erase of the user data is answered as not allowed: it could write a
 * credential or a PIN that would stay after the erase.
 *
 * @param result Result of the receiver: channel, command and length of the request.
 */
static void security_key_module_run_request(const struct security_key_ctaphid_result *result)
{
	enum security_key_ctap_step step;
	size_t length = 0U;

	switch (result->command) {
	case SECURITY_KEY_CTAPHID_COMMAND_PING:
		/* The echo is sent from the request buffer, kept until the response is sent. */
		security_key_module_respond(result->channel, result->command,
					    security_key_module_request, result->length);
		return;
	case SECURITY_KEY_CTAPHID_COMMAND_CBOR:
		if (security_key_module_erase_step != USER_DATA_ERASE_STEP_NONE) {
			security_key_module_response_buffer[0] =
				(uint8_t)SECURITY_KEY_CTAP_STATUS_NOT_ALLOWED;
			security_key_module_respond(result->channel, result->command,
						    security_key_module_response_buffer, 1U);
			return;
		}
		step = security_key_ctap_start(
			&security_key_module_ctap, security_key_module_request, result->length,
			security_key_module_response_buffer,
			sizeof(security_key_module_response_buffer), &length);
		security_key_module_apply_health();
		if (step == SECURITY_KEY_CTAP_STEP_USER_PRESENCE) {
			security_key_module_ask_presence(result->channel);
			return;
		}
		security_key_module_respond(result->channel, result->command,
					    security_key_module_response_buffer, length);
		return;
	default:
		/* MSG (CTAP1/U2F), LOCK, WINK and unknown commands. */
		security_key_module_queue_error(result->channel,
						SECURITY_KEY_CTAPHID_ERROR_INVALID_COMMAND);
		security_key_ctaphid_receiver_finish(&security_key_module_receiver);
		return;
	}
}

/**
 * @brief Answer INIT: allocate a channel on the broadcast channel, or resynchronise a channel.
 *
 * @param result Result of the receiver.
 */
static void security_key_module_init_channel(const struct security_key_ctaphid_result *result)
{
	static const uint8_t version[3] = {0U, 0U, 0U};
	uint8_t response[SECURITY_KEY_CTAPHID_INIT_RESPONSE_SIZE];
	uint32_t channel = result->channel;

	if (result->aborts_request) {
		/* The request of the channel ends without a response. */
		security_key_module_withdraw();
		security_key_module_response.active = false;
	}

	if (channel == SECURITY_KEY_CTAPHID_BROADCAST_CHANNEL) {
		security_key_module_last_channel =
			security_key_ctaphid_next_channel(security_key_module_last_channel);
		channel = security_key_module_last_channel;
		LOG_DBG("Channel 0x%08x allocated", channel);
	}

	security_key_ctaphid_write_init_response(result->nonce, channel, version,
						 SECURITY_KEY_MODULE_CAPABILITIES, response);
	security_key_module_queue_short(result->channel, SECURITY_KEY_CTAPHID_COMMAND_INIT,
					response, (uint8_t)sizeof(response));
}

/**
 * @brief Apply the result of the receiver.
 *
 * @param result Result.
 */
static void security_key_module_handle(const struct security_key_ctaphid_result *result)
{
	switch (result->action) {
	case SECURITY_KEY_CTAPHID_ACTION_REQUEST:
		security_key_module_run_request(result);
		break;
	case SECURITY_KEY_CTAPHID_ACTION_INIT:
		security_key_module_init_channel(result);
		break;
	case SECURITY_KEY_CTAPHID_ACTION_CANCEL:
		if (security_key_module_waiting &&
		    (result->channel == security_key_module_waiting_channel)) {
			LOG_INF("User presence cancelled by the host");
			security_key_module_finish_presence(
				SECURITY_KEY_CTAP_PRESENCE_HOST_CANCELLED);
		}
		break;
	case SECURITY_KEY_CTAPHID_ACTION_ERROR:
		security_key_module_queue_error(result->channel, result->error);
		break;
	case SECURITY_KEY_CTAPHID_ACTION_NONE:
	default:
		break;
	}
}

/**
 * @brief Schedule the check of the timeout of the request being reassembled, or cancel it.
 */
static void security_key_module_schedule_packet_timeout(void)
{
	int64_t deadline_ms = 0;

	if (!security_key_ctaphid_receiver_assembling(&security_key_module_receiver,
						      &deadline_ms)) {
		(void)module_runtime_delayable_work_cancel(
			&security_key_module_packet_timeout_work);
		return;
	}

	(void)module_runtime_delayable_work_reschedule(
		&security_key_module_packet_timeout_work,
		K_MSEC(MAX(deadline_ms - k_uptime_get(), 0)));
}

/**
 * @brief Handle the received reports. Handler of the receive work item.
 *
 * @param work Unused.
 */
static void security_key_module_on_received(struct module_runtime_work *work)
{
	uint8_t report[SECURITY_KEY_CTAPHID_REPORT_SIZE];
	const atomic_val_t lost = atomic_set(&security_key_module_lost_reports, 0);

	ARG_UNUSED(work);

	if (lost != 0) {
		LOG_WRN("%ld reports lost", (long)lost);
	}

	while (k_msgq_get(&security_key_module_received_reports, report, K_NO_WAIT) == 0) {
		const struct security_key_ctaphid_result result = security_key_ctaphid_receive(
			&security_key_module_receiver, report, k_uptime_get());

		security_key_module_handle(&result);
	}

	security_key_module_schedule_packet_timeout();
}

/**
 * @brief Drop a request whose continuation packets stopped coming. Handler of its work item.
 *
 * @param work Unused.
 */
static void security_key_module_on_packet_timeout(struct module_runtime_delayable_work *work)
{
	const struct security_key_ctaphid_result result =
		security_key_ctaphid_check_timeout(&security_key_module_receiver, k_uptime_get());

	ARG_UNUSED(work);

	security_key_module_handle(&result);
	security_key_module_schedule_packet_timeout();
}

/**
 * @brief Send a keepalive while a command waits for the user presence. Handler of its work item.
 *
 * A keepalive is not queued while another short message waits: the host only needs to hear from
 * the badge at the interval.
 *
 * @param work Unused.
 */
static void security_key_module_on_keepalive(struct module_runtime_delayable_work *work)
{
	const uint8_t status = (uint8_t)SECURITY_KEY_CTAPHID_KEEPALIVE_USER_PRESENCE_NEEDED;

	ARG_UNUSED(work);

	if (!security_key_module_waiting) {
		return;
	}

	if (security_key_module_short_count == 0U) {
		security_key_module_queue_short(security_key_module_waiting_channel,
						SECURITY_KEY_CTAPHID_COMMAND_KEEPALIVE, &status,
						1U);
	}

	(void)module_runtime_delayable_work_reschedule(
		&security_key_module_keepalive_work,
		K_MSEC(CONFIG_TESSERA_SECURITY_KEY_KEEPALIVE_INTERVAL_MS));
}

/**
 * @brief Drop every transaction: the interface stopped, or stopped sending.
 */
static void security_key_module_drop_all(void)
{
	security_key_module_withdraw();
	security_key_ctaphid_receiver_reset(&security_key_module_receiver);
	(void)module_runtime_delayable_work_cancel(&security_key_module_packet_timeout_work);
	security_key_module_response.active = false;
	security_key_module_short_count = 0U;
	security_key_module_short_head = 0U;
}

/**
 * @brief A report was not sent in time. Handler of its work item.
 *
 * @param work Unused.
 */
static void security_key_module_on_report_timeout(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);

	LOG_WRN("Report not sent within %d ms: transaction dropped",
		CONFIG_TESSERA_SECURITY_KEY_REPORT_TIMEOUT_MS);
	security_key_module_drop_all();
}

/**
 * @brief Send the next report after one was sent. Handler of its work item.
 *
 * @param work Unused.
 */
static void security_key_module_on_report_done(struct module_runtime_work *work)
{
	ARG_UNUSED(work);

	if (atomic_get(&security_key_module_report_in_flight) != 0) {
		return;
	}

	(void)module_runtime_delayable_work_cancel(&security_key_module_report_timeout_work);
	security_key_module_send_next();
}

/**
 * @brief Apply a change of readiness of the interface. Handler of its work item.
 *
 * @param work Unused.
 */
static void security_key_module_on_ready(struct module_runtime_work *work)
{
	const bool stopped = atomic_clear(&security_key_module_stopped_flag) != 0;
	const bool ready = atomic_get(&security_key_module_ready_flag) != 0;

	ARG_UNUSED(work);

	if (stopped && security_key_module_interface_ready) {
		security_key_module_interface_ready = false;
		LOG_INF("FIDO interface not ready");
		k_msgq_purge(&security_key_module_received_reports);
		security_key_module_drop_all();
		/* For the PIN, the end of a configuration is a power cycle. */
		security_key_client_pin_power_cycle();
	}

	if (ready && !security_key_module_interface_ready) {
		security_key_module_interface_ready = true;
		security_key_ctap_configured(&security_key_module_ctap);
		LOG_INF("FIDO interface ready");
		security_key_module_send_next();
	}
}

/**
 * @brief Interface callback: the interface became ready, or stopped being ready.
 *
 * @param ready The host configured the interface.
 */
static void security_key_module_on_hid_ready(bool ready)
{
	if (!ready) {
		atomic_set(&security_key_module_stopped_flag, 1);
	}
	atomic_set(&security_key_module_ready_flag, ready ? 1 : 0);
	(void)module_runtime_work_submit(&security_key_module_ready_work);
}

/**
 * @brief Interface callback: the host sent an output report.
 *
 * Copies the report, padded with zeros to a whole packet, for the module queue.
 *
 * @param report Report, valid during the call only.
 * @param length Length of the report.
 */
static void security_key_module_on_hid_report(const uint8_t *report, uint16_t length)
{
	uint8_t copy[SECURITY_KEY_CTAPHID_REPORT_SIZE] = {0};

	(void)memcpy(copy, report, MIN((size_t)length, sizeof(copy)));
	if (k_msgq_put(&security_key_module_received_reports, copy, K_NO_WAIT) != 0) {
		(void)atomic_inc(&security_key_module_lost_reports);
	}
	(void)module_runtime_work_submit(&security_key_module_receive_work);
}

/**
 * @brief Interface callback: a report was sent, or its transfer was cancelled.
 */
static void security_key_module_on_hid_report_done(void)
{
	atomic_set(&security_key_module_report_in_flight, 0);
	(void)module_runtime_work_submit(&security_key_module_report_done_work);
}

/** Callbacks given to the interface. */
static const struct security_key_hid_callbacks security_key_module_hid_callbacks = {
	.ready = security_key_module_on_hid_ready,
	.report_received = security_key_module_on_hid_report,
	.report_done = security_key_module_on_hid_report_done,
};

/**
 * @brief Handle an event of the application: the outcome of the user presence.
 *
 * @param message Event of application_event_channel.
 */
static void
security_key_module_on_application_event(const struct application_event_message *message)
{
	enum security_key_ctap_presence presence;

	if (!security_key_module_waiting ||
	    (message->confirmation_requester != APPLICATION_CONFIRMATION_REQUESTER_SECURITY_KEY) ||
	    (message->confirmation_request != APPLICATION_CONFIRMATION_REQUEST_USER_PRESENCE)) {
		return;
	}

	switch (message->type) {
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CONFIRMED:
		presence = SECURITY_KEY_CTAP_PRESENCE_CONFIRMED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_REJECTED:
		presence = SECURITY_KEY_CTAP_PRESENCE_REJECTED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_TIMED_OUT:
		presence = SECURITY_KEY_CTAP_PRESENCE_TIMED_OUT;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_CANCELLED:
		presence = SECURITY_KEY_CTAP_PRESENCE_CANCELLED;
		break;
	case APPLICATION_EVENT_TYPE_CONFIRMATION_BUSY:
		presence = SECURITY_KEY_CTAP_PRESENCE_BUSY;
		break;
	default:
		return;
	}

	LOG_INF("User presence outcome %d", (int)presence);
	security_key_module_finish_presence(presence);
}

/**
 * @brief Erase the credentials, the PIN and the settings in the erase of the user data, and report
 * the result. Handler of the erase work item.
 *
 * The buffers of the messages are cleared too, unless a message is being received or answered.
 *
 * @param work Unused.
 */
static void security_key_module_erase_user_data(struct module_runtime_work *work)
{
	struct security_key_state_message state;
	int result;

	ARG_UNUSED(work);

	/* The application went on without the result. */
	if (security_key_module_erase_step != USER_DATA_ERASE_STEP_SERVICES) {
		return;
	}

	result = security_key_ctap_erase(&security_key_module_ctap);
	security_key_module_apply_health();
	if (!security_key_module_receiver.assembling && !security_key_module_receiver.busy) {
		(void)memset(security_key_module_request, 0, sizeof(security_key_module_request));
		(void)memset(security_key_module_response_buffer, 0,
			     sizeof(security_key_module_response_buffer));
	}

	state = security_key_module_state;
	state.erase_result =
		(result == 0) ? USER_DATA_ERASE_RESULT_DONE : USER_DATA_ERASE_RESULT_FAILED;
	security_key_module_set_state(&state);
}

/**
 * @brief React to the application state in the erase of the user data: end the command that waits
 * for the user, erase in the services step, and forget the result after it.
 *
 * @param message Application state.
 */
static void
security_key_module_on_application_state(const struct application_state_message *message)
{
	const enum user_data_erase_step step =
		(message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERASE)
			? (enum user_data_erase_step)message->user_data_erase_step
			: USER_DATA_ERASE_STEP_NONE;
	struct security_key_state_message state;

	if (step == security_key_module_erase_step) {
		return;
	}

	security_key_module_erase_step = step;
	if ((step != USER_DATA_ERASE_STEP_NONE) && security_key_module_waiting) {
		security_key_module_finish_presence(SECURITY_KEY_CTAP_PRESENCE_CANCELLED);
	}

	state = security_key_module_state;
	state.erase_result = USER_DATA_ERASE_RESULT_NONE;
	security_key_module_set_state(&state);

	if (step == USER_DATA_ERASE_STEP_SERVICES) {
		(void)module_runtime_work_submit(&security_key_module_erase_work);
	}
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void security_key_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &application_event_channel) {
		security_key_module_on_application_event(message);
	} else if (channel == &application_state_channel) {
		security_key_module_on_application_state(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the application channels, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(security_key, security_key_listener, security_key_module_on_message);

ZBUS_CHAN_ADD_OBS(application_event_channel, security_key_listener,
		  SECURITY_KEY_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(application_state_channel, security_key_listener,
		  SECURITY_KEY_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Init of the security key module.
 *
 * Registers the FIDO HID interface, which the USB transport initialises later.
 *
 * @retval 0  Success.
 * @retval <0 Error from security_key_hid_register().
 */
static int security_key_module_init(void)
{
	struct application_state_message application_state;
	int result;

	module_runtime_work_init(&security_key_module_receive_work,
				 MODULE_RUNTIME_GET(security_key), security_key_module_on_received);
	module_runtime_work_init(&security_key_module_ready_work, MODULE_RUNTIME_GET(security_key),
				 security_key_module_on_ready);
	module_runtime_work_init(&security_key_module_report_done_work,
				 MODULE_RUNTIME_GET(security_key),
				 security_key_module_on_report_done);
	module_runtime_work_init(&security_key_module_erase_work, MODULE_RUNTIME_GET(security_key),
				 security_key_module_erase_user_data);
	module_runtime_delayable_work_init(&security_key_module_packet_timeout_work,
					   MODULE_RUNTIME_GET(security_key),
					   security_key_module_on_packet_timeout);
	module_runtime_delayable_work_init(&security_key_module_keepalive_work,
					   MODULE_RUNTIME_GET(security_key),
					   security_key_module_on_keepalive);
	module_runtime_delayable_work_init(&security_key_module_report_timeout_work,
					   MODULE_RUNTIME_GET(security_key),
					   security_key_module_on_report_timeout);

	k_msgq_init(&security_key_module_received_reports,
		    (char *)security_key_module_received_buffer, SECURITY_KEY_CTAPHID_REPORT_SIZE,
		    CONFIG_TESSERA_SECURITY_KEY_RECEIVE_QUEUE_LENGTH);
	security_key_ctaphid_receiver_init(
		&security_key_module_receiver, security_key_module_request,
		sizeof(security_key_module_request), CONFIG_TESSERA_SECURITY_KEY_PACKET_TIMEOUT_MS);
	security_key_ctap_init(&security_key_module_ctap,
			       CONFIG_TESSERA_SECURITY_KEY_MESSAGE_SIZE_MAX);

	if (zbus_chan_read(&application_state_channel, &application_state,
			   SECURITY_KEY_MODULE_CHANNEL_TIMEOUT) == 0) {
		security_key_module_on_application_state(&application_state);
	}

	result = security_key_hid_register(&security_key_module_hid_callbacks);
	if (result != 0) {
		LOG_ERR("FIDO interface not registered (%d)", result);
	}

	return result;
}
