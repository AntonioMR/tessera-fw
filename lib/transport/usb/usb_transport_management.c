/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: command policy of the management interface and its requests to the
 * application.
 *
 * The SMP server of MCUmgr runs the commands on its own work queue. Two hooks of MCUmgr connect it
 * to the badge:
 *
 * - Before each command, the policy reads the lifecycle state of the application and refuses a
 *   command that the state does not allow, with MGMT_ERR_EBADSTATE. In Run every command is
 *   allowed; in Init and Error, the commands that recover the device (reset, bootloader); while
 *   the device shuts down, only the commands that change nothing. A command missing from the
 *   policy is refused in every state.
 * - The reset command of the OS group does not reboot the device itself: it asks the application
 *   to reboot, which quiesces the services first. The bootloader command of the system group does
 *   the same. The request leaves after a delay, so that the response reaches the host first.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/mgmt/mcumgr/grp/os_mgmt/os_mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/callbacks.h>
#include <zephyr/mgmt/mcumgr/mgmt/handlers.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/usb_transport.h>

#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

MODULE_RUNTIME_DECLARE(usb_transport);

/** Longest wait to read or publish a zbus message. */
#define USB_TRANSPORT_MANAGEMENT_CHANNEL_TIMEOUT K_MSEC(100)

/** Access levels of the management interface, which follow from the state of the application. */
enum usb_transport_management_access {
	/** Run: every command. */
	USB_TRANSPORT_MANAGEMENT_ACCESS_FULL,
	/**
	 * Init and Error: the commands that recover the device, and those that change nothing.
	 * The device can always be rebooted or put in the bootloader.
	 */
	USB_TRANSPORT_MANAGEMENT_ACCESS_RECOVERY,
	/** Revert, Reboot, EnterBootloader and SystemOff: only the commands that change nothing. */
	USB_TRANSPORT_MANAGEMENT_ACCESS_SHUTDOWN,
};

/** The command is allowed in Run. */
#define USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL BIT(USB_TRANSPORT_MANAGEMENT_ACCESS_FULL)

/** The command is allowed in Init and Error. */
#define USB_TRANSPORT_MANAGEMENT_ALLOWED_RECOVERY BIT(USB_TRANSPORT_MANAGEMENT_ACCESS_RECOVERY)

/** The command is allowed while the device shuts down. */
#define USB_TRANSPORT_MANAGEMENT_ALLOWED_SHUTDOWN BIT(USB_TRANSPORT_MANAGEMENT_ACCESS_SHUTDOWN)

/** The command is allowed in every state. */
#define USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS                                                    \
	(USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL | USB_TRANSPORT_MANAGEMENT_ALLOWED_RECOVERY |       \
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_SHUTDOWN)

/** Access levels of a command, for its read and write operations. */
struct usb_transport_management_command_policy {
	/** Command group. */
	uint16_t group;
	/** Command in the group. */
	uint8_t command;
	/** Access levels that allow the command: USB_TRANSPORT_MANAGEMENT_ALLOWED_* flags. */
	uint8_t allowed;
};

/** Policy of every command of the image. A command missing from it is refused. */
static const struct usb_transport_management_command_policy usb_transport_management_policy[] = {
	{MGMT_GROUP_ID_OS, OS_MGMT_ID_ECHO, USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS},
	{MGMT_GROUP_ID_OS, OS_MGMT_ID_MCUMGR_PARAMS, USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS},
	{MGMT_GROUP_ID_OS, OS_MGMT_ID_RESET,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL | USB_TRANSPORT_MANAGEMENT_ALLOWED_RECOVERY},
	{USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM, USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_BOOTLOADER,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL | USB_TRANSPORT_MANAGEMENT_ALLOWED_RECOVERY},
	{USB_TRANSPORT_MANAGEMENT_GROUP_VCARD, USB_TRANSPORT_MANAGEMENT_VCARD_COMMAND_VCARD,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD, USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_SLOTS,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
	 USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_PASSWORD, USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD, USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{USB_TRANSPORT_MANAGEMENT_GROUP_PASSWORD,
	 USB_TRANSPORT_MANAGEMENT_PASSWORD_COMMAND_CLEAR_ALL,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
};

/** Publishes the pending request on the queue of the USB transport, after the delay. */
static struct module_runtime_delayable_work usb_transport_management_request_work;

/** Request that usb_transport_management_request_work publishes: an enum management_request. */
static atomic_t usb_transport_management_pending_request;

/**
 * @brief Access level of the management interface in the current state of the application.
 *
 * @return Access level. Recovery if the state cannot be read.
 */
static enum usb_transport_management_access usb_transport_management_current_access(void)
{
	struct application_state_message state;

	if (zbus_chan_read(&application_state_channel, &state,
			   USB_TRANSPORT_MANAGEMENT_CHANNEL_TIMEOUT) != 0) {
		return USB_TRANSPORT_MANAGEMENT_ACCESS_RECOVERY;
	}

	switch (state.lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_RUN:
		return USB_TRANSPORT_MANAGEMENT_ACCESS_FULL;
	case APPLICATION_LIFECYCLE_STATE_INIT:
	case APPLICATION_LIFECYCLE_STATE_ERROR:
		return USB_TRANSPORT_MANAGEMENT_ACCESS_RECOVERY;
	default:
		return USB_TRANSPORT_MANAGEMENT_ACCESS_SHUTDOWN;
	}
}

/**
 * @brief Tell whether the policy allows a command in the current state of the application.
 *
 * @param group Command group.
 * @param command Command in the group.
 *
 * @retval true  The command is allowed.
 * @retval false The command is refused: the state does not allow it, or it is not in the policy.
 */
static bool usb_transport_management_is_allowed(uint16_t group, uint8_t command)
{
	const uint8_t access = (uint8_t)BIT(usb_transport_management_current_access());

	for (size_t index = 0; index < ARRAY_SIZE(usb_transport_management_policy); index++) {
		const struct usb_transport_management_command_policy *policy =
			&usb_transport_management_policy[index];

		if ((policy->group == group) && (policy->command == command)) {
			return (policy->allowed & access) != 0U;
		}
	}

	return false;
}

/**
 * @brief MCUmgr hook before each command: apply the policy.
 *
 * @param event MGMT_EVT_OP_CMD_RECV.
 * @param previous_status Status set by an earlier hook. Unused.
 * @param[out] result MGMT_ERR_EBADSTATE when the command is refused.
 * @param[out] group Unused: the error is not a group error.
 * @param[out] abort_more Unused.
 * @param data The command: struct mgmt_evt_op_cmd_arg.
 * @param data_size Size of the command.
 *
 * @retval MGMT_CB_OK       The command runs.
 * @retval MGMT_CB_ERROR_RC The command is refused with the error in result.
 */
static enum mgmt_cb_return usb_transport_management_on_command(uint32_t event,
							       enum mgmt_cb_return previous_status,
							       int32_t *result, uint16_t *group,
							       bool *abort_more, void *data,
							       size_t data_size)
{
	const struct mgmt_evt_op_cmd_arg *command = data;

	ARG_UNUSED(previous_status);
	ARG_UNUSED(group);
	ARG_UNUSED(abort_more);

	if ((event != MGMT_EVT_OP_CMD_RECV) || (data_size != sizeof(*command))) {
		return MGMT_CB_OK;
	}

	if (usb_transport_management_is_allowed(command->group, command->id)) {
		return MGMT_CB_OK;
	}

	LOG_WRN("Management command %u/%u refused in this state", command->group, command->id);
	*result = MGMT_ERR_EBADSTATE;

	return MGMT_CB_ERROR_RC;
}

/**
 * @brief MCUmgr hook of the reset command of the OS group: ask the application to reboot.
 *
 * An error status with the result MGMT_ERR_EOK ends the reset command with a success response,
 * without the reboot of MCUmgr: the application quiesces the services, then reboots. The force
 * flag of the command is ignored: the quiesce has its own time limit.
 *
 * @param event MGMT_EVT_OP_OS_MGMT_RESET.
 * @param previous_status Status set by an earlier hook. Unused.
 * @param[out] result MGMT_ERR_EOK, or MGMT_ERR_EUNKNOWN if the request was not scheduled.
 * @param[out] group Unused: the error is not a group error.
 * @param[out] abort_more Unused.
 * @param data Arguments of the reset command. Unused.
 * @param data_size Size of the arguments. Unused.
 *
 * @return MGMT_CB_ERROR_RC: the command ends with the result, without the reboot of MCUmgr.
 */
static enum mgmt_cb_return usb_transport_management_on_reset(uint32_t event,
							     enum mgmt_cb_return previous_status,
							     int32_t *result, uint16_t *group,
							     bool *abort_more, void *data,
							     size_t data_size)
{
	int request_result;

	ARG_UNUSED(event);
	ARG_UNUSED(previous_status);
	ARG_UNUSED(group);
	ARG_UNUSED(abort_more);
	ARG_UNUSED(data);
	ARG_UNUSED(data_size);

	request_result = usb_transport_management_request(MANAGEMENT_REQUEST_REBOOT);
	if (request_result != 0) {
		LOG_ERR("Reboot request not scheduled (%d)", request_result);
		*result = MGMT_ERR_EUNKNOWN;
	} else {
		*result = MGMT_ERR_EOK;
	}

	return MGMT_CB_ERROR_RC;
}

/**
 * @brief Publish the pending request for the application. Runs on the queue of the USB transport.
 *
 * @param work The request work item. Unused: there is one.
 */
static void usb_transport_management_on_request_due(struct module_runtime_delayable_work *work)
{
	const struct management_request_message message = {
		.request = (enum management_request)atomic_get(
			&usb_transport_management_pending_request),
	};
	int result;

	ARG_UNUSED(work);

	result = zbus_chan_pub(&management_request_channel, &message,
			       USB_TRANSPORT_MANAGEMENT_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the management request (%d)", result);
	}
}

/**
 * @brief Hand a request to the application, after the response to the command has left.
 *
 * The request is published on management_request_channel from the queue of the USB transport,
 * CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS after the call. A second request
 * before then replaces the first one and restarts the delay.
 *
 * @param request Request for the application.
 *
 * @retval 0       The request is scheduled.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_request(enum management_request request)
{
	int result;

	(void)atomic_set(&usb_transport_management_pending_request, (atomic_val_t)request);

	result = module_runtime_delayable_work_reschedule(
		&usb_transport_management_request_work,
		K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS));

	return (result < 0) ? result : 0;
}

/** Hook of MCUmgr before each command. */
static struct mgmt_callback usb_transport_management_command_callback = {
	.callback = usb_transport_management_on_command,
	.event_id = MGMT_EVT_OP_CMD_RECV,
};

/** Hook of MCUmgr on the reset command. */
static struct mgmt_callback usb_transport_management_reset_callback = {
	.callback = usb_transport_management_on_reset,
	.event_id = MGMT_EVT_OP_OS_MGMT_RESET,
};

/**
 * @brief Register the hooks of the management interface. Called by MCUmgr at start-up, before the
 * USB device is on the bus.
 */
static void usb_transport_management_register(void)
{
	module_runtime_delayable_work_init(&usb_transport_management_request_work,
					   MODULE_RUNTIME_GET(usb_transport),
					   usb_transport_management_on_request_due);

	mgmt_callback_register(&usb_transport_management_command_callback);
	mgmt_callback_register(&usb_transport_management_reset_callback);
}

/** Registration of the hooks with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management, usb_transport_management_register);
