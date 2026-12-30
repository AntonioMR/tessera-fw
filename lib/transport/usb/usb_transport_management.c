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
 *   the user data are erased or the device shuts down, only the commands that change nothing. A
 *   command missing from the
 *   policy is refused in every state. Image upload and erase also need the upload window of the
 *   application open (FW-15), and are refused with MGMT_ERR_EACCESSDENIED while it is closed. The
 *   commands that need an access confirmed by the user need its access window open, refused the
 *   same way while it is closed.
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
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE
#include <zephyr/mgmt/mcumgr/grp/img_mgmt/img_mgmt.h>
#endif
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
	/**
	 * Erase, Revert, Reboot, EnterBootloader and SystemOff: only the commands that change
	 * nothing. An erase of the user data ends before a reboot.
	 */
	USB_TRANSPORT_MANAGEMENT_ACCESS_SHUTDOWN,
};

/** The command is allowed in Run. */
#define USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL BIT(USB_TRANSPORT_MANAGEMENT_ACCESS_FULL)

/** The command is allowed in Init and Error. */
#define USB_TRANSPORT_MANAGEMENT_ALLOWED_RECOVERY BIT(USB_TRANSPORT_MANAGEMENT_ACCESS_RECOVERY)

/** The command is allowed while the user data are erased and while the device shuts down. */
#define USB_TRANSPORT_MANAGEMENT_ALLOWED_SHUTDOWN BIT(USB_TRANSPORT_MANAGEMENT_ACCESS_SHUTDOWN)

/** The command is allowed in every state. */
#define USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS                                                    \
	(USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL | USB_TRANSPORT_MANAGEMENT_ALLOWED_RECOVERY |       \
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_SHUTDOWN)

/** The command also needs the upload window of the application open (FW-15). */
#define USB_TRANSPORT_MANAGEMENT_NEEDS_UPLOAD_WINDOW BIT(7)

/**
 * The command also needs the access window of the application open: an access confirmed by the
 * user.
 */
#define USB_TRANSPORT_MANAGEMENT_NEEDS_ACCESS BIT(6)

/** Access levels of a command, for its read and write operations. */
struct usb_transport_management_command_policy {
	/** Command group. */
	uint16_t group;
	/** Command in the group. */
	uint8_t command;
	/**
	 * Access levels that allow the command, USB_TRANSPORT_MANAGEMENT_ALLOWED_* flags, and
	 * USB_TRANSPORT_MANAGEMENT_NEEDS_UPLOAD_WINDOW or USB_TRANSPORT_MANAGEMENT_NEEDS_ACCESS.
	 */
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
	{USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN, USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_STATE,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN, USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_SETUP,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_FAULT
	{USB_TRANSPORT_MANAGEMENT_GROUP_FAULT, USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_REPORT,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS},
	{USB_TRANSPORT_MANAGEMENT_GROUP_FAULT, USB_TRANSPORT_MANAGEMENT_FAULT_COMMAND_STACKS,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS},
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_VERSION
	{USB_TRANSPORT_MANAGEMENT_GROUP_VERSION, USB_TRANSPORT_MANAGEMENT_VERSION_COMMAND_VERSION,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS},
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_PARAMETER
	{USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER,
	 USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_PARAMETERS,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS},
	{USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER, USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER, USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_ACCESS
	{USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
	 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
	 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_ACCESS_WINDOW_CLOSE,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE
	{USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
	 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL | USB_TRANSPORT_MANAGEMENT_NEEDS_ACCESS},
	{USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
	 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_USER_DATA_ERASE_STATUS,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_ALWAYS},
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SECURITY_LOG
	{USB_TRANSPORT_MANAGEMENT_GROUP_SECURITY_LOG,
	 USB_TRANSPORT_MANAGEMENT_SECURITY_LOG_COMMAND_EVENTS,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL | USB_TRANSPORT_MANAGEMENT_NEEDS_ACCESS},
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE
	{USB_TRANSPORT_MANAGEMENT_GROUP_SYSTEM,
	 USB_TRANSPORT_MANAGEMENT_SYSTEM_COMMAND_UPLOAD_WINDOW,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{MGMT_GROUP_ID_IMAGE, IMG_MGMT_ID_STATE, USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
	{MGMT_GROUP_ID_IMAGE, IMG_MGMT_ID_UPLOAD,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL | USB_TRANSPORT_MANAGEMENT_NEEDS_UPLOAD_WINDOW},
	{MGMT_GROUP_ID_IMAGE, IMG_MGMT_ID_ERASE,
	 USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL | USB_TRANSPORT_MANAGEMENT_NEEDS_UPLOAD_WINDOW},
	{MGMT_GROUP_ID_IMAGE, IMG_MGMT_ID_SLOT_INFO, USB_TRANSPORT_MANAGEMENT_ALLOWED_FULL},
#endif
};

/** Publishes the pending request on the queue of the USB transport, after the delay. */
static struct module_runtime_delayable_work usb_transport_management_request_work;

/** Request that usb_transport_management_request_work publishes: an enum management_request. */
static atomic_t usb_transport_management_pending_request;

/** Publishes the immediate request on the queue of the USB transport. */
static struct module_runtime_work usb_transport_management_immediate_work;

/** Request that usb_transport_management_immediate_work publishes: an enum management_request. */
static atomic_t usb_transport_management_immediate_request;

/**
 * @brief Access level of the management interface in a state of the application.
 *
 * @param state State of the application.
 *
 * @return Access level.
 */
static enum usb_transport_management_access
usb_transport_management_access(const struct application_state_message *state)
{
	switch (state->lifecycle_state) {
	case APPLICATION_LIFECYCLE_STATE_RUN:
		return USB_TRANSPORT_MANAGEMENT_ACCESS_FULL;
	case APPLICATION_LIFECYCLE_STATE_INIT:
	case APPLICATION_LIFECYCLE_STATE_ERROR:
		return USB_TRANSPORT_MANAGEMENT_ACCESS_RECOVERY;
	case APPLICATION_LIFECYCLE_STATE_ERASE:
	default:
		return USB_TRANSPORT_MANAGEMENT_ACCESS_SHUTDOWN;
	}
}

/**
 * @brief Check a command against the policy in the current state of the application.
 *
 * A state that cannot be read counts as Init: recovery access, upload window closed.
 *
 * @param group Command group.
 * @param command Command in the group.
 *
 * @retval MGMT_ERR_EOK           The command is allowed.
 * @retval MGMT_ERR_EBADSTATE     The state does not allow it, or it is not in the policy.
 * @retval MGMT_ERR_EACCESSDENIED The command needs the upload window or the access window, which
 *                                is closed.
 */
static int usb_transport_management_check(uint16_t group, uint8_t command)
{
	struct application_state_message state = {
		.lifecycle_state = APPLICATION_LIFECYCLE_STATE_INIT,
	};
	uint8_t access;

	(void)zbus_chan_read(&application_state_channel, &state,
			     USB_TRANSPORT_MANAGEMENT_CHANNEL_TIMEOUT);
	access = (uint8_t)BIT(usb_transport_management_access(&state));

	for (size_t index = 0; index < ARRAY_SIZE(usb_transport_management_policy); index++) {
		const struct usb_transport_management_command_policy *policy =
			&usb_transport_management_policy[index];

		if ((policy->group != group) || (policy->command != command)) {
			continue;
		}

		if ((policy->allowed & access) == 0U) {
			return MGMT_ERR_EBADSTATE;
		}

		if (((policy->allowed & USB_TRANSPORT_MANAGEMENT_NEEDS_UPLOAD_WINDOW) != 0U) &&
		    !state.upload_window_open) {
			return MGMT_ERR_EACCESSDENIED;
		}

		if (((policy->allowed & USB_TRANSPORT_MANAGEMENT_NEEDS_ACCESS) != 0U) &&
		    !state.management_access_open) {
			return MGMT_ERR_EACCESSDENIED;
		}

		return MGMT_ERR_EOK;
	}

	return MGMT_ERR_EBADSTATE;
}

/**
 * @brief Tell whether a request of the USB transport waits for a confirmation of the user: the
 * upload window, the access window or the erase of the user data.
 *
 * @retval true  One waits.
 * @retval false None waits.
 */
bool usb_transport_management_confirmation_pending(void)
{
	bool pending = false;

#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_IMAGE
	pending = pending || (usb_transport_management_upload_window_status() ==
			      USB_TRANSPORT_MANAGEMENT_UPLOAD_WINDOW_STATUS_PENDING);
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_ACCESS
	pending = pending || (usb_transport_management_access_window_status() ==
			      USB_TRANSPORT_MANAGEMENT_ACCESS_WINDOW_STATUS_PENDING);
#endif
#ifdef CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE
	pending = pending || (usb_transport_management_user_data_erase_request_status() ==
			      USB_TRANSPORT_MANAGEMENT_USER_DATA_ERASE_REQUEST_STATUS_PENDING);
#endif

	return pending;
}

/**
 * @brief MCUmgr hook before each command: apply the policy.
 *
 * @param event MGMT_EVT_OP_CMD_RECV.
 * @param previous_status Status set by an earlier hook. Unused.
 * @param[out] result MGMT_ERR_EBADSTATE or MGMT_ERR_EACCESSDENIED when the command is refused.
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
	int check;

	ARG_UNUSED(previous_status);
	ARG_UNUSED(group);
	ARG_UNUSED(abort_more);

	if ((event != MGMT_EVT_OP_CMD_RECV) || (data_size != sizeof(*command))) {
		return MGMT_CB_OK;
	}

	check = usb_transport_management_check(command->group, command->id);
	if (check == MGMT_ERR_EOK) {
		return MGMT_CB_OK;
	}

	if (check == MGMT_ERR_EACCESSDENIED) {
		LOG_WRN("Management command %u/%u refused: its window is closed", command->group,
			command->id);
	} else {
		LOG_WRN("Management command %u/%u refused in this state", command->group,
			command->id);
	}
	*result = check;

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
 * @brief Publish a request for the application.
 *
 * @param request Request.
 */
static void usb_transport_management_publish_request(enum management_request request)
{
	const struct management_request_message message = {
		.request = request,
	};
	int result;

	result = zbus_chan_pub(&management_request_channel, &message,
			       USB_TRANSPORT_MANAGEMENT_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the management request (%d)", result);
	}
}

/**
 * @brief Publish the pending request for the application. Runs on the queue of the USB transport.
 *
 * @param work The request work item. Unused: there is one.
 */
static void usb_transport_management_on_request_due(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);
	usb_transport_management_publish_request(
		(enum management_request)atomic_get(&usb_transport_management_pending_request));
}

/**
 * @brief Publish the immediate request for the application. Runs on the queue of the USB
 * transport.
 *
 * @param work The immediate work item. Unused: there is one.
 */
static void usb_transport_management_on_immediate_request(struct module_runtime_work *work)
{
	ARG_UNUSED(work);
	usb_transport_management_publish_request(
		(enum management_request)atomic_get(&usb_transport_management_immediate_request));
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

/**
 * @brief Hand a request to the application at once, from the queue of the USB transport.
 *
 * For the requests that do not reboot: no response has to leave first. Independent of the
 * delayed request of usb_transport_management_request().
 *
 * @param request Request for the application.
 *
 * @retval 0       The request is scheduled.
 * @retval -ENODEV The USB transport module was not prepared: its queue does not run.
 * @retval <0      Other error from the work queue.
 */
int usb_transport_management_request_now(enum management_request request)
{
	int result;

	(void)atomic_set(&usb_transport_management_immediate_request, (atomic_val_t)request);

	result = module_runtime_work_submit(&usb_transport_management_immediate_work);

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
	module_runtime_work_init(&usb_transport_management_immediate_work,
				 MODULE_RUNTIME_GET(usb_transport),
				 usb_transport_management_on_immediate_request);

	mgmt_callback_register(&usb_transport_management_command_callback);
	mgmt_callback_register(&usb_transport_management_reset_callback);
}

/** Registration of the hooks with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management, usb_transport_management_register);
