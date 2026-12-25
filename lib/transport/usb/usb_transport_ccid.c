/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: the CCID interface of the token, a class of the USB device stack.
 *
 * See usb_transport_ccid.h and usb_transport_ccid_protocol.h.
 *
 * - **Class.** One interface of class CCID, with a bulk OUT endpoint for the commands of the
 *   host, a bulk IN endpoint for the responses, and an interrupt IN endpoint for the changes of
 *   the slot. It is registered with the other class instances of the image.
 * - **Contexts.** The callbacks of the class run on the thread of the USB device stack: they
 *   copy the packets into the receiver and submit work items. Everything else runs on the queue
 *   of the USB transport.
 * - **One command at a time.** The bulk OUT endpoint is armed again only once the response of
 *   the command has left: the host waits, and the slot is never busy.
 * - **Token.** A command that needs the token is submitted to it, and its answer is announced on
 *   token_event_channel. Meanwhile, for a command APDU, a time extension leaves at every
 *   CONFIG_TESSERA_USB_TRANSPORT_CCID_TIME_EXTENSION_MS, so that the host keeps waiting. A token
 *   still busy with an operation given up earlier is asked again at the same interval.
 * - **Responses.** One transfer at a time on the bulk IN endpoint. A response whose length is a
 *   multiple of the packet size ends with a zero-length packet, since the host reads it in one
 *   transfer and would otherwise wait for more.
 * - **Activity.** Each command received is announced on usb_transport_event_channel, at most once
 *   every CONFIG_TESSERA_USB_TRANSPORT_CCID_EVENT_INTERVAL_MS. The announcement does not wait: the
 *   command is never delayed for an activity indicator.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/usb/udc.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/usb/usb_ch9.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/module_runtime.h>
#include <tessera/token.h>
#include <tessera/usb_transport.h>

/* Also the API of the USB device stack, <zephyr/usb/usbd.h>. */
#include "usb_transport_device.h"
#include "usb_transport_ccid.h"
#include "usb_transport_ccid_protocol.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

MODULE_RUNTIME_DECLARE(usb_transport);

BUILD_ASSERT(!USBD_SUPPORTS_HIGH_SPEED,
	     "Full speed only, as the USB device controller of the nRF52840");

/** Node of the CCID interface in the devicetree. */
#define USB_TRANSPORT_CCID_NODE DT_NODELABEL(token_ccid)

/** Interface class of a smart card device (CCID). */
#define USB_TRANSPORT_CCID_INTERFACE_CLASS 0x0BU

/** Interface subclass: none. */
#define USB_TRANSPORT_CCID_INTERFACE_SUBCLASS 0x00U

/** Interface protocol: the CCID messages on bulk endpoints. */
#define USB_TRANSPORT_CCID_INTERFACE_PROTOCOL 0x00U

/** Endpoints of the interface: bulk OUT, bulk IN and interrupt IN. */
#define USB_TRANSPORT_CCID_ENDPOINT_COUNT 3U

/** Address of the bulk OUT endpoint in the descriptor. The USB device stack assigns the real one.
 */
#define USB_TRANSPORT_CCID_BULK_OUT_ADDRESS 0x01U

/** Address of the bulk IN endpoint in the descriptor. The USB device stack assigns the real one. */
#define USB_TRANSPORT_CCID_BULK_IN_ADDRESS 0x81U

/** Address of the interrupt IN endpoint. The USB device stack assigns the real one. */
#define USB_TRANSPORT_CCID_INTERRUPT_IN_ADDRESS 0x82U

/** Packet size of the interrupt IN endpoint: the notifications have at most 4 bytes. */
#define USB_TRANSPORT_CCID_INTERRUPT_PACKET_SIZE 8U

/** Polling interval of the interrupt IN endpoint, in microseconds. */
#define USB_TRANSPORT_CCID_INTERRUPT_INTERVAL_US 32000U

/** Class request ABORT: the first step of the abort of a command. */
#define USB_TRANSPORT_CCID_REQUEST_ABORT 0x01U

/** Delay before a transfer that could not start is tried again. */
#define USB_TRANSPORT_CCID_RETRY_DELAY K_MSEC(10)

/** Longest wait to read a zbus message. */
#define USB_TRANSPORT_CCID_CHANNEL_TIMEOUT K_MSEC(100)

/** Flags of the interface, shared by the thread of the USB device stack and the module queue. */
enum usb_transport_ccid_flag {
	/** The host configured the interface. */
	USB_TRANSPORT_CCID_FLAG_ENABLED,
	/** A transfer of the bulk OUT endpoint waits for the next packet. */
	USB_TRANSPORT_CCID_FLAG_RECEIVING,
	/** A command was received: the bulk OUT endpoint waits until its response has left. */
	USB_TRANSPORT_CCID_FLAG_HANDLING,
	/** A transfer of the bulk IN endpoint is in flight. */
	USB_TRANSPORT_CCID_FLAG_SENDING,
	/** A notification of the interrupt IN endpoint is in flight. */
	USB_TRANSPORT_CCID_FLAG_NOTIFYING,
};

/** Stage of the command of the host. */
enum usb_transport_ccid_stage {
	/** No command. */
	USB_TRANSPORT_CCID_STAGE_IDLE,
	/** The command waits for the token. */
	USB_TRANSPORT_CCID_STAGE_TOKEN,
	/** The response waits for the bulk IN endpoint, or is leaving. */
	USB_TRANSPORT_CCID_STAGE_RESPONSE,
};

/**
 * Descriptors of the CCID interface. In RAM: the USB device stack writes the interface number and
 * the endpoint addresses into them.
 */
struct usb_transport_ccid_descriptors {
	/** Interface descriptor. */
	struct usb_if_descriptor interface;
	/** CCID class descriptor, between the interface and its endpoints. */
	struct usb_transport_ccid_descriptor ccid;
	/** Bulk OUT endpoint: the commands. */
	struct usb_ep_descriptor bulk_out;
	/** Bulk IN endpoint: the responses. */
	struct usb_ep_descriptor bulk_in;
	/** Interrupt IN endpoint: the changes of the slot. */
	struct usb_ep_descriptor interrupt_in;
	/** End of the list of descriptors. */
	struct usb_desc_header terminator;
};

/** State of the interface. Changed on the module queue only. */
struct usb_transport_ccid_state {
	/** Slot of the reader. */
	struct usb_transport_ccid_slot slot;
	/** Stage of the command. */
	enum usb_transport_ccid_stage stage;
	/** Operation of the token that the command needs. */
	enum usb_transport_ccid_action action;
	/** The token accepted the operation. */
	bool submitted;
	/** The response is written and waits for the bulk IN endpoint. */
	bool response_ready;
	/** The response is leaving on the bulk IN endpoint. */
	bool response_sending;
	/** Length of the response. */
	size_t response_length;
	/** A change of the slot waits for the interrupt IN endpoint. */
	bool notification_pending;
};

/** Descriptors of the interface. */
static struct usb_transport_ccid_descriptors usb_transport_ccid_descriptors = {
	.interface.bLength = sizeof(struct usb_if_descriptor),
	.interface.bDescriptorType = USB_DESC_INTERFACE,
	.interface.bInterfaceNumber = 0U,
	.interface.bAlternateSetting = 0U,
	.interface.bNumEndpoints = USB_TRANSPORT_CCID_ENDPOINT_COUNT,
	.interface.bInterfaceClass = USB_TRANSPORT_CCID_INTERFACE_CLASS,
	.interface.bInterfaceSubClass = USB_TRANSPORT_CCID_INTERFACE_SUBCLASS,
	.interface.bInterfaceProtocol = USB_TRANSPORT_CCID_INTERFACE_PROTOCOL,
	.interface.iInterface = 0U,
	.ccid.bLength = USB_TRANSPORT_CCID_DESCRIPTOR_SIZE,
	.ccid.bDescriptorType = USB_TRANSPORT_CCID_DESCRIPTOR_TYPE,
	.ccid.bcdCCID = sys_cpu_to_le16(USB_TRANSPORT_CCID_RELEASE),
	.ccid.bMaxSlotIndex = 0U,
	.ccid.bVoltageSupport = USB_TRANSPORT_CCID_VOLTAGES,
	.ccid.dwProtocols = sys_cpu_to_le32(USB_TRANSPORT_CCID_PROTOCOLS),
	.ccid.dwDefaultClock = sys_cpu_to_le32(USB_TRANSPORT_CCID_CLOCK_KHZ),
	.ccid.dwMaximumClock = sys_cpu_to_le32(USB_TRANSPORT_CCID_CLOCK_KHZ),
	.ccid.bNumClockSupported = 0U,
	.ccid.dwDataRate = sys_cpu_to_le32(USB_TRANSPORT_CCID_DATA_RATE),
	.ccid.dwMaxDataRate = sys_cpu_to_le32(USB_TRANSPORT_CCID_DATA_RATE),
	.ccid.bNumDataRatesSupported = 0U,
	.ccid.dwMaxIFSD = sys_cpu_to_le32(USB_TRANSPORT_CCID_MAX_IFSD),
	.ccid.dwSynchProtocols = 0U,
	.ccid.dwMechanical = 0U,
	.ccid.dwFeatures = sys_cpu_to_le32(USB_TRANSPORT_CCID_FEATURES),
	.ccid.dwMaxCCIDMessageLength = sys_cpu_to_le32(USB_TRANSPORT_CCID_COMMAND_SIZE_MAX),
	.ccid.bClassGetResponse = USB_TRANSPORT_CCID_CLASS_ECHO,
	.ccid.bClassEnvelope = USB_TRANSPORT_CCID_CLASS_ECHO,
	.ccid.wLcdLayout = 0U,
	.ccid.bPINSupport = 0U,
	.ccid.bMaxCCIDBusySlots = USB_TRANSPORT_CCID_BUSY_SLOTS,
	.bulk_out.bLength = sizeof(struct usb_ep_descriptor),
	.bulk_out.bDescriptorType = USB_DESC_ENDPOINT,
	.bulk_out.bEndpointAddress = USB_TRANSPORT_CCID_BULK_OUT_ADDRESS,
	.bulk_out.bmAttributes = USB_EP_TYPE_BULK,
	.bulk_out.wMaxPacketSize = sys_cpu_to_le16(USB_TRANSPORT_CCID_BULK_PACKET_SIZE),
	.bulk_out.bInterval = 0U,
	.bulk_in.bLength = sizeof(struct usb_ep_descriptor),
	.bulk_in.bDescriptorType = USB_DESC_ENDPOINT,
	.bulk_in.bEndpointAddress = USB_TRANSPORT_CCID_BULK_IN_ADDRESS,
	.bulk_in.bmAttributes = USB_EP_TYPE_BULK,
	.bulk_in.wMaxPacketSize = sys_cpu_to_le16(USB_TRANSPORT_CCID_BULK_PACKET_SIZE),
	.bulk_in.bInterval = 0U,
	.interrupt_in.bLength = sizeof(struct usb_ep_descriptor),
	.interrupt_in.bDescriptorType = USB_DESC_ENDPOINT,
	.interrupt_in.bEndpointAddress = USB_TRANSPORT_CCID_INTERRUPT_IN_ADDRESS,
	.interrupt_in.bmAttributes = USB_EP_TYPE_INTERRUPT,
	.interrupt_in.wMaxPacketSize = sys_cpu_to_le16(USB_TRANSPORT_CCID_INTERRUPT_PACKET_SIZE),
	.interrupt_in.bInterval = USB_FS_INT_EP_INTERVAL(USB_TRANSPORT_CCID_INTERRUPT_INTERVAL_US),
	.terminator.bLength = 0U,
	.terminator.bDescriptorType = 0U,
};

/** Full-speed descriptors of the interface, in the order of the configuration descriptor. */
static const struct usb_desc_header *usb_transport_ccid_full_speed_descriptors[] = {
	(const struct usb_desc_header *)&usb_transport_ccid_descriptors.interface,
	(const struct usb_desc_header *)&usb_transport_ccid_descriptors.ccid,
	(const struct usb_desc_header *)&usb_transport_ccid_descriptors.bulk_out,
	(const struct usb_desc_header *)&usb_transport_ccid_descriptors.bulk_in,
	(const struct usb_desc_header *)&usb_transport_ccid_descriptors.interrupt_in,
	&usb_transport_ccid_descriptors.terminator,
};

/** Interface string: the label of the node, shown by the host next to the name of the reader. */
USBD_DESC_STRING_DEFINE(usb_transport_ccid_interface_name, DT_PROP(USB_TRANSPORT_CCID_NODE, label),
			USBD_DUT_STRING_INTERFACE);

/** Flags of the interface: enum usb_transport_ccid_flag. */
static atomic_t usb_transport_ccid_flags;

/** Outcome of the last message of the receiver: enum usb_transport_ccid_receive_result. */
static atomic_t usb_transport_ccid_received;

/** Receiver of the commands. Used on the thread of the USB device stack only. */
static struct usb_transport_ccid_receiver usb_transport_ccid_receiver;

/**
 * The command being handled. Written by the receiver until the command is complete, then read on
 * the module queue until its response has left.
 */
static uint8_t usb_transport_ccid_command[USB_TRANSPORT_CCID_COMMAND_SIZE_MAX];

/** The response of the command. */
static uint8_t usb_transport_ccid_response[USB_TRANSPORT_CCID_RESPONSE_SIZE_MAX];

/** The time extension of the command, sent while its response is not ready. */
static uint8_t usb_transport_ccid_time_extension[USB_TRANSPORT_CCID_HEADER_SIZE];

/** The answer of the token. */
static uint8_t usb_transport_ccid_answer[TOKEN_ANSWER_SIZE_MAX];

/** State of the interface. Changed on the module queue only. */
static struct usb_transport_ccid_state usb_transport_ccid_state;

/**
 * Uptime from which the next command is announced, in milliseconds. 0 at start-up: the first
 * command is announced. Used on the module queue only.
 */
static int64_t usb_transport_ccid_next_event_ms;

/** Work item: a command was received. */
static struct module_runtime_work usb_transport_ccid_message_work;

/** Work item: a transfer of the bulk IN endpoint has ended. */
static struct module_runtime_work usb_transport_ccid_sent_work;

/** Work item: a notification of the interrupt IN endpoint has ended. */
static struct module_runtime_work usb_transport_ccid_notified_work;

/** Work item: the host configured the interface. */
static struct module_runtime_work usb_transport_ccid_enabled_work;

/** Work item: the interface is no longer configured. */
static struct module_runtime_work usb_transport_ccid_disabled_work;

/** Delayable work item: the time extension of a command that waits for the token. */
static struct module_runtime_delayable_work usb_transport_ccid_time_extension_work;

/** Delayable work item: the transfers that could not start are tried again. */
static struct module_runtime_delayable_work usb_transport_ccid_resume_work;

/**
 * @brief Arm the bulk OUT endpoint for the next packet of a command.
 *
 * Does nothing while a command is handled, or while a packet is awaited. If the transfer cannot
 * start, it is tried again later.
 *
 * @param class_data Class of the interface.
 */
static void usb_transport_ccid_arm(struct usbd_class_data *const class_data)
{
	struct net_buf *buffer;
	int result;

	if (!atomic_test_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_ENABLED) ||
	    atomic_test_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_HANDLING) ||
	    atomic_test_and_set_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_RECEIVING)) {
		return;
	}

	buffer = usbd_ep_buf_alloc(class_data,
				   usb_transport_ccid_descriptors.bulk_out.bEndpointAddress,
				   USB_TRANSPORT_CCID_BULK_PACKET_SIZE);
	if (buffer == NULL) {
		result = -ENOMEM;
	} else {
		result = usbd_ep_enqueue(class_data, buffer);
		if (result != 0) {
			(void)usbd_ep_buf_free(usbd_class_get_ctx(class_data), buffer);
		}
	}

	if (result != 0) {
		atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_RECEIVING);
		LOG_WRN("CCID command endpoint not armed (%d)", result);
		(void)module_runtime_delayable_work_schedule(&usb_transport_ccid_resume_work,
							     USB_TRANSPORT_CCID_RETRY_DELAY);
	}
}

/**
 * @brief Start a transfer on an IN endpoint.
 *
 * @param class_data         Class of the interface.
 * @param endpoint           Address of the endpoint.
 * @param flag               Flag of the endpoint, set while the transfer is in flight.
 * @param data               Data of the transfer, copied.
 * @param length             Length of the data.
 * @param zero_length_packet End the transfer with a zero-length packet.
 *
 * @retval 0       The transfer is in flight.
 * @retval -EACCES The interface is not configured.
 * @retval -EBUSY  A transfer of the endpoint is in flight.
 * @retval -ENOMEM No buffer of the USB device controller.
 * @retval <0      Error from usbd_ep_enqueue(), for example on a suspended bus.
 */
static int usb_transport_ccid_send(struct usbd_class_data *const class_data, uint8_t endpoint,
				   enum usb_transport_ccid_flag flag, const uint8_t *data,
				   size_t length, bool zero_length_packet)
{
	struct net_buf *buffer;
	int result;

	if (!atomic_test_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_ENABLED)) {
		return -EACCES;
	}

	if (atomic_test_and_set_bit(&usb_transport_ccid_flags, flag)) {
		return -EBUSY;
	}

	buffer = usbd_ep_buf_alloc(class_data, endpoint, length);
	if (buffer == NULL) {
		atomic_clear_bit(&usb_transport_ccid_flags, flag);
		return -ENOMEM;
	}

	net_buf_add_mem(buffer, data, length);
	if (zero_length_packet) {
		udc_ep_buf_set_zlp(buffer);
	}

	result = usbd_ep_enqueue(class_data, buffer);
	if (result != 0) {
		(void)usbd_ep_buf_free(usbd_class_get_ctx(class_data), buffer);
		atomic_clear_bit(&usb_transport_ccid_flags, flag);
	}

	return result;
}

/**
 * @brief Give a packet of the bulk OUT endpoint to the receiver. Runs on the thread of the USB
 * device stack.
 *
 * A complete command goes to the module queue, and the endpoint waits until its response has
 * left. Otherwise the endpoint is armed for the next packet.
 *
 * @param class_data Class of the interface.
 * @param buffer     Buffer of the packet.
 */
static void usb_transport_ccid_on_packet(struct usbd_class_data *const class_data,
					 const struct net_buf *buffer)
{
	const enum usb_transport_ccid_receive_result result = usb_transport_ccid_receiver_add(
		&usb_transport_ccid_receiver, buffer->data, buffer->len);

	if ((result == USB_TRANSPORT_CCID_RECEIVE_COMPLETE) ||
	    (result == USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH)) {
		atomic_set(&usb_transport_ccid_received, result);
		atomic_set_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_HANDLING);
		(void)module_runtime_work_submit(&usb_transport_ccid_message_work);
	} else {
		usb_transport_ccid_arm(class_data);
	}
}

/**
 * @brief End of a transfer of an endpoint of the interface. Runs on the thread of the USB device
 * stack.
 *
 * @param class_data Class of the interface.
 * @param buffer     Buffer of the transfer, freed here.
 * @param error      0, -ECONNABORTED for a transfer cancelled with the configuration, or another
 *                   error of the USB device controller.
 *
 * @return Result of usbd_ep_buf_free().
 */
static int usb_transport_ccid_request(struct usbd_class_data *const class_data,
				      struct net_buf *buffer, int error)
{
	const uint8_t endpoint = udc_get_buf_info(buffer)->ep;

	if ((error != 0) && (error != -ECONNABORTED)) {
		LOG_WRN("CCID transfer of endpoint 0x%02x failed (%d)", endpoint, error);
	}

	if (endpoint == usb_transport_ccid_descriptors.bulk_out.bEndpointAddress) {
		atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_RECEIVING);
		if (error == 0) {
			usb_transport_ccid_on_packet(class_data, buffer);
		} else if (error != -ECONNABORTED) {
			usb_transport_ccid_arm(class_data);
		} else {
			/* Cancelled with the configuration: armed again by the next one. */
		}
	} else if (endpoint == usb_transport_ccid_descriptors.bulk_in.bEndpointAddress) {
		atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_SENDING);
		(void)module_runtime_work_submit(&usb_transport_ccid_sent_work);
	} else {
		atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_NOTIFYING);
		(void)module_runtime_work_submit(&usb_transport_ccid_notified_work);
	}

	return usbd_ep_buf_free(usbd_class_get_ctx(class_data), buffer);
}

/**
 * @brief Class request of the host to the interface, without data to the host.
 *
 * ABORT, the first step of the abort of a command, is accepted: the interface handles one command
 * at a time, and the PC_to_RDR_Abort that follows is answered with the status of the slot. Any
 * other request is stalled.
 *
 * @param class_data Class of the interface.
 * @param setup      Setup packet of the request.
 * @param buffer     Data of the request, NULL without data.
 *
 * @return 0: a refused request is stalled through errno.
 */
static int usb_transport_ccid_control_to_device(struct usbd_class_data *const class_data,
						const struct usb_setup_packet *const setup,
						const struct net_buf *const buffer)
{
	ARG_UNUSED(class_data);
	ARG_UNUSED(buffer);

	if ((USB_REQTYPE_GET_TYPE(setup->bmRequestType) == USB_REQTYPE_TYPE_CLASS) &&
	    (setup->bRequest == USB_TRANSPORT_CCID_REQUEST_ABORT)) {
		LOG_DBG("CCID abort of sequence %u", (unsigned int)(setup->wValue >> 8));
		return 0;
	}

	errno = -ENOTSUP;

	return 0;
}

/**
 * @brief Class request of the host to the interface, with data to the host.
 *
 * GET_CLOCK_FREQUENCIES and GET_DATA_RATES are stalled: the class descriptor lists no clock and
 * no data rate, so the host does not ask for them.
 *
 * @param class_data Class of the interface.
 * @param setup      Setup packet of the request.
 * @param buffer     Buffer of the data to the host.
 *
 * @return 0: the request is stalled through errno.
 */
static int usb_transport_ccid_control_to_host(struct usbd_class_data *const class_data,
					      const struct usb_setup_packet *const setup,
					      struct net_buf *const buffer)
{
	ARG_UNUSED(class_data);
	ARG_UNUSED(setup);
	ARG_UNUSED(buffer);

	errno = -ENOTSUP;

	return 0;
}

/**
 * @brief The host configured the interface. Runs on the thread of the USB device stack.
 *
 * @param class_data Class of the interface.
 */
static void usb_transport_ccid_enable(struct usbd_class_data *const class_data)
{
	usb_transport_ccid_receiver_reset(&usb_transport_ccid_receiver);
	atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_RECEIVING);
	atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_HANDLING);
	atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_SENDING);
	atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_NOTIFYING);
	atomic_set_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_ENABLED);

	usb_transport_ccid_arm(class_data);
	(void)module_runtime_work_submit(&usb_transport_ccid_enabled_work);
}

/**
 * @brief The configuration of the interface ended: bus reset, new configuration or end of the
 * USB power. Runs on the thread of the USB device stack.
 *
 * The transfers in flight come back cancelled after it.
 *
 * @param class_data Class of the interface.
 */
static void usb_transport_ccid_disable(struct usbd_class_data *const class_data)
{
	ARG_UNUSED(class_data);

	atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_ENABLED);
	(void)module_runtime_work_submit(&usb_transport_ccid_disabled_work);
}

/**
 * @brief The host resumed the bus: the transfers refused while it was suspended start now.
 * Runs on the thread of the USB device stack.
 *
 * @param class_data Class of the interface.
 */
static void usb_transport_ccid_resumed(struct usbd_class_data *const class_data)
{
	ARG_UNUSED(class_data);

	(void)module_runtime_delayable_work_reschedule(&usb_transport_ccid_resume_work, K_NO_WAIT);
}

/**
 * @brief Descriptors of the interface at a speed.
 *
 * @param class_data Class of the interface.
 * @param speed      Speed of the configuration.
 *
 * @return The full-speed descriptors, or NULL at high speed: the interface is full speed only.
 */
static void *usb_transport_ccid_get_descriptors(struct usbd_class_data *const class_data,
						const enum usbd_speed speed)
{
	ARG_UNUSED(class_data);

	if (speed != USBD_SPEED_FS) {
		return NULL;
	}

	return (void *)usb_transport_ccid_full_speed_descriptors;
}

/**
 * @brief Init of the class, by usbd_init(), after the endpoint addresses are assigned.
 *
 * Adds the interface string, once: the init runs once per configuration of the class.
 *
 * @param class_data Class of the interface.
 *
 * @return 0: without its string the interface still works.
 */
static int usb_transport_ccid_class_init(struct usbd_class_data *const class_data)
{
	int result;

	if (usb_transport_ccid_descriptors.interface.iInterface != 0U) {
		return 0;
	}

	result = usbd_add_descriptor(usbd_class_get_ctx(class_data),
				     &usb_transport_ccid_interface_name);
	if (result != 0) {
		LOG_ERR("CCID interface string not added (%d)", result);
		return 0;
	}

	usb_transport_ccid_descriptors.interface.iInterface =
		usbd_str_desc_get_idx(&usb_transport_ccid_interface_name);

	return 0;
}

/** Callbacks of the class. */
static const struct usbd_class_api usb_transport_ccid_api = {
	.control_to_dev = usb_transport_ccid_control_to_device,
	.control_to_host = usb_transport_ccid_control_to_host,
	.request = usb_transport_ccid_request,
	.resumed = usb_transport_ccid_resumed,
	.enable = usb_transport_ccid_enable,
	.disable = usb_transport_ccid_disable,
	.init = usb_transport_ccid_class_init,
	.get_desc = usb_transport_ccid_get_descriptors,
};

/**
 * The class of the CCID interface. Its name sorts after the classes of Zephyr, so its interface
 * comes after theirs.
 */
USBD_DEFINE_CLASS(usb_transport_ccid_class, &usb_transport_ccid_api, NULL, NULL);

/** @brief Tell the module whether the host has the card powered on. */
static void usb_transport_ccid_update_session(void)
{
	usb_transport_module_set_session_open(usb_transport_ccid_state.slot.powered);
}

/**
 * @brief Send the change of the slot on the interrupt IN endpoint, now or after the notification
 * in flight.
 */
static void usb_transport_ccid_notify(void)
{
	uint8_t notification[USB_TRANSPORT_CCID_NOTIFY_SLOT_CHANGE_SIZE];
	int result;

	usb_transport_ccid_slot_write_change(&usb_transport_ccid_state.slot, notification);

	result = usb_transport_ccid_send(
		&usb_transport_ccid_class,
		usb_transport_ccid_descriptors.interrupt_in.bEndpointAddress,
		USB_TRANSPORT_CCID_FLAG_NOTIFYING, notification, sizeof(notification), false);

	usb_transport_ccid_state.notification_pending = (result != 0) && (result != -EACCES);
	if ((result != 0) && (result != -EACCES) && (result != -EBUSY)) {
		(void)module_runtime_delayable_work_schedule(&usb_transport_ccid_resume_work,
							     USB_TRANSPORT_CCID_RETRY_DELAY);
	}
}

/** @brief Send the response, unless a time extension is leaving: then after it. */
static void usb_transport_ccid_send_response(void)
{
	int result;

	if (!usb_transport_ccid_state.response_ready) {
		return;
	}

	result = usb_transport_ccid_send(
		&usb_transport_ccid_class, usb_transport_ccid_descriptors.bulk_in.bEndpointAddress,
		USB_TRANSPORT_CCID_FLAG_SENDING, usb_transport_ccid_response,
		usb_transport_ccid_state.response_length,
		(usb_transport_ccid_state.response_length % USB_TRANSPORT_CCID_BULK_PACKET_SIZE) ==
			0U);

	if (result == 0) {
		usb_transport_ccid_state.response_ready = false;
		usb_transport_ccid_state.response_sending = true;
	} else if ((result != -EBUSY) && (result != -EACCES)) {
		LOG_WRN("CCID response not sent (%d)", result);
		(void)module_runtime_delayable_work_schedule(&usb_transport_ccid_resume_work,
							     USB_TRANSPORT_CCID_RETRY_DELAY);
	} else {
		/* After the time extension in flight, or dropped with the configuration. */
	}
}

/**
 * @brief Send the response of the command, which is written.
 *
 * @param length Length of the response.
 */
static void usb_transport_ccid_respond(size_t length)
{
	(void)module_runtime_delayable_work_cancel(&usb_transport_ccid_time_extension_work);

	usb_transport_ccid_state.stage = USB_TRANSPORT_CCID_STAGE_RESPONSE;
	usb_transport_ccid_state.response_length = length;
	usb_transport_ccid_state.response_ready = true;
	usb_transport_ccid_update_session();
	usb_transport_ccid_send_response();
}

/**
 * @brief Answer the command after its operation of the token.
 *
 * @param result Result of the operation.
 * @param length Length of the answer of the token.
 */
static void usb_transport_ccid_finish(int result, size_t length)
{
	if (result != 0) {
		LOG_WRN("CCID command 0x%02x refused by the token (%d)",
			usb_transport_ccid_command[USB_TRANSPORT_CCID_OFFSET_TYPE], result);
	}

	usb_transport_ccid_respond(usb_transport_ccid_slot_finish(
		&usb_transport_ccid_state.slot, usb_transport_ccid_command, result,
		usb_transport_ccid_answer, length, usb_transport_ccid_response));
}

/**
 * @brief Submit the operation of the command to the token.
 *
 * A token busy with an operation given up earlier is asked again at the next time extension. A
 * token that refuses the operation leaves the card mute.
 */
static void usb_transport_ccid_submit(void)
{
	enum token_operation operation = TOKEN_OPERATION_COMMAND;
	const uint8_t *command = NULL;
	size_t length = 0U;
	int result;

	switch (usb_transport_ccid_state.action) {
	case USB_TRANSPORT_CCID_ACTION_POWER_ON:
		operation = TOKEN_OPERATION_POWER_ON;
		break;
	case USB_TRANSPORT_CCID_ACTION_POWER_OFF:
		operation = TOKEN_OPERATION_POWER_OFF;
		break;
	default:
		command = &usb_transport_ccid_command[USB_TRANSPORT_CCID_HEADER_SIZE];
		length = usb_transport_ccid_data_length(usb_transport_ccid_command);
		break;
	}

	result = token_submit(TOKEN_TRANSPORT_USB, operation, command, length);
	if (result == 0) {
		usb_transport_ccid_state.submitted = true;
	} else if (result != -EBUSY) {
		usb_transport_ccid_finish(result, 0U);
	} else {
		/* Asked again at the next time extension. */
	}
}

/** @brief Take the answer of the token, once the operation has ended. */
static void usb_transport_ccid_take_answer(void)
{
	size_t length = 0U;
	const int result = token_take_answer(TOKEN_TRANSPORT_USB, usb_transport_ccid_answer,
					     sizeof(usb_transport_ccid_answer), &length);

	if (result == -EAGAIN) {
		return;
	}

	usb_transport_ccid_finish(result, length);
}

/**
 * @brief Announce the command received on usb_transport_event_channel, unless another one was
 * announced less than CONFIG_TESSERA_USB_TRANSPORT_CCID_EVENT_INTERVAL_MS ago.
 *
 * Publishes without waiting, so that the command is not delayed: an event that finds the channel
 * busy or no zbus message buffer is lost, and so is a blink of the indicator. The interval starts
 * again all the same, so that a burst of commands does not try once per command.
 */
static void usb_transport_ccid_announce_command(void)
{
	static const struct usb_transport_event_message event = {
		.event = USB_TRANSPORT_EVENT_CCID_COMMAND,
	};
	const int64_t now_ms = k_uptime_get();
	int result;

	if (now_ms < usb_transport_ccid_next_event_ms) {
		return;
	}

	usb_transport_ccid_next_event_ms =
		now_ms + CONFIG_TESSERA_USB_TRANSPORT_CCID_EVENT_INTERVAL_MS;
	result = zbus_chan_pub(&usb_transport_event_channel, &event, K_NO_WAIT);
	if (result != 0) {
		LOG_DBG("CCID command not announced (%d)", result);
	}
}

/**
 * @brief Handle the command received. Handler of its work item.
 *
 * A command of the host, on a configured interface without a command in flight, is announced
 * first, even if its length is wrong.
 *
 * @param work Unused.
 */
static void usb_transport_ccid_on_message(struct module_runtime_work *work)
{
	enum usb_transport_ccid_action action;
	size_t length = 0U;

	ARG_UNUSED(work);

	if (!atomic_test_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_ENABLED) ||
	    (usb_transport_ccid_state.stage != USB_TRANSPORT_CCID_STAGE_IDLE)) {
		return;
	}

	usb_transport_ccid_announce_command();

	if (atomic_get(&usb_transport_ccid_received) == USB_TRANSPORT_CCID_RECEIVE_BAD_LENGTH) {
		LOG_WRN("CCID command of a wrong length");
		usb_transport_ccid_respond(usb_transport_ccid_slot_reject_length(
			&usb_transport_ccid_state.slot, usb_transport_ccid_command,
			usb_transport_ccid_response));
		return;
	}

	action = usb_transport_ccid_slot_handle(&usb_transport_ccid_state.slot,
						usb_transport_ccid_command,
						usb_transport_ccid_response, &length);
	if (action == USB_TRANSPORT_CCID_ACTION_ANSWER) {
		usb_transport_ccid_respond(length);
		return;
	}

	usb_transport_ccid_state.stage = USB_TRANSPORT_CCID_STAGE_TOKEN;
	usb_transport_ccid_state.action = action;
	usb_transport_ccid_state.submitted = false;
	(void)module_runtime_delayable_work_schedule(
		&usb_transport_ccid_time_extension_work,
		K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_CCID_TIME_EXTENSION_MS));
	usb_transport_ccid_submit();
}

/**
 * @brief Keep the host waiting for the token. Handler of the time extension work item.
 *
 * Also submits the operation again if the token was busy, and takes an answer whose announcement
 * was lost. Only a command APDU gets time extensions: the CCID driver of pcscd takes the first
 * data block after a power on as the answer to reset, and waits for it up to 60 s.
 *
 * @param work Unused.
 */
static void usb_transport_ccid_on_time_extension(struct module_runtime_delayable_work *work)
{
	size_t length;

	ARG_UNUSED(work);

	if (usb_transport_ccid_state.stage != USB_TRANSPORT_CCID_STAGE_TOKEN) {
		return;
	}

	if (usb_transport_ccid_state.submitted) {
		usb_transport_ccid_take_answer();
	} else {
		usb_transport_ccid_submit();
	}

	if (usb_transport_ccid_state.stage != USB_TRANSPORT_CCID_STAGE_TOKEN) {
		return;
	}

	if (usb_transport_ccid_state.action == USB_TRANSPORT_CCID_ACTION_TRANSMIT) {
		length = usb_transport_ccid_slot_write_time_extension(
			&usb_transport_ccid_state.slot, usb_transport_ccid_command,
			usb_transport_ccid_time_extension);
		/* A time extension still in flight is enough: the host has not read it yet. */
		(void)usb_transport_ccid_send(
			&usb_transport_ccid_class,
			usb_transport_ccid_descriptors.bulk_in.bEndpointAddress,
			USB_TRANSPORT_CCID_FLAG_SENDING, usb_transport_ccid_time_extension, length,
			false);
	}

	(void)module_runtime_delayable_work_schedule(
		&usb_transport_ccid_time_extension_work,
		K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_CCID_TIME_EXTENSION_MS));
}

/**
 * @brief A transfer of the bulk IN endpoint has ended. Handler of its work item.
 *
 * After the response, the bulk OUT endpoint waits for the next command. After a time extension,
 * a response written meanwhile leaves.
 *
 * @param work Unused.
 */
static void usb_transport_ccid_on_sent(struct module_runtime_work *work)
{
	ARG_UNUSED(work);

	if (usb_transport_ccid_state.response_sending) {
		usb_transport_ccid_state.response_sending = false;
		usb_transport_ccid_state.stage = USB_TRANSPORT_CCID_STAGE_IDLE;
		atomic_clear_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_HANDLING);
		usb_transport_ccid_arm(&usb_transport_ccid_class);
	} else {
		usb_transport_ccid_send_response();
	}
}

/**
 * @brief A notification of the interrupt IN endpoint has ended. Handler of its work item.
 *
 * @param work Unused.
 */
static void usb_transport_ccid_on_notified(struct module_runtime_work *work)
{
	ARG_UNUSED(work);

	if (usb_transport_ccid_state.notification_pending) {
		usb_transport_ccid_notify();
	}
}

/**
 * @brief Try again the transfers that could not start. Handler of the resume work item.
 *
 * @param work Unused.
 */
static void usb_transport_ccid_on_resume(struct module_runtime_delayable_work *work)
{
	ARG_UNUSED(work);

	if (!atomic_test_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_ENABLED)) {
		return;
	}

	usb_transport_ccid_send_response();
	usb_transport_ccid_arm(&usb_transport_ccid_class);
	if (usb_transport_ccid_state.notification_pending) {
		usb_transport_ccid_notify();
	}
}

/**
 * @brief The host configured the interface: no command, a card not powered, and the presence of
 * the card notified. Handler of its work item.
 *
 * @param work Unused.
 */
static void usb_transport_ccid_on_enabled(struct module_runtime_work *work)
{
	ARG_UNUSED(work);

	usb_transport_ccid_state.stage = USB_TRANSPORT_CCID_STAGE_IDLE;
	usb_transport_ccid_state.submitted = false;
	usb_transport_ccid_state.response_ready = false;
	usb_transport_ccid_state.response_sending = false;
	usb_transport_ccid_state.slot.powered = false;
	usb_transport_ccid_update_session();
	usb_transport_ccid_notify();
	LOG_INF("CCID interface configured, card %s",
		usb_transport_ccid_state.slot.present ? "present" : "absent");
}

/**
 * @brief The configuration of the interface ended: the command is dropped, and the session of the
 * token ends. Handler of its work item.
 *
 * @param work Unused.
 */
static void usb_transport_ccid_on_disabled(struct module_runtime_work *work)
{
	const bool release = (usb_transport_ccid_state.stage == USB_TRANSPORT_CCID_STAGE_TOKEN) ||
			     usb_transport_ccid_state.slot.powered;
	int result;

	ARG_UNUSED(work);

	(void)module_runtime_delayable_work_cancel(&usb_transport_ccid_time_extension_work);
	usb_transport_ccid_state.stage = USB_TRANSPORT_CCID_STAGE_IDLE;
	usb_transport_ccid_state.submitted = false;
	usb_transport_ccid_state.response_ready = false;
	usb_transport_ccid_state.response_sending = false;
	usb_transport_ccid_state.notification_pending = false;
	usb_transport_ccid_state.slot.powered = false;

	if (release) {
		result = token_release(TOKEN_TRANSPORT_USB);
		if (result != 0) {
			LOG_WRN("Token session not released (%d)", result);
		}
	}

	usb_transport_ccid_update_session();
}

/**
 * @brief Follow the state of the token: the card is present while the token is available.
 * Runs on the queue of the USB transport.
 *
 * @param message State of the token.
 */
void usb_transport_ccid_on_token_state(const struct token_state_message *message)
{
	if (!usb_transport_ccid_slot_set_present(&usb_transport_ccid_state.slot,
						 message->available)) {
		return;
	}

	LOG_INF("CCID card %s", message->available ? "inserted" : "removed");
	usb_transport_ccid_update_session();
	if (atomic_test_bit(&usb_transport_ccid_flags, USB_TRANSPORT_CCID_FLAG_ENABLED)) {
		usb_transport_ccid_notify();
	}
}

/**
 * @brief Take the answer that the token announces. Runs on the queue of the USB transport.
 *
 * @param message Event of the token.
 */
void usb_transport_ccid_on_token_event(const struct token_event_message *message)
{
	if ((message->type != TOKEN_EVENT_TYPE_ANSWERED) ||
	    (message->transport != TOKEN_TRANSPORT_USB) ||
	    (usb_transport_ccid_state.stage != USB_TRANSPORT_CCID_STAGE_TOKEN) ||
	    !usb_transport_ccid_state.submitted) {
		return;
	}

	usb_transport_ccid_take_answer();
}

/**
 * @brief Prepare the CCID interface. Called by the init of the module, before the USB device is
 * initialised.
 *
 * Reads the state of the token, published before the module was prepared.
 */
void usb_transport_ccid_init(void)
{
	struct token_state_message token_state;

	module_runtime_work_init(&usb_transport_ccid_message_work,
				 MODULE_RUNTIME_GET(usb_transport), usb_transport_ccid_on_message);
	module_runtime_work_init(&usb_transport_ccid_sent_work, MODULE_RUNTIME_GET(usb_transport),
				 usb_transport_ccid_on_sent);
	module_runtime_work_init(&usb_transport_ccid_notified_work,
				 MODULE_RUNTIME_GET(usb_transport), usb_transport_ccid_on_notified);
	module_runtime_work_init(&usb_transport_ccid_enabled_work,
				 MODULE_RUNTIME_GET(usb_transport), usb_transport_ccid_on_enabled);
	module_runtime_work_init(&usb_transport_ccid_disabled_work,
				 MODULE_RUNTIME_GET(usb_transport), usb_transport_ccid_on_disabled);
	module_runtime_delayable_work_init(&usb_transport_ccid_time_extension_work,
					   MODULE_RUNTIME_GET(usb_transport),
					   usb_transport_ccid_on_time_extension);
	module_runtime_delayable_work_init(&usb_transport_ccid_resume_work,
					   MODULE_RUNTIME_GET(usb_transport),
					   usb_transport_ccid_on_resume);

	usb_transport_ccid_receiver_init(&usb_transport_ccid_receiver, usb_transport_ccid_command,
					 sizeof(usb_transport_ccid_command));

	if (zbus_chan_read(&token_state_channel, &token_state,
			   USB_TRANSPORT_CCID_CHANNEL_TIMEOUT) == 0) {
		(void)usb_transport_ccid_slot_set_present(&usb_transport_ccid_state.slot,
							  token_state.available);
	}
}
