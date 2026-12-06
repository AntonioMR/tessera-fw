/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the USB transport module: USB power (VBUS), events of the USB device and published
 * state.
 *
 * The USB device stack is real, on the virtual device controller, and nothing enumerates the
 * device. The tests send the messages of the device stack to the callback that the module
 * registered, as the device stack would, and usbd_enable(), usbd_disable() and
 * usbd_can_detect_vbus() are fakes (linker wrap): the controller reports VBUS, as the nRF52840
 * USBD does. power_report_vbus(), the VBUS report to the power service, is a fake too.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/fff.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/usb/usbd.h>
#include <zephyr/zbus/zbus.h>
#include <zephyr/ztest.h>

#include <tessera/module_runtime.h>
#include <tessera/power.h>
#include <tessera/usb_transport.h>

MODULE_RUNTIME_DECLARE(usb_transport);

/** Longest wait for the module to handle the events sent to it, in milliseconds. */
#define USB_TRANSPORT_TEST_TIMEOUT_MILLISECONDS 1000

/** Configuration value that the host selects. */
#define USB_TRANSPORT_TEST_CONFIGURATION_VALUE 1

FAKE_VALUE_FUNC(int, __wrap_usbd_enable, struct usbd_context *);
FAKE_VALUE_FUNC(int, __wrap_usbd_disable, struct usbd_context *);
FAKE_VALUE_FUNC(bool, __wrap_usbd_can_detect_vbus, struct usbd_context *);
FAKE_VALUE_FUNC(int, __wrap_power_report_vbus, bool);

int __real_usbd_msg_register_cb(struct usbd_context *const context, const usbd_msg_cb_t callback);
int __wrap_usbd_msg_register_cb(struct usbd_context *const context, const usbd_msg_cb_t callback);

/* Message callback registered by the module, and its device context. */
static usbd_msg_cb_t usb_transport_test_callback;
static struct usbd_context *usb_transport_test_context;

/* usbd_enable() calls during the start-up of the module. */
static unsigned int usb_transport_test_enable_calls_at_start;

/* Messages published on usb_transport_state_channel, and the last state. */
static atomic_t usb_transport_test_publications;
static atomic_t usb_transport_test_last_state;

/* Given by the test to end a blocked usbd_enable(). */
static K_SEM_DEFINE(usb_transport_test_enable_release, 0, 1);

/**
 * @brief usbd_enable() that blocks the module queue until the test releases it.
 *
 * @param context Unused.
 *
 * @return 0.
 */
static int usb_transport_test_blocking_enable(struct usbd_context *context)
{
	ARG_UNUSED(context);

	(void)k_sem_take(&usb_transport_test_enable_release, K_SECONDS(2));

	return 0;
}

/**
 * @brief Record the message callback of the module, then register it. Wrap of
 * usbd_msg_register_cb().
 *
 * @param context Device context.
 * @param callback Message callback.
 *
 * @return Result of usbd_msg_register_cb().
 */
int __wrap_usbd_msg_register_cb(struct usbd_context *const context, const usbd_msg_cb_t callback)
{
	usb_transport_test_context = context;
	usb_transport_test_callback = callback;

	return __real_usbd_msg_register_cb(context, callback);
}

/**
 * @brief Count the messages published on usb_transport_state_channel. Synchronous listener.
 *
 * @param channel The state channel.
 */
static void usb_transport_test_on_state(const struct zbus_channel *channel)
{
	const struct usb_transport_state_message *message = zbus_chan_const_msg(channel);

	(void)atomic_inc(&usb_transport_test_publications);
	(void)atomic_set(&usb_transport_test_last_state, (atomic_val_t)message->state);
}

ZBUS_LISTENER_DEFINE(usb_transport_test_state_listener, usb_transport_test_on_state);
ZBUS_CHAN_ADD_OBS(usb_transport_state_channel, usb_transport_test_state_listener, 1);

/**
 * @brief Send a message to the module, as the USB device stack would.
 *
 * @param type Type of the message.
 * @param status Status or value of the message.
 */
static void usb_transport_test_send(enum usbd_msg_type type, int status)
{
	const struct usbd_msg message = {.type = type, .status = status};

	usb_transport_test_callback(usb_transport_test_context, &message);
}

/**
 * @brief Wait until the module has handled every event sent to it.
 *
 * A ping queued behind the events runs after them: the events are handled once the ping ran.
 */
static void usb_transport_test_wait_for_module(void)
{
	const int64_t end = k_uptime_get() + USB_TRANSPORT_TEST_TIMEOUT_MILLISECONDS;
	struct module_runtime_status status;
	int result;

	result = module_runtime_ping(MODULE_RUNTIME_GET(usb_transport));
	zassert_true((result == 0) || (result == -EALREADY), "ping not sent (%d)", result);

	do {
		k_sleep(K_MSEC(1));
		module_runtime_status_get(MODULE_RUNTIME_GET(usb_transport), &status);
	} while (status.ping_pending && (k_uptime_get() < end));

	zassert_false(status.ping_pending, "the module did not handle its events in time");
}

/**
 * @brief Send a message to the module and wait until it has handled it.
 *
 * @param type Type of the message.
 * @param status Status or value of the message.
 */
static void usb_transport_test_handle(enum usbd_msg_type type, int status)
{
	usb_transport_test_send(type, status);
	usb_transport_test_wait_for_module();
}

/**
 * @brief Read the state of the device from usb_transport_state_channel.
 *
 * @return State of the device.
 */
static enum usb_transport_state usb_transport_test_read_state(void)
{
	struct usb_transport_state_message message = {0};

	zassert_ok(zbus_chan_read(&usb_transport_state_channel, &message, K_MSEC(100)));

	return message.state;
}

/** @brief Bring the device to the configured state: VBUS, bus reset, configuration. */
static void usb_transport_test_configure(void)
{
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);
	usb_transport_test_handle(USBD_MSG_RESET, 0);
	usb_transport_test_handle(USBD_MSG_CONFIGURATION, USB_TRANSPORT_TEST_CONFIGURATION_VALUE);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_CONFIGURED);
}

/**
 * @brief Suite setup: start the module once, with a controller that reports VBUS.
 *
 * @return No fixture.
 */
static void *usb_transport_test_setup(void)
{
	int result;

	__wrap_usbd_can_detect_vbus_fake.return_val = true;

	result = module_runtime_prepare(MODULE_RUNTIME_GET(usb_transport));
	__ASSERT(result == 0, "module not prepared (%d)", result);

	result = module_runtime_start(MODULE_RUNTIME_GET(usb_transport), K_SECONDS(1));
	__ASSERT(result == 0, "module not started (%d)", result);

	usb_transport_test_enable_calls_at_start = __wrap_usbd_enable_fake.call_count;

	return NULL;
}

/**
 * @brief Before each test: take the device off the bus, then clear the fakes and the counts.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	RESET_FAKE(__wrap_usbd_enable);
	RESET_FAKE(__wrap_usbd_disable);
	usb_transport_test_handle(USBD_MSG_VBUS_REMOVED, 0);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_DETACHED);

	RESET_FAKE(__wrap_usbd_enable);
	RESET_FAKE(__wrap_usbd_disable);
	RESET_FAKE(__wrap_power_report_vbus);
	(void)atomic_set(&usb_transport_test_publications, 0);
}

ZTEST_SUITE(usb_transport_module, NULL, usb_transport_test_setup, usb_transport_test_before, NULL,
	    NULL);

ZTEST(usb_transport_module, test_device_waits_for_vbus_at_start_up)
{
	zassert_not_null(usb_transport_test_callback, "no message callback registered");
	zassert_equal(usb_transport_test_enable_calls_at_start, 0);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_DETACHED);
}

ZTEST(usb_transport_module, test_vbus_ready_puts_the_device_on_the_bus)
{
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);

	zassert_equal(__wrap_usbd_enable_fake.call_count, 1);
	zassert_equal(__wrap_usbd_enable_fake.arg0_val, usb_transport_test_context);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);
}

ZTEST(usb_transport_module, test_repeated_vbus_ready_enables_the_device_once)
{
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);

	zassert_equal(__wrap_usbd_enable_fake.call_count, 1);
	zassert_equal(atomic_get(&usb_transport_test_publications), 1);
}

ZTEST(usb_transport_module, test_configuration_makes_the_device_configured)
{
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);
	usb_transport_test_handle(USBD_MSG_RESET, 0);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);

	usb_transport_test_handle(USBD_MSG_CONFIGURATION, USB_TRANSPORT_TEST_CONFIGURATION_VALUE);

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_CONFIGURED);
	zassert_equal(atomic_get(&usb_transport_test_last_state), USB_TRANSPORT_STATE_CONFIGURED);
}

ZTEST(usb_transport_module, test_configuration_zero_returns_to_attached)
{
	usb_transport_test_configure();

	usb_transport_test_handle(USBD_MSG_CONFIGURATION, 0);

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);
}

ZTEST(usb_transport_module, test_bus_reset_clears_the_configuration)
{
	usb_transport_test_configure();

	usb_transport_test_handle(USBD_MSG_RESET, 0);

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);
}

ZTEST(usb_transport_module, test_resume_returns_to_the_configuration)
{
	usb_transport_test_configure();

	usb_transport_test_handle(USBD_MSG_SUSPEND, 0);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_SUSPENDED);

	usb_transport_test_handle(USBD_MSG_RESUME, 0);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_CONFIGURED);
}

ZTEST(usb_transport_module, test_resume_without_configuration_returns_to_attached)
{
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);

	usb_transport_test_handle(USBD_MSG_SUSPEND, 0);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_SUSPENDED);

	usb_transport_test_handle(USBD_MSG_RESUME, 0);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);
}

ZTEST(usb_transport_module, test_vbus_removed_takes_the_device_off_the_bus)
{
	usb_transport_test_configure();
	usb_transport_test_handle(USBD_MSG_SUSPEND, 0);

	usb_transport_test_handle(USBD_MSG_VBUS_REMOVED, 0);

	zassert_equal(__wrap_usbd_disable_fake.call_count, 1);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_DETACHED);
}

ZTEST(usb_transport_module, test_device_is_not_configured_after_a_new_vbus)
{
	usb_transport_test_configure();
	usb_transport_test_handle(USBD_MSG_VBUS_REMOVED, 0);

	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);

	zassert_equal(__wrap_usbd_enable_fake.call_count, 2);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);
}

ZTEST(usb_transport_module, test_failed_enable_stays_detached_and_retries)
{
	__wrap_usbd_enable_fake.return_val = -EIO;

	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_DETACHED);

	__wrap_usbd_enable_fake.return_val = 0;
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);

	zassert_equal(__wrap_usbd_enable_fake.call_count, 2);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);
}

ZTEST(usb_transport_module, test_already_enabled_device_is_on_the_bus)
{
	__wrap_usbd_enable_fake.return_val = -EALREADY;

	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);
}

ZTEST(usb_transport_module, test_vbus_events_are_reported_to_the_power_service)
{
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);

	zassert_equal(__wrap_power_report_vbus_fake.call_count, 1);
	zassert_true(__wrap_power_report_vbus_fake.arg0_val);

	usb_transport_test_handle(USBD_MSG_VBUS_REMOVED, 0);

	zassert_equal(__wrap_power_report_vbus_fake.call_count, 2);
	zassert_false(__wrap_power_report_vbus_fake.arg0_val);
}

ZTEST(usb_transport_module, test_vbus_is_reported_when_the_device_cannot_go_on_the_bus)
{
	/* The power source does not depend on the USB device: VBUS is reported anyway. */
	__wrap_usbd_enable_fake.return_val = -EIO;

	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_DETACHED);
	zassert_equal(__wrap_power_report_vbus_fake.call_count, 1);
	zassert_true(__wrap_power_report_vbus_fake.arg0_val);
}

ZTEST(usb_transport_module, test_other_events_are_not_reported_to_the_power_service)
{
	usb_transport_test_configure();
	usb_transport_test_handle(USBD_MSG_SUSPEND, 0);
	usb_transport_test_handle(USBD_MSG_RESUME, 0);

	/* Only the VBUS ready of the configuration. */
	zassert_equal(__wrap_power_report_vbus_fake.call_count, 1);
}

ZTEST(usb_transport_module, test_failed_disable_still_leaves_the_device_detached)
{
	usb_transport_test_configure();
	__wrap_usbd_disable_fake.return_val = -EIO;

	usb_transport_test_handle(USBD_MSG_VBUS_REMOVED, 0);

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_DETACHED);
}

ZTEST(usb_transport_module, test_errors_leave_the_state_unchanged)
{
	usb_transport_test_configure();
	(void)atomic_set(&usb_transport_test_publications, 0);

	usb_transport_test_handle(USBD_MSG_UDC_ERROR, -EIO);
	usb_transport_test_handle(USBD_MSG_STACK_ERROR, -ENOMEM);

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_CONFIGURED);
	zassert_equal(atomic_get(&usb_transport_test_publications), 0);
}

ZTEST(usb_transport_module, test_class_messages_are_ignored)
{
	usb_transport_test_handle(USBD_MSG_VBUS_READY, 0);
	(void)atomic_set(&usb_transport_test_publications, 0);

	usb_transport_test_handle(USBD_MSG_CDC_ACM_CONTROL_LINE_STATE, 0);
	usb_transport_test_handle(USBD_MSG_CDC_ACM_LINE_CODING, 0);

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);
	zassert_equal(atomic_get(&usb_transport_test_publications), 0);
}

ZTEST(usb_transport_module, test_events_beyond_the_message_buffers_are_lost)
{
	/*
	 * usbd_enable() blocks the module queue, so each event sent after VBUS ready keeps a zbus
	 * message buffer. More events than buffers use them all: the configuration that follows
	 * finds no buffer within the channel timeout and is lost.
	 */
	__wrap_usbd_enable_fake.custom_fake = usb_transport_test_blocking_enable;

	usb_transport_test_send(USBD_MSG_VBUS_READY, 0);
	for (int index = 0; index < CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_POOL_SIZE; index++) {
		usb_transport_test_send(USBD_MSG_RESET, 0);
	}
	usb_transport_test_send(USBD_MSG_CONFIGURATION, USB_TRANSPORT_TEST_CONFIGURATION_VALUE);

	k_sem_give(&usb_transport_test_enable_release);
	usb_transport_test_wait_for_module();

	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_ATTACHED);

	/* The buffers are free again: the next configuration is handled. */
	usb_transport_test_handle(USBD_MSG_CONFIGURATION, USB_TRANSPORT_TEST_CONFIGURATION_VALUE);
	zassert_equal(usb_transport_test_read_state(), USB_TRANSPORT_STATE_CONFIGURED);
}
