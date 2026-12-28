/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the commands of the management interface: shared definitions.
 *
 * The SMP server of MCUmgr is real, on its dummy transport: the tests frame each request as an
 * SMP client does and read the response. The USB transport module runs on the virtual device
 * controller, for its queue, which publishes the requests. The NFC content and password keyboard
 * services are fakes.
 */

#ifndef MANAGEMENT_TEST_H_
#define MANAGEMENT_TEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/fff.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/nfc.h>
#include <tessera/password.h>
#include <tessera/token.h>
#include <tessera/usb_transport.h>

#include "usb_transport_management.h"

DECLARE_FAKE_VALUE_FUNC(int, nfc_write_vcard, const uint8_t *, size_t, k_timeout_t);
DECLARE_FAKE_VALUE_FUNC(int, nfc_read_vcard, uint8_t *, size_t, size_t *, k_timeout_t);
DECLARE_FAKE_VALUE_FUNC(int, password_write, uint8_t, const uint8_t *, size_t,
			struct password_slot_settings, size_t *, k_timeout_t);
DECLARE_FAKE_VALUE_FUNC(int, password_clear, uint8_t, k_timeout_t);
DECLARE_FAKE_VALUE_FUNC(int, password_clear_all, k_timeout_t);
DECLARE_FAKE_VALUE_FUNC(int, password_list, struct password_slot_status *, k_timeout_t);
DECLARE_FAKE_VALUE_FUNC(int, token_request_setup, const struct token_setup_pins *, enum token_pin *,
			k_timeout_t);
DECLARE_FAKE_VALUE_FUNC(int, token_read_setup, struct token_setup_state *, k_timeout_t);

/** Size of the SMP header. */
/** Longest wait for the USB transport to announce or withdraw a request. */
#define USB_TRANSPORT_TEST_ANNOUNCE_WAIT_MS 500

/** Step of the wait for the USB transport. */
#define USB_TRANSPORT_TEST_ANNOUNCE_STEP K_MSEC(10)

#define USB_TRANSPORT_TEST_HEADER_SIZE 8U

/** Version field of the SMP header for the SMP version 2 protocol, in the operation byte. */
#define USB_TRANSPORT_TEST_SMP_VERSION_2 (1U << 3)

/** Largest CBOR payload of a request in these tests. */
#define USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX 600U

/** Longest wait for a response, in seconds. */
#define USB_TRANSPORT_TEST_RESPONSE_WAIT_SECONDS 2U

/**
 * Wait after the first line of a response: the dummy transport signals the end of a line, and
 * the server then sends the next lines.
 */
#define USB_TRANSPORT_TEST_RESPONSE_SETTLE K_MSEC(50)

/** Longest wait for a request published for the application. */
#define USB_TRANSPORT_TEST_REQUEST_WAIT                                                            \
	K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS + 500)

/** Version field of an SMP request of the original protocol (SMP version 1 of the clients). */
#define USB_TRANSPORT_TEST_SMP_ORIGINAL 0U

/** Message of the echo tests. */
#define USB_TRANSPORT_TEST_ECHO "tessera"

/** A slot of the response of the password slots command. */
struct usb_transport_test_slot {
	/** "stored". */
	bool stored;
	/** "layout". */
	uint32_t layout;
	/** "omitted". */
	uint32_t omitted;
	/** "enter". */
	bool enter;
};

/** Response to a command, as decoded by the test client. */
struct usb_transport_test_response {
	/** Operation of the response header. */
	uint8_t operation;
	/** Group of the response header. */
	uint16_t group;
	/** Command of the response header. */
	uint8_t command;
	/** The response has a generic MCUmgr error ("rc"). */
	bool has_result;
	/** Generic MCUmgr error. */
	int32_t result;
	/** The response has a group error ("err"). */
	bool has_group_error;
	/** Group of the group error. */
	uint32_t error_group;
	/** Group error. */
	uint32_t error;
	/** The response has a vCard ("vcard"). */
	bool has_vcard;
	/** vCard. */
	uint8_t vcard[NFC_VCARD_SIZE_MAX];
	/** Length of the vCard. */
	size_t vcard_length;
	/** The response has an echo ("r"). */
	bool has_echo;
	/** Echo, NUL-terminated. */
	char echo[32];
	/** The response has the buffer size of MCUmgr ("buf_size"). */
	bool has_buffer_size;
	/** Buffer size of MCUmgr. */
	uint32_t buffer_size;
	/** The response has password slots ("slots"). */
	bool has_slots;
	/** Number of slots in the response. */
	size_t slot_count;
	/** Slots, the first PASSWORD_SLOT_COUNT of them. */
	struct usb_transport_test_slot slots[PASSWORD_SLOT_COUNT];
	/** The response has the position of a refused character ("position"). */
	bool has_position;
	/** Position of the refused character. */
	uint32_t position;
	/** The response tells whether the upload window is open ("open"). */
	bool has_open;
	/** The upload window is open. */
	bool open;
	/** The response has the status of the upload window request ("request"). */
	bool has_request_status;
	/** Status of the upload window request. */
	uint32_t request_status;
	/** The response tells whether the card is in its factory state ("factory"). */
	bool has_factory;
	/** The card is in its factory state. */
	bool factory;
	/** The response names a PIN ("pin"). */
	bool has_pin;
	/** Name of the PIN, NUL-terminated. */
	char pin[8];
	/** The response has the offset of an image upload ("off"). */
	bool has_offset;
	/** Offset of an image upload: the bytes received. */
	uint32_t offset;
	/** CBOR map of the response, for the tests that decode it themselves. */
	uint8_t payload[USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX];
	/** Length of the CBOR map of the response. */
	size_t payload_length;
};

/** Length of the small vCard of the tests, without its string terminator. */
#define USB_TRANSPORT_TEST_VCARD_LENGTH 54U

/** A small vCard, a C string. */
extern const uint8_t usb_transport_test_vcard[USB_TRANSPORT_TEST_VCARD_LENGTH + 1U];

/** Response of the last command. */
extern struct usb_transport_test_response usb_transport_test_response;

/** Requests published on management_request_channel: count, last one and its time. */
extern atomic_t usb_transport_test_request_count;
extern atomic_t usb_transport_test_last_request;
extern atomic_t usb_transport_test_last_request_time;

/** vCard written through the fake of nfc_write_vcard(). */
extern uint8_t usb_transport_test_written_vcard[NFC_VCARD_SIZE_MAX];
extern size_t usb_transport_test_written_length;
extern bool usb_transport_test_written_null;

/** vCard returned by the fake of nfc_read_vcard(). */
extern const uint8_t *usb_transport_test_stored_vcard;
extern size_t usb_transport_test_stored_length;

/** Password written through the fake of password_write(). */
extern uint8_t usb_transport_test_written_password[PASSWORD_SIZE_MAX];
extern size_t usb_transport_test_written_password_size;

/** Slots returned by the fake of password_list(). */
extern struct password_slot_status usb_transport_test_stored_slots[PASSWORD_SLOT_COUNT];

/**
 * @brief Publish the lifecycle state of the application.
 *
 * @param state Lifecycle state.
 */
void usb_transport_test_set_state(enum application_lifecycle_state state);

/**
 * @brief Publish the state of the application in Run, with a pending confirmation and the
 * access window of the tests.
 *
 * @param request Request of the pending confirmation of the USB transport, NONE without one.
 * @param access_open The access window is open.
 */
void usb_transport_test_set_access_state(enum application_confirmation_request request,
					 bool access_open);

/**
 * @brief Send a command as an SMP client (SMP version 2) and decode its response.
 *
 * @param operation MGMT_OP_READ or MGMT_OP_WRITE.
 * @param group Command group.
 * @param command Command in the group.
 * @param payload CBOR map of the request.
 * @param payload_length Length of the map.
 */
void usb_transport_test_command(uint8_t operation, uint16_t group, uint8_t command,
				const uint8_t *payload, size_t payload_length);

/**
 * @brief Send a command in a version of SMP and decode its response.
 *
 * @param version USB_TRANSPORT_TEST_SMP_VERSION_2, or USB_TRANSPORT_TEST_SMP_ORIGINAL for a client
 *                of the original protocol, which gets the error of a group as a generic MCUmgr
 *                error.
 * @param operation MGMT_OP_READ or MGMT_OP_WRITE.
 * @param group Command group.
 * @param command Command in the group.
 * @param payload CBOR map of the request.
 * @param payload_length Length of the map.
 */
void usb_transport_test_command_in_version(uint8_t version, uint8_t operation, uint16_t group,
					   uint8_t command, const uint8_t *payload,
					   size_t payload_length);

/**
 * @brief Send a command with an empty map.
 *
 * @param operation MGMT_OP_READ or MGMT_OP_WRITE.
 * @param group Command group.
 * @param command Command in the group.
 */
void usb_transport_test_command_empty(uint8_t operation, uint16_t group, uint8_t command);

/** @brief Send the echo command of the OS group with USB_TRANSPORT_TEST_ECHO. */
void usb_transport_test_echo(void);

/**
 * @brief Send the vCard write command.
 *
 * @param vcard vCard.
 * @param length Length of the vCard, 0 to erase it.
 */
void usb_transport_test_write(const uint8_t *vcard, size_t length);

/** @brief Send the vCard read command. */
void usb_transport_test_read(void);

/** @brief Send the bootloader command of the system group. */
void usb_transport_test_bootloader(void);

/** @brief Send the reset command of the OS group. */
void usb_transport_test_reset(void);

/** @brief Check that the last response is a success: no error of any kind. */
void usb_transport_test_expect_success(void);

/**
 * @brief Check that the last response is a generic MCUmgr error.
 *
 * @param result Expected error.
 */
void usb_transport_test_expect_result(int32_t result);

/**
 * @brief Check that the last response is an error of a group.
 *
 * @param group Group of the error.
 * @param error Expected error.
 */
void usb_transport_test_expect_group_error(uint16_t group, uint32_t error);

/**
 * @brief Check that the last response is an error of the vCard group.
 *
 * @param error Expected error.
 */
void usb_transport_test_expect_vcard_error(enum usb_transport_management_vcard_error error);

/**
 * @brief Wait for one request for the application.
 *
 * @param request Expected request.
 */
void usb_transport_test_expect_request(enum management_request request);

/** @brief Check that no request for the application is published. */
void usb_transport_test_expect_no_request(void);

/**
 * @brief Wait until the USB transport announces a request on usb_transport_state_channel.
 *
 * @param request Expected request, APPLICATION_CONFIRMATION_REQUEST_NONE for none.
 *
 * @retval true  The request is announced.
 * @retval false Not within USB_TRANSPORT_TEST_ANNOUNCE_WAIT_MS.
 */
bool usb_transport_test_wait_for_announcement(enum application_confirmation_request request);

/**
 * @brief Suite setup: start the USB transport module, for its queue, and the dummy transport.
 *
 * @return No fixture.
 */
void *usb_transport_test_setup(void);

/**
 * @brief Prepare and start a module of the tests, once for every suite that needs it.
 *
 * @param module The module: nothing if it is already initialised.
 */
void usb_transport_test_start_module(const struct module_runtime_module *module);

/**
 * @brief Before each test: application in Run, fakes and records cleared.
 *
 * @param fixture Unused.
 */
void usb_transport_test_before(void *fixture);

#endif /* MANAGEMENT_TEST_H_ */
