/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: token command group of the management interface.
 *
 * The token commands serve the first use of the OpenPGP card, which has no default PIN: the state
 * read tells whether the card is in its factory state, and the setup write gives its first PINs
 * to the token service. The token asks the user to confirm the setup on a button; the response
 * does not wait for the user, and the host reads the state until the request ends. Each command
 * waits for the token at most CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS.
 *
 * The PINs cross the management interface in plaintext, once, in the setup request.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>
#include <zcbor_encode.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/mgmt/mcumgr/mgmt/handlers.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/mgmt/mcumgr/smp/smp.h>
#include <zephyr/sys/util.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/token.h>

#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

/** Longest wait for the token service. */
#define USB_TRANSPORT_MANAGEMENT_TOKEN_TIMEOUT                                                     \
	K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS)

/**
 * @brief Error of the token group for an error of the token service.
 *
 * @param error Negative errno value from a function of <tessera/token.h>.
 *
 * @return Error of the token group.
 */
static enum usb_transport_management_token_error usb_transport_management_token_error(int error)
{
	switch (error) {
	case -EBUSY:
	case -EAGAIN:
		return USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_BUSY;
	case -ENODEV:
	case -ESHUTDOWN:
		return USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_UNAVAILABLE;
	case -EPERM:
		return USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_NOT_PAIRED;
	case -EIO:
		return USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_SECURE_ELEMENT;
	case -EALREADY:
		return USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_NOT_FACTORY;
	case -ERANGE:
		return USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_INVALID_PIN;
	case -EBADMSG:
		return USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_INVALID_AREA;
	default:
		return USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_UNKNOWN;
	}
}

/**
 * @brief Name of a PIN in the requests and responses of the token group.
 *
 * @param pin PIN.
 *
 * @return "pw1", "pw3" or "rc".
 */
static const char *usb_transport_management_token_pin_name(enum token_pin pin)
{
	switch (pin) {
	case TOKEN_PIN_USER:
		return "pw1";
	case TOKEN_PIN_ADMIN:
		return "pw3";
	default:
		return "rc";
	}
}

/**
 * @brief Encode an error of the token service in the response, with the name of the PIN whose
 * length is out of range.
 *
 * @param context SMP request and response.
 * @param result Negative errno value from the token service.
 * @param invalid_pin The PIN out of range, for -ERANGE.
 *
 * @retval MGMT_ERR_EOK      The error is in the response.
 * @retval MGMT_ERR_EMSGSIZE The error does not fit in the response.
 */
static int usb_transport_management_token_reply_result(struct smp_streamer *context, int result,
						       enum token_pin invalid_pin)
{
	zcbor_state_t *state = context->writer->zs;
	bool encoded = smp_add_cmd_err(state, USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN,
				       (uint16_t)usb_transport_management_token_error(result));

	if (encoded && (result == -ERANGE)) {
		encoded = zcbor_tstr_put_lit(state, "pin") &&
			  zcbor_tstr_put_term(state,
					      usb_transport_management_token_pin_name(invalid_pin),
					      sizeof("pw1"));
	}

	return encoded ? MGMT_ERR_EOK : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief State command, read: the factory state of the card and the status of the last setup.
 *
 * Response: {"factory": bool, "request": uint}.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: the state, or a group error.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer.
 */
static int usb_transport_management_token_state(struct smp_streamer *context)
{
	struct token_setup_state setup_state;
	zcbor_state_t *state = context->writer->zs;
	int result;

	result = token_read_setup(&setup_state, USB_TRANSPORT_MANAGEMENT_TOKEN_TIMEOUT);
	if (result != 0) {
		LOG_WRN("Token state not read (%d)", result);
		return usb_transport_management_token_reply_result(context, result,
								   TOKEN_PIN_COUNT);
	}

	return (zcbor_tstr_put_lit(state, "factory") &&
		zcbor_bool_put(state, setup_state.factory) &&
		zcbor_tstr_put_lit(state, "request") &&
		zcbor_uint32_put(state, (uint32_t)setup_state.status))
		       ? MGMT_ERR_EOK
		       : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Setup command, write: give the first PINs to the token, which asks the user.
 *
 * Request: {"pw1": text, "pw3": text, "rc": text}, "rc" optional. Response: empty when the
 * request waits for the user.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty, or a group error.
 * @retval MGMT_ERR_EINVAL   A PIN is missing or has another type.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_token_setup(struct smp_streamer *context)
{
	struct zcbor_string user_pin = {0};
	struct zcbor_string admin_pin = {0};
	struct zcbor_string resetting_code = {0};
	enum token_pin invalid_pin = TOKEN_PIN_COUNT;
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val request[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("pw1", zcbor_tstr_decode, &user_pin),
		ZCBOR_MAP_DECODE_KEY_DECODER("pw3", zcbor_tstr_decode, &admin_pin),
		ZCBOR_MAP_DECODE_KEY_DECODER("rc", zcbor_tstr_decode, &resetting_code),
	};
	struct token_setup_pins pins;
	int result;

	if ((zcbor_map_decode_bulk(context->reader->zs, request, ARRAY_SIZE(request), &decoded) !=
	     0) ||
	    !zcbor_map_decode_bulk_key_found(request, ARRAY_SIZE(request), "pw1") ||
	    !zcbor_map_decode_bulk_key_found(request, ARRAY_SIZE(request), "pw3")) {
		return MGMT_ERR_EINVAL;
	}

	pins = (struct token_setup_pins){
		.user_pin = user_pin.value,
		.user_pin_length = user_pin.len,
		.admin_pin = admin_pin.value,
		.admin_pin_length = admin_pin.len,
		.resetting_code = resetting_code.value,
		.resetting_code_length = resetting_code.len,
	};

	result = token_request_setup(&pins, &invalid_pin, USB_TRANSPORT_MANAGEMENT_TOKEN_TIMEOUT);
	if (result != 0) {
		LOG_WRN("Token setup not asked (%d)", result);
		return usb_transport_management_token_reply_result(context, result, invalid_pin);
	}

	LOG_INF("Token setup asked on the management interface");

	return MGMT_ERR_EOK;
}

#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
/**
 * @brief Translate an error of the token group for a client of the original SMP protocol.
 *
 * @param error Error of the group.
 *
 * @return Generic MCUmgr error.
 */
static int usb_transport_management_token_translate_error(uint16_t error)
{
	switch (error) {
	case USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_OK:
		return MGMT_ERR_EOK;
	case USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_INVALID_PIN:
		return MGMT_ERR_EINVAL;
	case USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_BUSY:
		return MGMT_ERR_EBUSY;
	case USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_UNAVAILABLE:
	case USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_NOT_PAIRED:
	case USB_TRANSPORT_MANAGEMENT_TOKEN_ERROR_NOT_FACTORY:
		return MGMT_ERR_EBADSTATE;
	default:
		return MGMT_ERR_EUNKNOWN;
	}
}
#endif

/**
 * Commands of the token group, indexed by command. Not formatted by clang-format, which would put
 * each opening brace on a line of its own.
 */
/* clang-format off */
static const struct mgmt_handler usb_transport_management_token_handlers[] = {
	[USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_STATE] = {
		.mh_read = usb_transport_management_token_state,
		.mh_write = NULL,
	},
	[USB_TRANSPORT_MANAGEMENT_TOKEN_COMMAND_SETUP] = {
		.mh_read = NULL,
		.mh_write = usb_transport_management_token_setup,
	},
};
/* clang-format on */

/** Token command group. */
static struct mgmt_group usb_transport_management_token_group = {
	.mg_handlers = usb_transport_management_token_handlers,
	.mg_handlers_count = ARRAY_SIZE(usb_transport_management_token_handlers),
	.mg_group_id = USB_TRANSPORT_MANAGEMENT_GROUP_TOKEN,
#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
	.mg_translate_error = usb_transport_management_token_translate_error,
#endif
};

/** @brief Register the token group. Called by MCUmgr at start-up. */
static void usb_transport_management_token_register(void)
{
	mgmt_register_group(&usb_transport_management_token_group);
}

/** Registration of the token group with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_token, usb_transport_management_token_register);
