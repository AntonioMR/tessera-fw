/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: parameter command group of the management interface.
 *
 * The parameter commands list, set and reset the runtime parameters of the settings service. A
 * parameter is named on the interface by its name, which never changes, and the list keeps the
 * order of the parameters, where a new one comes last: a host tool of an earlier firmware still
 * finds the parameters it knows. The service checks the range of a value and writes it to the
 * settings storage after its write delay. Each command waits for the service at most
 * CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS.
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

#include <tessera/settings_service.h>

#include "usb_transport_management.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(usb_transport, CONFIG_TESSERA_USB_TRANSPORT_LOG_LEVEL);

/** Longest wait for the settings service. */
#define USB_TRANSPORT_MANAGEMENT_PARAMETER_TIMEOUT                                                 \
	K_MSEC(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_SERVICE_TIMEOUT_MS)

/** Members of a parameter map: "name", "value", "default", "minimum", "maximum", "stored". */
#define USB_TRANSPORT_MANAGEMENT_PARAMETER_MEMBERS 6U

/**
 * @brief Encode a member of a map with an unsigned integer value.
 *
 * A failure stays in the error state of the encoder, which the command checks once, at the end
 * (usb_transport_management_parameter_result()): the encoder checks the room left on every write.
 *
 * @param state Encoder state, in a map.
 * @param key   Key, a C string.
 * @param value Value.
 */
static void usb_transport_management_parameter_put_uint(zcbor_state_t *state, const char *key,
							uint32_t value)
{
	(void)zcbor_tstr_put_term(state, key, SIZE_MAX);
	(void)zcbor_uint32_put(state, value);
}

/**
 * @brief Result of a command from the error state of the encoder.
 *
 * @param state Encoder state.
 *
 * @retval MGMT_ERR_EOK      Every member was encoded.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer: MCUmgr sends an error
 *                           instead.
 */
static int usb_transport_management_parameter_result(const zcbor_state_t *state)
{
	return (zcbor_peek_error(state) == ZCBOR_SUCCESS) ? MGMT_ERR_EOK : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Encode an error of the parameter group in the response.
 *
 * @param context SMP request and response.
 * @param error Error of the parameter group.
 *
 * @retval MGMT_ERR_EOK      The error is in the response.
 * @retval MGMT_ERR_EMSGSIZE The error does not fit in the response.
 */
static int
usb_transport_management_parameter_reply_error(struct smp_streamer *context,
					       enum usb_transport_management_parameter_error error)
{
	return smp_add_cmd_err(context->writer->zs, USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER,
			       (uint16_t)error)
		       ? MGMT_ERR_EOK
		       : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Encode an error of the settings service in the response.
 *
 * @param context SMP request and response.
 * @param result Negative errno value from the settings service: -EAGAIN, -ENODEV or another.
 *
 * @retval MGMT_ERR_EOK      The error is in the response.
 * @retval MGMT_ERR_EMSGSIZE The error does not fit in the response.
 */
static int usb_transport_management_parameter_reply_result(struct smp_streamer *context, int result)
{
	enum usb_transport_management_parameter_error error;

	switch (result) {
	case -EAGAIN:
		error = USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_BUSY;
		break;
	case -ENODEV:
		error = USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_UNAVAILABLE;
		break;
	default:
		error = USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_UNKNOWN;
		break;
	}

	return usb_transport_management_parameter_reply_error(context, error);
}

/**
 * @brief Parameters command, read: every parameter, with its value, default and range.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer.
 */
static int usb_transport_management_parameter_list(struct smp_streamer *context)
{
	zcbor_state_t *state = context->writer->zs;

	(void)zcbor_tstr_put_lit(state, "parameters");
	(void)zcbor_list_start_encode(state, SETTINGS_SERVICE_PARAMETER_COUNT);
	for (size_t index = 0U; index < (size_t)SETTINGS_SERVICE_PARAMETER_COUNT; index++) {
		const enum settings_service_parameter parameter =
			(enum settings_service_parameter)index;
		const struct settings_service_parameter_information *information =
			settings_service_parameter_information(parameter);

		(void)zcbor_map_start_encode(state, USB_TRANSPORT_MANAGEMENT_PARAMETER_MEMBERS);
		(void)zcbor_tstr_put_lit(state, "name");
		(void)zcbor_tstr_put_term(state, information->name, SIZE_MAX);
		usb_transport_management_parameter_put_uint(
			state, "value", settings_service_parameter_get(parameter));
		usb_transport_management_parameter_put_uint(state, "default",
							    information->default_value);
		usb_transport_management_parameter_put_uint(state, "minimum", information->minimum);
		usb_transport_management_parameter_put_uint(state, "maximum", information->maximum);
		(void)zcbor_tstr_put_lit(state, "stored");
		(void)zcbor_bool_put(state, settings_service_parameter_is_stored(parameter));
		(void)zcbor_map_end_encode(state, USB_TRANSPORT_MANAGEMENT_PARAMETER_MEMBERS);
	}
	(void)zcbor_list_end_encode(state, SETTINGS_SERVICE_PARAMETER_COUNT);

	return usb_transport_management_parameter_result(state);
}

/**
 * @brief Set command, write: set the value of a parameter.
 *
 * Request: {"name": text, "value": uint}. Response: empty on success; a value out of range comes
 * back with the range of the parameter.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty, or a group error.
 * @retval MGMT_ERR_EINVAL   A member is missing or has another type.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_parameter_set(struct smp_streamer *context)
{
	struct zcbor_string name = {0};
	uint32_t value = 0U;
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val request[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("name", zcbor_tstr_decode, &name),
		ZCBOR_MAP_DECODE_KEY_DECODER("value", zcbor_uint32_decode, &value),
	};
	const struct settings_service_parameter_information *information;
	enum settings_service_parameter parameter;
	zcbor_state_t *state = context->writer->zs;
	int result;

	if ((zcbor_map_decode_bulk(context->reader->zs, request, ARRAY_SIZE(request), &decoded) !=
	     0) ||
	    (decoded != ARRAY_SIZE(request))) {
		return MGMT_ERR_EINVAL;
	}

	if (settings_service_parameter_find(name.value, name.len, &parameter) != 0) {
		return usb_transport_management_parameter_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_NO_SUCH_PARAMETER);
	}
	information = settings_service_parameter_information(parameter);

	result = settings_service_parameter_set(parameter, value,
						USB_TRANSPORT_MANAGEMENT_PARAMETER_TIMEOUT);
	if (result == -ERANGE) {
		(void)usb_transport_management_parameter_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_OUT_OF_RANGE);
		usb_transport_management_parameter_put_uint(state, "minimum", information->minimum);
		usb_transport_management_parameter_put_uint(state, "maximum", information->maximum);
		return usb_transport_management_parameter_result(state);
	}
	if (result != 0) {
		LOG_WRN("Parameter %s not set (%d)", information->name, result);
		return usb_transport_management_parameter_reply_result(context, result);
	}

	LOG_INF("Parameter %s set to %u on the management interface", information->name, value);

	return MGMT_ERR_EOK;
}

/**
 * @brief Reset command, write: give a parameter, or every parameter, its default back.
 *
 * Request: {"name": text}, or an empty map for every parameter. Response: empty on success.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded: empty, or a group error.
 * @retval MGMT_ERR_EINVAL   "name" is not a text.
 * @retval MGMT_ERR_EMSGSIZE The group error does not fit in the response.
 */
static int usb_transport_management_parameter_reset(struct smp_streamer *context)
{
	struct zcbor_string name = {0};
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val request[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("name", zcbor_tstr_decode, &name),
	};
	enum settings_service_parameter parameter;
	int result;

	if (zcbor_map_decode_bulk(context->reader->zs, request, ARRAY_SIZE(request), &decoded) !=
	    0) {
		return MGMT_ERR_EINVAL;
	}

	if (decoded == 0U) {
		result = settings_service_parameter_reset_all(
			USB_TRANSPORT_MANAGEMENT_PARAMETER_TIMEOUT);
	} else if (settings_service_parameter_find(name.value, name.len, &parameter) == 0) {
		result = settings_service_parameter_reset(
			parameter, USB_TRANSPORT_MANAGEMENT_PARAMETER_TIMEOUT);
	} else {
		return usb_transport_management_parameter_reply_error(
			context, USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_NO_SUCH_PARAMETER);
	}

	if (result != 0) {
		LOG_WRN("Parameters not reset (%d)", result);
		return usb_transport_management_parameter_reply_result(context, result);
	}

	LOG_INF("Parameter defaults given back on the management interface");

	return MGMT_ERR_EOK;
}

#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
/**
 * @brief Translate an error of the parameter group for a client of the original SMP protocol.
 *
 * @param error Error of the group.
 *
 * @return Generic MCUmgr error.
 */
static int usb_transport_management_parameter_translate_error(uint16_t error)
{
	switch (error) {
	case USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_OK:
		return MGMT_ERR_EOK;
	case USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_NO_SUCH_PARAMETER:
	case USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_OUT_OF_RANGE:
		return MGMT_ERR_EINVAL;
	case USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_BUSY:
		return MGMT_ERR_EBUSY;
	case USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_UNAVAILABLE:
		return MGMT_ERR_EBADSTATE;
	default:
		return MGMT_ERR_EUNKNOWN;
	}
}
#endif

/**
 * Commands of the parameter group, indexed by command. Not formatted by clang-format, which would
 * put each opening brace on a line of its own.
 */
/* clang-format off */
static const struct mgmt_handler usb_transport_management_parameter_handlers[] = {
	[USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_PARAMETERS] = {
		.mh_read = usb_transport_management_parameter_list,
		.mh_write = NULL,
	},
	[USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET] = {
		.mh_read = NULL,
		.mh_write = usb_transport_management_parameter_set,
	},
	[USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET] = {
		.mh_read = NULL,
		.mh_write = usb_transport_management_parameter_reset,
	},
};
/* clang-format on */

/** Parameter command group. */
static struct mgmt_group usb_transport_management_parameter_group = {
	.mg_handlers = usb_transport_management_parameter_handlers,
	.mg_handlers_count = ARRAY_SIZE(usb_transport_management_parameter_handlers),
	.mg_group_id = USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER,
#ifdef CONFIG_MCUMGR_SMP_SUPPORT_ORIGINAL_PROTOCOL
	.mg_translate_error = usb_transport_management_parameter_translate_error,
#endif
};

/** @brief Register the parameter group. Called by MCUmgr at start-up. */
static void usb_transport_management_parameter_register(void)
{
	mgmt_register_group(&usb_transport_management_parameter_group);
}

/** Registration of the parameter group with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_parameter,
		      usb_transport_management_parameter_register);
