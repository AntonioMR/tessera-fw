/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the parameter commands of the management interface (group 106), on the settings
 * service itself, which keeps the values on the flash simulator. Shared support in
 * management_test.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>
#include <zcbor_encode.h>

#include <zephyr/kernel.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>
#include <tessera/test/security_log_reports.h>

#include "management_test.h"
#include "usb_transport_management.h"

/** Longest wait for a request of the settings service. */
#define USB_TRANSPORT_TEST_SETTINGS_TIMEOUT K_SECONDS(1)

/** Length of the names that the decoder keeps, terminator included. */
#define USB_TRANSPORT_TEST_NAME_SIZE 32

MODULE_RUNTIME_DECLARE(settings_service);

/** A parameter of the list response, as decoded by the tests. */
struct usb_transport_test_parameter {
	/** "name", NUL-terminated. */
	char name[USB_TRANSPORT_TEST_NAME_SIZE];
	/** "value". */
	uint32_t value;
	/** "default". */
	uint32_t default_value;
	/** "minimum". */
	uint32_t minimum;
	/** "maximum". */
	uint32_t maximum;
	/** "stored". */
	bool stored;
};

/** List response, as decoded by the tests. */
struct usb_transport_test_parameter_list {
	/** Parameters, the first SETTINGS_SERVICE_PARAMETER_COUNT of them. */
	struct usb_transport_test_parameter parameters[SETTINGS_SERVICE_PARAMETER_COUNT];
	/** Number of parameters in the response. */
	size_t count;
};

/** Response of the last list command. */
static struct usb_transport_test_parameter_list usb_transport_test_parameters;

/**
 * @brief Decode the list of parameters. zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state  Decoder state, at the list.
 * @param result struct usb_transport_test_parameter_list.
 *
 * @retval true  Decoded.
 * @retval false Not a list of parameter maps.
 */
static bool usb_transport_test_decode_parameters(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_parameter_list *list = result;

	if (!zcbor_list_start_decode(state)) {
		return false;
	}
	while (!zcbor_array_at_end(state)) {
		struct usb_transport_test_parameter parameter = {0};
		struct zcbor_string name = {0};
		size_t decoded = 0U;
		struct zcbor_map_decode_key_val map[] = {
			ZCBOR_MAP_DECODE_KEY_DECODER("name", zcbor_tstr_decode, &name),
			ZCBOR_MAP_DECODE_KEY_DECODER("value", zcbor_uint32_decode,
						     &parameter.value),
			ZCBOR_MAP_DECODE_KEY_DECODER("default", zcbor_uint32_decode,
						     &parameter.default_value),
			ZCBOR_MAP_DECODE_KEY_DECODER("minimum", zcbor_uint32_decode,
						     &parameter.minimum),
			ZCBOR_MAP_DECODE_KEY_DECODER("maximum", zcbor_uint32_decode,
						     &parameter.maximum),
			ZCBOR_MAP_DECODE_KEY_DECODER("stored", zcbor_bool_decode,
						     &parameter.stored),
		};

		if ((zcbor_map_decode_bulk(state, map, ARRAY_SIZE(map), &decoded) != 0) ||
		    (decoded != ARRAY_SIZE(map)) || (name.len >= sizeof(parameter.name))) {
			return false;
		}
		memcpy(parameter.name, name.value, name.len);
		if (list->count < ARRAY_SIZE(list->parameters)) {
			list->parameters[list->count] = parameter;
		}
		list->count++;
	}

	return zcbor_list_end_decode(state);
}

/** @brief Send the parameters command and decode the list. */
static void usb_transport_test_parameter_list(void)
{
	zcbor_state_t states[6];
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("parameters", usb_transport_test_decode_parameters,
					     &usb_transport_test_parameters),
	};

	memset(&usb_transport_test_parameters, 0, sizeof(usb_transport_test_parameters));
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER,
					 USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_PARAMETERS);
	usb_transport_test_expect_success();

	zcbor_new_decode_state(states, ARRAY_SIZE(states), usb_transport_test_response.payload,
			       usb_transport_test_response.payload_length, 1, NULL, 0);
	zassert_ok(zcbor_map_decode_bulk(states, map, ARRAY_SIZE(map), &decoded),
		   "response not a parameter map");
	zassert_equal(decoded, 1U, "no parameters in the response");
}

/**
 * @brief Send a write of the parameter group in a version of SMP: set or reset.
 *
 * @param version USB_TRANSPORT_TEST_SMP_VERSION_2 or USB_TRANSPORT_TEST_SMP_ORIGINAL.
 * @param command USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET or _RESET.
 * @param name "name", or NULL to leave it out.
 * @param has_value The request has a "value".
 * @param value "value".
 */
static void usb_transport_test_parameter_write_in_version(uint8_t version, uint8_t command,
							  const char *name, bool has_value,
							  uint32_t value)
{
	static uint8_t payload[USB_TRANSPORT_TEST_PAYLOAD_SIZE_MAX];
	zcbor_state_t states[2];
	bool encoded;

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	encoded = zcbor_map_start_encode(states, 2);
	if (name != NULL) {
		encoded = encoded && zcbor_tstr_put_lit(states, "name") &&
			  zcbor_tstr_put_term(states, name, SIZE_MAX);
	}
	if (has_value) {
		encoded = encoded && zcbor_tstr_put_lit(states, "value") &&
			  zcbor_uint32_put(states, value);
	}
	encoded = encoded && zcbor_map_end_encode(states, 2);
	zassert_true(encoded, "request not encoded");

	usb_transport_test_command_in_version(version, MGMT_OP_WRITE,
					      USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER, command,
					      payload, (size_t)(states[0].payload_mut - payload));
}

/**
 * @brief Send a write of the parameter group in SMP version 2: set or reset.
 *
 * @param command USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET or _RESET.
 * @param name "name", or NULL to leave it out.
 * @param has_value The request has a "value".
 * @param value "value".
 */
static void usb_transport_test_parameter_write(uint8_t command, const char *name, bool has_value,
					       uint32_t value)
{
	usb_transport_test_parameter_write_in_version(USB_TRANSPORT_TEST_SMP_VERSION_2, command,
						      name, has_value, value);
}

/**
 * @brief Send the set command.
 *
 * @param name "name".
 * @param value "value".
 */
static void usb_transport_test_parameter_set(const char *name, uint32_t value)
{
	usb_transport_test_parameter_write(USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET, name,
					   true, value);
}

/**
 * @brief Check that the last response is an error of the parameter group.
 *
 * @param error Expected error.
 */
static void
usb_transport_test_expect_parameter_error(enum usb_transport_management_parameter_error error)
{
	usb_transport_test_expect_group_error(USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER, error);
}

/** Given by the work item that holds the queue of the settings service once it runs. */
static K_SEM_DEFINE(usb_transport_test_settings_held, 0, 1);

/** Given by the test to let the queue of the settings service go on. */
static K_SEM_DEFINE(usb_transport_test_settings_release, 0, 1);

/**
 * @brief Hold the queue of the settings service until the test releases it.
 *
 * @param work Unused.
 */
static void usb_transport_test_hold_settings(struct k_work *work)
{
	ARG_UNUSED(work);

	k_sem_give(&usb_transport_test_settings_held);
	(void)k_sem_take(&usb_transport_test_settings_release, K_FOREVER);
}

/** Work item that holds the queue of the settings service. */
static K_WORK_DEFINE(usb_transport_test_hold_work, usb_transport_test_hold_settings);

/**
 * @brief Make the settings service busy: its queue runs a work item that waits for the test, so
 * the requests of the commands are not run in time.
 */
static void usb_transport_test_make_settings_busy(void)
{
	zassert_true(k_work_submit_to_queue(&MODULE_RUNTIME_GET(settings_service)->record->queue,
					    &usb_transport_test_hold_work) >= 0);
	zassert_ok(
		k_sem_take(&usb_transport_test_settings_held, USB_TRANSPORT_TEST_SETTINGS_TIMEOUT));
}

/** @brief Let the settings service run its pending requests. */
static void usb_transport_test_release_settings(void)
{
	k_sem_give(&usb_transport_test_settings_release);
	zassert_ok(settings_service_flush(USB_TRANSPORT_TEST_SETTINGS_TIMEOUT));
}

/**
 * @brief Suite setup: the shared support, then the settings service, started once.
 *
 * @return No fixture.
 */
static void *usb_transport_test_parameter_setup(void)
{
	(void)usb_transport_test_setup();
	usb_transport_test_start_module(MODULE_RUNTIME_GET(settings_service));

	return NULL;
}

/**
 * @brief Before each test: the shared support (the application in Run), then every parameter at
 * its default, with no event recorded.
 *
 * @param fixture Unused.
 */
static void usb_transport_test_parameter_before(void *fixture)
{
	usb_transport_test_before(fixture);
	zassert_ok(settings_service_parameter_reset_all(USB_TRANSPORT_TEST_SETTINGS_TIMEOUT));
	test_security_log_reports_reset();
}

ZTEST_SUITE(usb_transport_management_parameter, NULL, usb_transport_test_parameter_setup,
	    usb_transport_test_parameter_before, NULL, NULL);

/** @verifies FW-12 */
ZTEST(usb_transport_management_parameter, test_list_gives_every_parameter_in_order)
{
	usb_transport_test_parameter_list();

	zassert_equal(usb_transport_test_parameters.count, SETTINGS_SERVICE_PARAMETER_COUNT);
	for (size_t index = 0U; index < (size_t)SETTINGS_SERVICE_PARAMETER_COUNT; index++) {
		const struct settings_service_parameter_information *information =
			settings_service_parameter_information(
				(enum settings_service_parameter)index);
		const struct usb_transport_test_parameter *parameter =
			&usb_transport_test_parameters.parameters[index];

		zassert_str_equal(parameter->name, information->name);
		zassert_equal(parameter->value, information->default_value);
		zassert_equal(parameter->default_value, information->default_value);
		zassert_equal(parameter->minimum, information->minimum);
		zassert_equal(parameter->maximum, information->maximum);
		zassert_false(parameter->stored);
	}
}

/** @verifies FW-12, FW-25 */
ZTEST(usb_transport_management_parameter, test_set_changes_the_value_and_stores_it)
{
	usb_transport_test_parameter_set("stable_boot_time_s", 120U);
	usb_transport_test_expect_success();

	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME),
		      120U);
	zassert_equal(test_security_log_reports_count_of(
			      SECURITY_LOG_EVENT_PARAMETER_CHANGED,
			      (uint8_t)SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME),
		      1U, "the change is recorded in the security event log");
	usb_transport_test_parameter_list();
	zassert_equal(usb_transport_test_parameters.parameters[1].value, 120U);
	zassert_true(usb_transport_test_parameters.parameters[1].stored);
}

/** @verifies FW-12 */
ZTEST(usb_transport_management_parameter, test_value_out_of_range_comes_back_with_the_range)
{
	uint32_t minimum = 0U;
	uint32_t maximum = 0U;
	zcbor_state_t states[4];
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("minimum", zcbor_uint32_decode, &minimum),
		ZCBOR_MAP_DECODE_KEY_DECODER("maximum", zcbor_uint32_decode, &maximum),
	};

	usb_transport_test_parameter_set("faults_before_quarantine", 11U);

	usb_transport_test_expect_parameter_error(
		USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_OUT_OF_RANGE);
	zcbor_new_decode_state(states, ARRAY_SIZE(states), usb_transport_test_response.payload,
			       usb_transport_test_response.payload_length, 1, NULL, 0);
	zassert_ok(zcbor_map_decode_bulk(states, map, ARRAY_SIZE(map), &decoded));
	zassert_equal(decoded, 2U, "no range in the response");
	zassert_equal(minimum, 2U);
	zassert_equal(maximum, 10U);
	zassert_equal(
		settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_FAULTS_BEFORE_QUARANTINE),
		CONFIG_TESSERA_SETTINGS_SERVICE_FAULTS_BEFORE_QUARANTINE);
}

ZTEST(usb_transport_management_parameter, test_unknown_name_is_refused)
{
	usb_transport_test_parameter_set("faults_before", 3U);
	usb_transport_test_expect_parameter_error(
		USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_NO_SUCH_PARAMETER);

	usb_transport_test_parameter_write(USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET,
					   "faults_before", false, 0U);
	usb_transport_test_expect_parameter_error(
		USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_NO_SUCH_PARAMETER);
}

ZTEST(usb_transport_management_parameter, test_set_without_a_name_or_a_value_is_invalid)
{
	usb_transport_test_parameter_write(USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET,
					   "quiesce_timeout_ms", false, 0U);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	usb_transport_test_parameter_write(USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET, NULL,
					   true, 1000U);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);
}

ZTEST(usb_transport_management_parameter, test_reset_with_a_name_that_is_not_a_text_is_invalid)
{
	static uint8_t payload[16];
	zcbor_state_t states[2];

	zcbor_new_encode_state(states, ARRAY_SIZE(states), payload, sizeof(payload), 0);
	zassert_true(zcbor_map_start_encode(states, 1) && zcbor_tstr_put_lit(states, "name") &&
		     zcbor_uint32_put(states, 5U) && zcbor_map_end_encode(states, 1));
	usb_transport_test_command(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER,
				   USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET, payload,
				   (size_t)(states[0].payload_mut - payload));

	usb_transport_test_expect_result(MGMT_ERR_EINVAL);
}

/** @verifies FW-12 */
ZTEST(usb_transport_management_parameter, test_reset_gives_the_default_back)
{
	usb_transport_test_parameter_set("quiesce_timeout_ms", 4000U);
	usb_transport_test_expect_success();

	usb_transport_test_parameter_write(USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET,
					   "quiesce_timeout_ms", false, 0U);
	usb_transport_test_expect_success();

	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT),
		      CONFIG_TESSERA_SETTINGS_SERVICE_QUIESCE_TIMEOUT_MS);
	zassert_false(
		settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT));
}

ZTEST(usb_transport_management_parameter, test_reset_without_a_name_gives_every_default_back)
{
	usb_transport_test_parameter_set("quiesce_timeout_ms", 4000U);
	usb_transport_test_parameter_set("inactivity_timeout_s", 0U);

	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER,
					 USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET);
	usb_transport_test_expect_success();

	zassert_false(
		settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT));
	zassert_false(settings_service_parameter_is_stored(
		SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT));
}

/** @verifies FW-12, FW-23 */
ZTEST(usb_transport_management_parameter, test_list_in_every_state_and_changes_in_run_only)
{
	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_ERROR);
	usb_transport_test_parameter_list();
	usb_transport_test_parameter_set("stable_boot_time_s", 30U);
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);
	usb_transport_test_command_empty(MGMT_OP_WRITE, USB_TRANSPORT_MANAGEMENT_GROUP_PARAMETER,
					 USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET);
	usb_transport_test_expect_result(MGMT_ERR_EBADSTATE);

	usb_transport_test_set_state(APPLICATION_LIFECYCLE_STATE_REBOOT);
	usb_transport_test_parameter_list();

	zassert_false(
		settings_service_parameter_is_stored(SETTINGS_SERVICE_PARAMETER_STABLE_BOOT_TIME));
}

ZTEST(usb_transport_management_parameter, test_busy_settings_service_is_reported)
{
	usb_transport_test_make_settings_busy();

	usb_transport_test_parameter_set("quiesce_timeout_ms", 3000U);
	usb_transport_test_expect_parameter_error(USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_BUSY);

	/* The set holds the request slot of the service until it runs: the reset gives up. */
	usb_transport_test_parameter_write(USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_RESET,
					   "quiesce_timeout_ms", false, 0U);
	usb_transport_test_expect_parameter_error(USB_TRANSPORT_MANAGEMENT_PARAMETER_ERROR_BUSY);

	/*
	 * The set still runs once the service goes on, and its change is recorded in the security
	 * event log; the reset was never queued.
	 */
	usb_transport_test_release_settings();
	zassert_equal(settings_service_parameter_get(SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT),
		      3000U);
	zassert_equal(test_security_log_reports_count_of(
			      SECURITY_LOG_EVENT_PARAMETER_CHANGED,
			      (uint8_t)SETTINGS_SERVICE_PARAMETER_QUIESCE_TIMEOUT),
		      1U);
}

ZTEST(usb_transport_management_parameter, test_errors_of_the_group_for_an_original_smp_client)
{
	usb_transport_test_parameter_write_in_version(
		USB_TRANSPORT_TEST_SMP_ORIGINAL, USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET,
		"faults_before", true, 3U);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	usb_transport_test_parameter_write_in_version(
		USB_TRANSPORT_TEST_SMP_ORIGINAL, USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET,
		"faults_before_quarantine", true, 11U);
	usb_transport_test_expect_result(MGMT_ERR_EINVAL);

	usb_transport_test_make_settings_busy();
	usb_transport_test_parameter_write_in_version(
		USB_TRANSPORT_TEST_SMP_ORIGINAL, USB_TRANSPORT_MANAGEMENT_PARAMETER_COMMAND_SET,
		"stable_boot_time_s", true, 30U);
	usb_transport_test_expect_result(MGMT_ERR_EBUSY);
	usb_transport_test_release_settings();
}
