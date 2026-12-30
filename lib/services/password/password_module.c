/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service: module, requests, state and listeners.
 *
 * See <tessera/password.h>. The typing is in password_module_typing.c.
 *
 * Everything that touches the password area runs on the module queue: the start-up reading of the
 * slots, the requests of the API (module runtime request slot) and the typing. The service keeps
 * no copy of the slots: it reads their headers from the secure element on every request, and
 * publishes the state from what it read.
 *
 * In the erase of the user data (<tessera/user_data_erase.h>) the service erases every password in
 * the services step, and refuses to write another one until the erase ends.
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

#include <psa/crypto.h>

#include <tessera/application.h>
#include <tessera/crypto_interface.h>
#include <tessera/module_runtime.h>
#include <tessera/password.h>
#include <tessera/security_log.h>
#include <tessera/user_data_erase.h>

#include "password_module.h"
#include "password_slot.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_REGISTER(password, CONFIG_TESSERA_PASSWORD_LOG_LEVEL);

/** Start order of the password keyboard module: a domain service, after the crypto service. */
#define PASSWORD_MODULE_ORDER 230

/** Notification priority of the module listener on each channel. */
#define PASSWORD_MODULE_OBSERVER_PRIORITY 1

/** Longest wait to publish or read a zbus message. */
#define PASSWORD_MODULE_CHANNEL_TIMEOUT K_MSEC(100)

/** Size of the area header and the records together, from the start of the area. */
#define PASSWORD_MODULE_AREA_USED_SIZE                                                             \
	(PASSWORD_SLOT_RECORD_OFFSET(PASSWORD_SLOT_COUNT) - PASSWORD_SLOT_AREA_OFFSET)

BUILD_ASSERT(PASSWORD_MODULE_AREA_USED_SIZE <= TESSERA_CRYPTO_DATA_ZONE_ACCESS_SIZE_MAX,
	     "The password area must be written in one access");
BUILD_ASSERT(PASSWORD_SLOT_AREA_OFFSET + PASSWORD_SLOT_AREA_SIZE <= TESSERA_CRYPTO_DATA_ZONE_1_SIZE,
	     "The password area must fit in its data zone");
BUILD_ASSERT(PASSWORD_SLOT_DATA_ZONE == 1U, "The size check above is for data zone 1");

/** Operation of a request. */
enum password_module_operation {
	/** List the slots: password_list(). */
	PASSWORD_MODULE_OPERATION_LIST,
	/** Write a password: password_write(). */
	PASSWORD_MODULE_OPERATION_WRITE,
	/** Erase a password: password_clear(). */
	PASSWORD_MODULE_OPERATION_CLEAR,
	/** Erase every password: password_clear_all(). */
	PASSWORD_MODULE_OPERATION_CLEAR_ALL,
};

/** The request slot and the data of its request. */
struct password_module_request {
	/** Request slot of the module runtime. */
	struct module_runtime_request request;
	/** Operation. */
	enum password_module_operation operation;
	/** Slot of a write or a clear. */
	uint8_t slot;
	/** Size of the password of a write, in password_module_password. */
	size_t size;
	/** Settings of a write. */
	struct password_slot_settings settings;
	/** Position of the character that fails a write, on -EILSEQ or -ENOTSUP. */
	size_t error_position;
	/** Status of each slot after a list. */
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];
};

static int password_module_init(void);

/** The password keyboard module: not essential. */
MODULE_RUNTIME_DEFINE(password, PASSWORD_MODULE_ORDER, CONFIG_TESSERA_PASSWORD_QUEUE_PRIORITY,
		      CONFIG_TESSERA_PASSWORD_QUEUE_STACK_SIZE, false, password_module_init,
		      CONFIG_TESSERA_PASSWORD_JOB_TIME_LIMIT_MS);

/** The request slot of the module, with the data of its request. */
static struct password_module_request password_module_request;

/** Copy of the password of the request in the slot. Erased when the request ends. */
static uint8_t password_module_password[PASSWORD_SIZE_MAX];

/** Bytes written to the password area: a record, or the whole area. Erased after each write. */
static uint8_t password_module_buffer[PASSWORD_MODULE_AREA_USED_SIZE];

/** Start-up reading of the slots. */
static struct module_runtime_work password_module_startup_work;

/** Update of the typable slots after a change of the trusted phone. */
static struct module_runtime_work password_module_trusted_phone_work;

/** Erases every password in the erase of the user data. */
static struct module_runtime_work password_module_erase_work;

/**
 * Step of the erase of the user data, USER_DATA_ERASE_STEP_NONE outside the Erase state. Used on
 * the module queue only.
 */
static enum user_data_erase_step password_module_erase_step = USER_DATA_ERASE_STEP_NONE;

/** The trusted phone is connected: set by password_module_set_trusted_phone(). */
static atomic_t password_module_trusted_phone;

/**
 * Slots that hold a password that leaves out no character, typed only with the trusted phone.
 * Changed on the module queue only.
 */
static uint8_t password_module_complete_only_slots;

/** State published on password_state_channel. Changed on the module queue only. */
static struct password_state_message password_module_state = {
	.healthy = true,
	.available = false,
	.keyboard_ready = false,
	.typing = false,
	.stored_slots = 0U,
	.typable_slots = 0U,
	.erase_result = USER_DATA_ERASE_RESULT_NONE,
};

/**
 * @brief Erase a buffer that held a password, so that no copy stays in memory.
 *
 * @param buffer Buffer to erase.
 * @param size Size of the buffer in bytes.
 *
 * @internal
 * Volatile accesses: the compiler cannot drop the stores to a buffer that is not used again.
 * @endinternal
 */
void password_module_erase(uint8_t *buffer, size_t size)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0U; index < size; index++) {
		byte[index] = 0U;
	}
}

/**
 * @brief Convert the status of an operation of the secure element to an error number.
 *
 * @param status Status from the crypto interface.
 *
 * @retval 0           PSA_SUCCESS.
 * @retval -EPERM      PSA_ERROR_NOT_PERMITTED: the unit is not paired with the secure element.
 * @retval -ESHUTDOWN  PSA_ERROR_BAD_STATE: the crypto service is stopped.
 * @retval -EIO        Any other status: no answer, corrupted response, not an STSAFE-A120.
 */
static int password_module_error_from_status(psa_status_t status)
{
	switch (status) {
	case PSA_SUCCESS:
		return 0;
	case PSA_ERROR_NOT_PERMITTED:
		return -EPERM;
	case PSA_ERROR_BAD_STATE:
		return -ESHUTDOWN;
	default:
		return -EIO;
	}
}

/**
 * @brief Read bytes of the password data zone.
 *
 * @param offset Offset in the data zone.
 * @param[out] buffer Bytes read.
 * @param size Number of bytes.
 *
 * @retval 0           Success.
 * @retval -EPERM      The unit is not paired with the secure element.
 * @retval -ESHUTDOWN  The crypto service is stopped.
 * @retval -EIO        No answer, corrupted response, not an STSAFE-A120.
 */
int password_module_read(size_t offset, uint8_t *buffer, size_t size)
{
	return password_module_error_from_status(
		tessera_crypto_read_data_zone(PASSWORD_SLOT_DATA_ZONE, offset, buffer, size));
}

/**
 * @brief Write bytes of the password data zone, in one atomic write.
 *
 * @param offset Offset in the data zone.
 * @param data Bytes to write.
 * @param size Number of bytes.
 *
 * @return 0, or an error of password_module_error_from_status().
 */
static int password_module_write_zone(size_t offset, const uint8_t *data, size_t size)
{
	return password_module_error_from_status(
		tessera_crypto_update_data_zone(PASSWORD_SLOT_DATA_ZONE, offset, data, size));
}

/**
 * @brief Get the state of the service.
 *
 * @return State last published, or about to be.
 */
struct password_state_message password_module_get_state(void)
{
	return password_module_state;
}

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 */
void password_module_set_state(const struct password_state_message *state)
{
	int result;

	if ((state->healthy == password_module_state.healthy) &&
	    (state->available == password_module_state.available) &&
	    (state->keyboard_ready == password_module_state.keyboard_ready) &&
	    (state->typing == password_module_state.typing) &&
	    (state->stored_slots == password_module_state.stored_slots) &&
	    (state->typable_slots == password_module_state.typable_slots) &&
	    (state->erase_result == password_module_state.erase_result)) {
		return;
	}

	password_module_state = *state;

	result = zbus_chan_pub(&password_state_channel, &password_module_state,
			       PASSWORD_MODULE_CHANNEL_TIMEOUT);
	if (result != 0) {
		LOG_ERR("Cannot publish the state (%d)", result);
	}
}

/**
 * @brief Record whether the trusted phone is connected over BLE.
 *
 * Until the trusted phone is implemented, nothing in the image calls it: the phone is never
 * connected, and no password is typed complete. The integration tests call it. May be called from
 * any thread.
 *
 * @param connected The trusted phone is connected.
 */
void password_module_set_trusted_phone(bool connected)
{
	atomic_set(&password_module_trusted_phone, connected ? 1 : 0);
	(void)module_runtime_work_submit(&password_module_trusted_phone_work);
}

/**
 * @brief Tell whether the trusted phone is connected.
 *
 * @retval true  It is: the complete passwords may be typed.
 * @retval false It is not.
 */
bool password_module_trusted_phone_connected(void)
{
	return atomic_get(&password_module_trusted_phone) != 0;
}

/**
 * @brief Slots that a password gesture would type, among the slots that hold a password.
 *
 * @param stored_slots Slots that hold a password.
 *
 * @return The stored slots, without those typed only with the trusted phone while it is not
 *         connected.
 */
static uint8_t password_module_typable_slots(uint8_t stored_slots)
{
	if (password_module_trusted_phone_connected()) {
		return stored_slots;
	}

	return stored_slots & (uint8_t)~password_module_complete_only_slots;
}

/**
 * @brief Update the typable slots after a change of the trusted phone. Handler of its work item.
 *
 * @param work Unused.
 */
static void password_module_on_trusted_phone(struct module_runtime_work *work)
{
	struct password_state_message state = password_module_state;

	ARG_UNUSED(work);

	state.typable_slots = password_module_typable_slots(state.stored_slots);
	password_module_set_state(&state);
}

/**
 * @brief Update the state after an access to the secure element that failed.
 *
 * -EPERM and -ESHUTDOWN make the slots unavailable. -EIO and -EBADMSG also clear the health.
 * Other results change nothing.
 *
 * @param result Result of the access.
 */
void password_module_record_failure(int result)
{
	struct password_state_message state = password_module_state;

	switch (result) {
	case -EPERM:
	case -ESHUTDOWN:
		/* Not a fault of the service: the unit is not paired, or the crypto service stops.
		 */
		LOG_WRN("Slots not available (%d)", result);
		break;
	case -EIO:
	case -EBADMSG:
		LOG_ERR("Slots not read (%d)", result);
		state.healthy = false;
		break;
	default:
		return;
	}

	state.available = false;
	state.stored_slots = 0U;
	state.typable_slots = 0U;
	password_module_set_state(&state);
}

/**
 * @brief Read and check the area header.
 *
 * @retval 0        An area of this format.
 * @retval -EBADMSG The area holds data of another format.
 * @return Otherwise an error of password_module_read().
 */
int password_module_check_area(void)
{
	uint8_t header[PASSWORD_SLOT_AREA_HEADER_SIZE];
	int result;

	result = password_module_read(PASSWORD_SLOT_AREA_OFFSET, header, sizeof(header));
	if (result != 0) {
		return result;
	}

	return password_slot_check_area_header(header);
}

/**
 * @brief Read the status of every slot from the headers of their records.
 *
 * Reads the area header and the header of each record, never a password.
 *
 * @param[out] statuses Status of each slot, PASSWORD_SLOT_COUNT entries.
 *
 * @retval 0        Success.
 * @retval -EBADMSG The area holds data of another format, or a record header is not valid.
 * @return Otherwise an error of password_module_read().
 */
static int password_module_read_statuses(struct password_slot_status *statuses)
{
	uint8_t bytes[PASSWORD_SLOT_RECORD_HEADER_SIZE];
	struct password_slot_header header;
	int result;

	result = password_module_check_area();
	if (result != 0) {
		return result;
	}

	for (uint8_t slot = 0U; slot < PASSWORD_SLOT_COUNT; slot++) {
		result = password_module_read(PASSWORD_SLOT_RECORD_OFFSET(slot), bytes,
					      sizeof(bytes));
		if (result == 0) {
			result = password_slot_decode_header(bytes, &header);
		}
		if (result != 0) {
			return result;
		}

		statuses[slot] = (struct password_slot_status){
			.stored = header.stored,
			.settings = header.settings,
		};
	}

	return 0;
}

/**
 * @brief Read the status of every slot and publish the state from it.
 *
 * @param[out] statuses Status of each slot, PASSWORD_SLOT_COUNT entries.
 *
 * @return Result of password_module_read_statuses().
 */
static int password_module_refresh(struct password_slot_status *statuses)
{
	struct password_state_message state = password_module_state;
	int result;

	result = password_module_read_statuses(statuses);
	if (result != 0) {
		password_module_record_failure(result);
		return result;
	}

	state.healthy = true;
	state.available = true;
	state.stored_slots = 0U;
	password_module_complete_only_slots = 0U;
	for (uint8_t slot = 0U; slot < PASSWORD_SLOT_COUNT; slot++) {
		if (statuses[slot].stored) {
			state.stored_slots |= (uint8_t)BIT(slot);
			if (statuses[slot].settings.omitted_count == 0U) {
				password_module_complete_only_slots |= (uint8_t)BIT(slot);
			}
		}
	}
	state.typable_slots = password_module_typable_slots(state.stored_slots);

	password_module_set_state(&state);

	return 0;
}

/**
 * @brief Write the password of the request slot to its slot.
 *
 * @param request Request: slot, size of the password in password_module_password, settings. Gets
 *                the position of the character that fails.
 *
 * @return Result of the write, see password_write().
 */
static int password_module_write_password(struct password_module_request *request)
{
	int result;

	result = password_slot_encode_record(password_module_password, request->size,
					     request->settings, password_module_buffer,
					     &request->error_position);
	if (result != 0) {
		return result;
	}

	result = password_module_check_area();
	if (result == 0) {
		result = password_module_write_zone(PASSWORD_SLOT_RECORD_OFFSET(request->slot),
						    password_module_buffer,
						    PASSWORD_SLOT_RECORD_SIZE);
	}

	if (result == 0) {
		LOG_INF("Password of slot %u written", request->slot);
	} else {
		LOG_WRN("Password of slot %u not written (%d)", request->slot, result);
	}

	return result;
}

/**
 * @brief Erase the password of a slot.
 *
 * @param slot Slot.
 *
 * @return Result of the clear, see password_clear().
 */
static int password_module_clear_password(uint8_t slot)
{
	int result;

	result = password_module_check_area();
	if (result == 0) {
		memset(password_module_buffer, 0, PASSWORD_SLOT_RECORD_SIZE);
		result = password_module_write_zone(PASSWORD_SLOT_RECORD_OFFSET(slot),
						    password_module_buffer,
						    PASSWORD_SLOT_RECORD_SIZE);
	}

	if (result == 0) {
		LOG_INF("Password of slot %u erased", slot);
	} else {
		LOG_WRN("Password of slot %u not erased (%d)", slot, result);
	}

	return result;
}

/**
 * @brief Erase every password and format the area, in one write.
 *
 * @return Result of the write, see password_clear_all().
 */
static int password_module_clear_all(void)
{
	int result;

	memset(password_module_buffer, 0, sizeof(password_module_buffer));
	/* Cannot fail: the buffer exists. */
	(void)password_slot_encode_area_header(password_module_buffer);
	result = password_module_write_zone(PASSWORD_SLOT_AREA_OFFSET, password_module_buffer,
					    sizeof(password_module_buffer));

	if (result == 0) {
		LOG_INF("Every password erased");
	} else {
		LOG_WRN("Passwords not erased (%d)", result);
	}

	return result;
}

/**
 * @brief Record a change of the passwords in the security event log: a password written or
 * cleared, or every password cleared. Never the password.
 *
 * @param request The request that changed them.
 */
static void password_module_record_change(const struct password_module_request *request)
{
	switch (request->operation) {
	case PASSWORD_MODULE_OPERATION_WRITE:
		security_log_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED, request->slot,
				    SECURITY_LOG_CHANGE_WRITTEN, 0U);
		break;
	case PASSWORD_MODULE_OPERATION_CLEAR:
		security_log_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED, request->slot,
				    SECURITY_LOG_CHANGE_ERASED, 0U);
		break;
	case PASSWORD_MODULE_OPERATION_CLEAR_ALL:
		security_log_record(SECURITY_LOG_EVENT_PASSWORD_CHANGED,
				    SECURITY_LOG_DETAIL_ALL_SLOTS, SECURITY_LOG_CHANGE_ERASED, 0U);
		break;
	default:
		break;
	}
}

/**
 * @brief Run the request of the slot. Handler of the request slot.
 *
 * Erases the copy of the password and the written bytes when the request ends, also when its
 * caller gave up. A change of the passwords is recorded in the security event log. No password is
 * written while the user data are being erased: it would stay after the erase.
 *
 * @param request Request slot.
 *
 * @retval -ESHUTDOWN A write during the erase of the user data.
 * @return Otherwise the result of the operation.
 */
static int password_module_handle_request(struct module_runtime_request *request)
{
	struct password_module_request *password_request =
		CONTAINER_OF(request, struct password_module_request, request);
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];
	int result;

	switch (password_request->operation) {
	case PASSWORD_MODULE_OPERATION_LIST:
		result = password_module_refresh(password_request->statuses);
		break;
	case PASSWORD_MODULE_OPERATION_WRITE:
		result = (password_module_erase_step == USER_DATA_ERASE_STEP_NONE)
				 ? password_module_write_password(password_request)
				 : -ESHUTDOWN;
		break;
	case PASSWORD_MODULE_OPERATION_CLEAR:
		result = password_module_clear_password(password_request->slot);
		break;
	case PASSWORD_MODULE_OPERATION_CLEAR_ALL:
		result = password_module_clear_all();
		break;
	default:
		result = -EINVAL;
		break;
	}

	password_module_erase(password_module_password, sizeof(password_module_password));
	password_module_erase(password_module_buffer, sizeof(password_module_buffer));

	/* After a change, the state follows what the secure element holds. */
	if ((result == 0) && (password_request->operation != PASSWORD_MODULE_OPERATION_LIST)) {
		(void)password_module_refresh(statuses);
		password_module_record_change(password_request);
	}

	return result;
}

/**
 * @brief Queue the request of the held slot and wait for its end.
 *
 * The caller holds the slot and has filled the data of the request.
 *
 * @param operation Operation of the request.
 * @param end End of the time the caller waits.
 *
 * @retval true  The request ended: its result is in password_module_request.request.result, and
 *               the caller still holds the slot and releases it.
 * @retval false The caller gave up: the request runs later and releases the slot.
 */
static bool password_module_run_request(enum password_module_operation operation, k_timepoint_t end)
{
	password_module_request.operation = operation;

	return module_runtime_request_run(&password_module_request.request, end,
					  MODULE_RUNTIME_JOB_TIME_LIMIT_DEFAULT) == 0;
}

/**
 * @brief Write a password and its settings to a slot.
 *
 * The password is checked first, without access to the secure element. The record of the slot is
 * then written in one atomic write: the slot holds the new password or the previous one.
 *
 * @param slot Slot, 0 to PASSWORD_SLOT_COUNT - 1.
 * @param password Password in UTF-8.
 * @param size Size of the password in bytes.
 * @param settings Settings of the slot.
 * @param[out] error_position On -EILSEQ or -ENOTSUP, the position of the character that fails,
 *                            from 0. May be NULL.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0         The slot holds the password.
 * @retval -EINVAL   No such slot, no password, or no such layout in the settings.
 * @retval -ENODATA  An empty password.
 * @retval -EMSGSIZE More than PASSWORD_CHARACTERS_MAX characters, or more than
 *                   PASSWORD_SIZE_MAX bytes.
 * @retval -EILSEQ   The password is not well-formed UTF-8.
 * @retval -ENOTSUP  The layout of the settings does not type a character of the password.
 * @retval -ERANGE   The settings leave out as many characters as the password has, or more.
 * @retval <0        See the common errors.
 */
int password_write(uint8_t slot, const uint8_t *password, size_t size,
		   struct password_slot_settings settings, size_t *error_position,
		   k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	if ((slot >= PASSWORD_SLOT_COUNT) || (password == NULL)) {
		return -EINVAL;
	}
	if (size > PASSWORD_SIZE_MAX) {
		return -EMSGSIZE;
	}

	result = module_runtime_request_take(&password_module_request.request, end);
	if (result != 0) {
		return result;
	}

	(void)memcpy(password_module_password, password, size);
	password_module_request.slot = slot;
	password_module_request.size = size;
	password_module_request.settings = settings;
	password_module_request.error_position = 0U;

	if (!password_module_run_request(PASSWORD_MODULE_OPERATION_WRITE, end)) {
		return -EAGAIN;
	}

	result = password_module_request.request.result;
	if (((result == -EILSEQ) || (result == -ENOTSUP)) && (error_position != NULL)) {
		*error_position = password_module_request.error_position;
	}
	module_runtime_request_release(&password_module_request.request);

	return result;
}

/**
 * @brief Erase the password of a slot.
 *
 * @param slot Slot, 0 to PASSWORD_SLOT_COUNT - 1.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       The slot holds no password, also if it held none.
 * @retval -EINVAL No such slot.
 * @retval <0      See the common errors.
 */
int password_clear(uint8_t slot, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	if (slot >= PASSWORD_SLOT_COUNT) {
		return -EINVAL;
	}

	result = module_runtime_request_take(&password_module_request.request, end);
	if (result != 0) {
		return result;
	}

	password_module_request.slot = slot;

	if (!password_module_run_request(PASSWORD_MODULE_OPERATION_CLEAR, end)) {
		return -EAGAIN;
	}

	result = password_module_request.request.result;
	module_runtime_request_release(&password_module_request.request);

	return result;
}

/**
 * @brief Erase every password and format the password area, in one atomic write.
 *
 * Also writes over an area that holds data of another format.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0  No slot holds a password.
 * @retval <0 See the common errors. -EBADMSG does not occur.
 */
int password_clear_all(k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	result = module_runtime_request_take(&password_module_request.request, end);
	if (result != 0) {
		return result;
	}

	if (!password_module_run_request(PASSWORD_MODULE_OPERATION_CLEAR_ALL, end)) {
		return -EAGAIN;
	}

	result = password_module_request.request.result;
	module_runtime_request_release(&password_module_request.request);

	return result;
}

/**
 * @brief List the slots: which ones hold a password, and their settings. Never the passwords.
 *
 * @param[out] statuses Status of each slot, PASSWORD_SLOT_COUNT entries.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0       Success.
 * @retval -EINVAL No output.
 * @retval <0      See the common errors.
 */
int password_list(struct password_slot_status *statuses, k_timeout_t timeout)
{
	const k_timepoint_t end = sys_timepoint_calc(timeout);
	int result;

	if (statuses == NULL) {
		return -EINVAL;
	}

	result = module_runtime_request_take(&password_module_request.request, end);
	if (result != 0) {
		return result;
	}

	if (!password_module_run_request(PASSWORD_MODULE_OPERATION_LIST, end)) {
		return -EAGAIN;
	}

	result = password_module_request.request.result;
	if (result == 0) {
		(void)memcpy(statuses, password_module_request.statuses,
			     sizeof(password_module_request.statuses));
	}
	module_runtime_request_release(&password_module_request.request);

	return result;
}

/**
 * @brief Erase every password in the erase of the user data, and report the result. Handler of the
 * erase work item.
 *
 * Does not read the area first: data of another format are erased too. The state follows what the
 * secure element holds.
 *
 * @param work Unused.
 */
static void password_module_erase_passwords(struct module_runtime_work *work)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];
	struct password_state_message state;
	int result;

	ARG_UNUSED(work);

	/* The application went on without the result. */
	if (password_module_erase_step != USER_DATA_ERASE_STEP_SERVICES) {
		return;
	}

	result = password_module_clear_all();
	if (result == 0) {
		(void)password_module_refresh(statuses);
	} else {
		password_module_record_failure(result);
	}

	state = password_module_state;
	state.erase_result =
		(result == 0) ? USER_DATA_ERASE_RESULT_DONE : USER_DATA_ERASE_RESULT_FAILED;
	password_module_set_state(&state);
}

/**
 * @brief React to the application state in the erase of the user data: erase the passwords in the
 * services step, and forget the result after it.
 *
 * @param message Application state.
 */
static void password_module_on_erase_step(const struct application_state_message *message)
{
	const enum user_data_erase_step step =
		(message->lifecycle_state == APPLICATION_LIFECYCLE_STATE_ERASE)
			? (enum user_data_erase_step)message->user_data_erase_step
			: USER_DATA_ERASE_STEP_NONE;
	struct password_state_message state = password_module_state;

	if (step == password_module_erase_step) {
		return;
	}

	password_module_erase_step = step;
	state.erase_result = USER_DATA_ERASE_RESULT_NONE;
	password_module_set_state(&state);

	if (step == USER_DATA_ERASE_STEP_SERVICES) {
		(void)module_runtime_work_submit(&password_module_erase_work);
	}
}

/**
 * @brief React to the application state: the typing stops outside Run before the erase of the user
 * data starts.
 *
 * @param message Application state.
 */
static void password_module_on_application_state(const struct application_state_message *message)
{
	password_module_typing_on_application_state(message);
	password_module_on_erase_step(message);
}

/**
 * @brief Listener of the observed channels.
 *
 * @param channel Channel of the message.
 * @param message Copy of the message.
 */
static void password_module_on_message(const struct zbus_channel *channel, const void *message)
{
	if (channel == &application_state_channel) {
		password_module_on_application_state(message);
	} else if (channel == &application_event_channel) {
		password_module_typing_on_application_event(message);
	} else {
		LOG_WRN("Message of an unexpected channel");
	}
}

/** Listener of the application state and events, on the queue of the module. */
/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */
MODULE_RUNTIME_LISTENER_DEFINE(password, password_listener, password_module_on_message);

ZBUS_CHAN_ADD_OBS(application_state_channel, password_listener, PASSWORD_MODULE_OBSERVER_PRIORITY);
ZBUS_CHAN_ADD_OBS(application_event_channel, password_listener, PASSWORD_MODULE_OBSERVER_PRIORITY);

/**
 * @brief Start-up reading of the slots. Handler of the start-up work item.
 *
 * @param work Unused.
 */
static void password_module_read_at_startup(struct module_runtime_work *work)
{
	struct password_slot_status statuses[PASSWORD_SLOT_COUNT];

	ARG_UNUSED(work);

	(void)password_module_refresh(statuses);
}

/**
 * @brief Init of the password keyboard module.
 *
 * Registers the keyboard, which the USB transport initialises later. Does not access the secure
 * element, so that the start-up of the badge does not wait for it: the slots are read by the next
 * work item of the module.
 *
 * @retval 0  Success.
 * @retval <0 Error from password_module_typing_init() or module_runtime_work_submit().
 */
static int password_module_init(void)
{
	struct application_state_message application_state;
	int result;

	module_runtime_request_init(&password_module_request.request, MODULE_RUNTIME_GET(password),
				    password_module_handle_request);
	module_runtime_work_init(&password_module_startup_work, MODULE_RUNTIME_GET(password),
				 password_module_read_at_startup);
	module_runtime_work_init(&password_module_trusted_phone_work, MODULE_RUNTIME_GET(password),
				 password_module_on_trusted_phone);
	module_runtime_work_init(&password_module_erase_work, MODULE_RUNTIME_GET(password),
				 password_module_erase_passwords);

	result = password_module_typing_init();
	if (result != 0) {
		LOG_ERR("Keyboard not registered (%d)", result);
		return result;
	}

	if (zbus_chan_read(&application_state_channel, &application_state,
			   PASSWORD_MODULE_CHANNEL_TIMEOUT) == 0) {
		password_module_on_application_state(&application_state);
	}

	result = module_runtime_work_submit(&password_module_startup_work);

	return (result < 0) ? result : 0;
}
