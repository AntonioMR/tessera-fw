/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service: the life cycle of the card, and its factory reset.
 *
 * See token_lifecycle.h. Runs on the queue of the token only.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <tessera/security_log.h>

#include "token_area.h"
#include "token_key.h"
#include "token_lifecycle.h"
#include "token_pin.h"
#include "token_store.h"

/**
 * @brief Erase the token of a terminating card, then record it as terminated.
 *
 * @return 0, or an error of the top of token_lifecycle.h: the card then stays terminating.
 */
static int token_lifecycle_erase(void)
{
	uint8_t header[TOKEN_AREA_HEADER_SIZE];
	int result;

	result = token_key_wipe();
	if (result == 0) {
		result = token_pin_destroy_key();
	}
	for (size_t occurrence = 0U; (result == 0) && (occurrence < TOKEN_STORE_CERTIFICATE_COUNT);
	     occurrence++) {
		result = token_store_erase_certificate(occurrence);
	}
	if (result == 0) {
		result = token_store_erase(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_HEADER_SIZE,
					   TOKEN_AREA_SIZE - TOKEN_AREA_HEADER_SIZE);
	}
	if (result == 0) {
		token_area_write_terminated_header(header);
		result = token_store_update(TOKEN_AREA_HEADER_OFFSET, header, sizeof(header));
	}

	return result;
}

/**
 * @brief Erase a terminating card, and record the end of the erase in the security event log.
 *
 * @param step SECURITY_LOG_FACTORY_RESET_ERASED for the erase of a factory reset, or
 *             SECURITY_LOG_FACTORY_RESET_COMPLETED_AFTER_POWER_LOSS for an erase that a power loss
 *             cut.
 *
 * @return 0, also for a card that is not terminating, or an error of the top of this file.
 */
static int token_lifecycle_finish(enum security_log_factory_reset step)
{
	int result;

	if (!token_area_is_terminating(token_store_area())) {
		return 0;
	}

	result = token_lifecycle_erase();
	if (result == 0) {
		security_log_record(SECURITY_LOG_EVENT_FACTORY_RESET, SECURITY_LOG_FUNCTION_TOKEN,
				    step, 0U);
	}

	return result;
}

/**
 * @brief Terminate the card and erase the token.
 *
 * A terminated card only finishes its erase if a power loss cut it. The end of the erase is
 * recorded in the security event log.
 *
 * @return 0 once the card is terminated and erased, -EPERM in the factory state, or an error of
 *         the top of this file: the card then stays terminating, and the next call, resume or
 *         activation finishes the erase.
 */
int token_lifecycle_terminate(void)
{
	static const uint8_t terminating = TOKEN_AREA_LIFE_CYCLE_TERMINATING;
	int result = token_store_load();

	if (result != 0) {
		return result;
	}

	if (token_area_is_factory(token_store_area())) {
		return -EPERM;
	}

	if (!token_area_is_terminated(token_store_area())) {
		result = token_store_update(TOKEN_AREA_HEADER_OFFSET + TOKEN_AREA_LIFE_CYCLE_OFFSET,
					    &terminating, sizeof(terminating));
		if (result != 0) {
			return result;
		}
	}

	return token_lifecycle_finish(SECURITY_LOG_FACTORY_RESET_ERASED);
}

/**
 * @brief Finish the erase of a terminating card: a power loss cut it.
 *
 * The end of a finished erase is recorded in the security event log.
 *
 * @return 0, also when there is nothing to finish or the unit is not paired, or an error of the
 *         top of this file.
 */
int token_lifecycle_resume(void)
{
	const int result = token_store_load();

	if (result == -EPERM) {
		return 0;
	}
	if (result != 0) {
		return result;
	}

	return token_lifecycle_finish(SECURITY_LOG_FACTORY_RESET_COMPLETED_AFTER_POWER_LOSS);
}

/**
 * @brief Bring a terminated card back to its factory state, after its erase is finished.
 *
 * The return of a terminated card to its factory state is recorded in the security event log.
 *
 * @return 0, also without effect for a card that is not terminated, or an error of the top of
 *         this file.
 */
int token_lifecycle_activate(void)
{
	static const uint8_t factory_header[TOKEN_AREA_HEADER_SIZE] = {0};
	int result = token_lifecycle_resume();

	if (result != 0) {
		return result;
	}

	result = token_store_load();
	if (result == -EPERM) {
		return 0;
	}
	if ((result != 0) || !token_area_is_terminated(token_store_area())) {
		return result;
	}

	result = token_store_update(TOKEN_AREA_HEADER_OFFSET, factory_header,
				    sizeof(factory_header));
	if (result == 0) {
		security_log_record(SECURITY_LOG_EVENT_FACTORY_RESET, SECURITY_LOG_FUNCTION_TOKEN,
				    SECURITY_LOG_FACTORY_RESET_ACTIVATED, 0U);
	}

	return result;
}
