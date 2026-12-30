/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup application
 * @brief Erase of the user data: steps, parts and results shared by the application and the
 * services.
 *
 * The application runs the erase in its Erase state, step by step: it publishes the step on
 * application_state_channel, each service that takes part erases its data and reports the result
 * in its own state channel, and the application goes on once every result is in, or after a
 * timeout.
 *
 * The first step writes a marker in the secure element and the last one removes it. A start-up
 * that finds the marker runs the erase again from its first step: every step can run twice.
 *
 * A part that cannot be erased does not stop the others. The erase ends with a restart when every
 * part is erased, and otherwise goes back to the normal operation, with the failed parts in the
 * application state.
 */

#ifndef TESSERA_USER_DATA_ERASE_H_
#define TESSERA_USER_DATA_ERASE_H_

#include <stdint.h>

#include <zephyr/sys/util.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @addtogroup application
 * @{
 */

/** Step of the erase of the user data. The host reads it: the values are fixed. */
enum user_data_erase_step {
	/** No erase in progress. */
	USER_DATA_ERASE_STEP_NONE = 0,
	/**
	 * The crypto service writes the marker, then erases the public keys and certificates that
	 * it keeps. Without the marker the erase does not start.
	 */
	USER_DATA_ERASE_STEP_BEGIN = 1,
	/** The domain services erase their data. */
	USER_DATA_ERASE_STEP_SERVICES = 2,
	/** The settings storage is erased, and the security event log records the erase. */
	USER_DATA_ERASE_STEP_STORAGE = 3,
	/** The crypto service removes the marker. */
	USER_DATA_ERASE_STEP_END = 4,
	/** Every part is erased: the host can read it for a short time, then the device restarts.
	 */
	USER_DATA_ERASE_STEP_COMPLETED = 5,
};

/** Result of a service in the erase of the user data. */
enum user_data_erase_result {
	/** No result: no erase in progress, or the service has not finished. */
	USER_DATA_ERASE_RESULT_NONE,
	/** The data of the service are erased. */
	USER_DATA_ERASE_RESULT_DONE,
	/** Some data of the service may remain. */
	USER_DATA_ERASE_RESULT_FAILED,
};

/**
 * Part of the erase of the user data: bit of the mask of the failed parts.
 *
 * The host reads the mask, and the security event log keeps it: the values are fixed.
 */
enum user_data_erase_part {
	/** The vCard of the NFC tag. */
	USER_DATA_ERASE_PART_VCARD = 0,
	/** The passwords of the password keyboard. */
	USER_DATA_ERASE_PART_PASSWORDS = 1,
	/** The credentials and the PIN of the security key. */
	USER_DATA_ERASE_PART_SECURITY_KEY = 2,
	/** The keys, the PINs and the data of the OpenPGP card. */
	USER_DATA_ERASE_PART_TOKEN = 3,
	/** The public keys and certificates that the crypto service keeps. */
	USER_DATA_ERASE_PART_KEY_RECORDS = 4,
	/** The settings storage: the parameters, the security event log and the BLE bonds. */
	USER_DATA_ERASE_PART_STORAGE = 5,
	/** The record of the erase in the security event log. No user data remain by it. */
	USER_DATA_ERASE_PART_LOG_RECORD = 6,
	/** The marker: the next start-up erases the user data again. */
	USER_DATA_ERASE_PART_MARKER = 7,
};

/** Mask of the failed parts of an erase that did not start: nothing was erased. */
#define USER_DATA_ERASE_PARTS_ALL ((uint8_t)BIT_MASK(8))

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_USER_DATA_ERASE_H_ */
