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
 */

#ifndef TESSERA_USER_DATA_ERASE_H_
#define TESSERA_USER_DATA_ERASE_H_

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @addtogroup application
 * @{
 */

/** Step of the erase of the user data. */
enum user_data_erase_step {
	/** No erase in progress. */
	USER_DATA_ERASE_STEP_NONE,
	/**
	 * The crypto service writes the marker, then erases the public keys and certificates that
	 * it keeps. Without the marker the erase does not start.
	 */
	USER_DATA_ERASE_STEP_BEGIN,
	/** The domain services erase their data. */
	USER_DATA_ERASE_STEP_SERVICES,
	/** The settings storage is erased, and the security event log records the erase. */
	USER_DATA_ERASE_STEP_STORAGE,
	/** The crypto service removes the marker. */
	USER_DATA_ERASE_STEP_END,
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

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_USER_DATA_ERASE_H_ */
