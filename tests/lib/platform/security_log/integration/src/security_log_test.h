/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the security event log: common setup and helpers.
 */

#ifndef SECURITY_LOG_TEST_H_
#define SECURITY_LOG_TEST_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>

#include <tessera/application.h>
#include <tessera/security_log.h>

/** Longest wait for a request of the log. */
#define SECURITY_LOG_TEST_TIMEOUT K_SECONDS(1)

/** Time for the log to handle a report or a state, without a wait for tokens, in milliseconds. */
#define SECURITY_LOG_TEST_HANDLING_MS 20U

/** Time for the log to handle a report or a state, without a wait for tokens. */
#define SECURITY_LOG_TEST_HANDLING_TIME K_MSEC(SECURITY_LOG_TEST_HANDLING_MS)

/** Time after which a merged count is written: the merge interval and a margin. */
#define SECURITY_LOG_TEST_AFTER_MERGE_INTERVAL                                                     \
	K_MSEC(CONFIG_TESSERA_SECURITY_LOG_MERGE_WRITE_INTERVAL_MS + 100)

/** Time after which the bucket has gained a token: the refill time and a margin. */
#define SECURITY_LOG_TEST_AFTER_REFILL K_MSEC(CONFIG_TESSERA_SECURITY_LOG_BUCKET_REFILL_MS + 100)

/** State of the log right after its start, before the application publishes a state. */
extern struct security_log_state_message security_log_test_state_at_start;

/** Number of the next writes of the storage (settings_save_one()) that fail with -EIO. */
extern atomic_t security_log_test_failing_writes;

/** Set to 1 by a test: the next erase of the flash (flash_area_erase()) fails with -EIO. */
extern atomic_t security_log_test_failing_erases;

/**
 * @brief Publish an application state, and leave the services the time to handle it.
 *
 * @param lifecycle_state Lifecycle state.
 * @param image_in_test_mode The image is in test mode (Init only).
 */
void security_log_test_publish_application_state(enum application_lifecycle_state lifecycle_state,
						 bool image_in_test_mode);

/**
 * @brief Read the state of the log.
 *
 * @return The state on security_log_state_channel.
 */
struct security_log_state_message security_log_test_read_state(void);

/**
 * @brief Record an event, and leave the log the time to handle it.
 *
 * @param type Type.
 * @param detail Detail.
 * @param value First value.
 * @param value2 Second value.
 */
void security_log_test_record(enum security_log_event_type type, uint8_t detail, uint32_t value,
			      uint32_t value2);

/**
 * @brief Sequence number of the latest event of the log.
 *
 * @return The latest sequence number, 0 for an empty log.
 */
uint32_t security_log_test_latest(void);

/**
 * @brief Read an event through the API of the log.
 *
 * @param sequence Sequence number.
 * @param[out] event The event.
 *
 * @retval 0       Success.
 * @retval -ENOENT The log has no such event.
 */
int security_log_test_read_event(uint32_t sequence, struct security_log_event *event);

/**
 * @brief Read an event directly from the storage, without the log.
 *
 * @param sequence Sequence number.
 * @param[out] event The event.
 *
 * @retval 0       Success.
 * @retval -ENOENT The storage does not hold it.
 */
int security_log_test_stored_event(uint32_t sequence, struct security_log_event *event);

/**
 * @brief Check that two firmware records hold the same values, field by field: a record has
 * padding.
 *
 * @param actual Record read.
 * @param expected Record expected.
 */
void security_log_test_assert_firmware(const struct security_log_firmware *actual,
				       const struct security_log_firmware *expected);

#endif /* SECURITY_LOG_TEST_H_ */
