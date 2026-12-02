/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the PINs of the card and the OpenPGP area in the secure
 * element, on a fake of the cryptographic interface.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/token.h>

#include "fake_crypto.h"
#include "token_area.h"
#include "token_pin.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN      "123456"
#define TEST_ADMIN_PIN     "12345678"
#define TEST_RESETTING_PIN "87654321"

/* Length of a PIN of the tests. */
#define TEST_LENGTH(pin) (sizeof(pin) - 1U)

/**
 * @brief Set the first PINs: the user and admin PINs of the tests, with or without the resetting
 * code. The area is read first, as the module does to check the factory state.
 *
 * @param with_resetting_code Set the resetting code too.
 *
 * @return Result of token_pin_set_up().
 */
static int test_set_up(bool with_resetting_code)
{
	const struct token_setup_pins pins = {
		.user_pin = (const uint8_t *)TEST_USER_PIN,
		.user_pin_length = TEST_LENGTH(TEST_USER_PIN),
		.admin_pin = (const uint8_t *)TEST_ADMIN_PIN,
		.admin_pin_length = TEST_LENGTH(TEST_ADMIN_PIN),
		.resetting_code = with_resetting_code ? (const uint8_t *)TEST_RESETTING_PIN : NULL,
		.resetting_code_length = with_resetting_code ? TEST_LENGTH(TEST_RESETTING_PIN) : 0U,
	};

	zassert_ok(token_store_load());

	return token_pin_set_up(&pins);
}

/**
 * @brief Present a PIN given as text.
 *
 * @param pin PIN.
 * @param value PIN presented.
 * @param[out] outcome Outcome.
 *
 * @return Result of token_pin_present().
 */
static int test_present(enum token_pin pin, const char *value, enum token_pin_outcome *outcome)
{
	return token_pin_present(pin, (const uint8_t *)value, strlen(value), outcome);
}

/**
 * @brief A byte of the OpenPGP area as the secure element holds it.
 *
 * @param offset Offset in the area.
 *
 * @return The byte.
 */
static uint8_t test_stored_byte(size_t offset)
{
	return fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET + offset];
}

/**
 * @brief Wrong presentations of a PIN as the secure element holds them.
 *
 * @param pin PIN.
 *
 * @return Count.
 */
static uint8_t test_stored_failures(enum token_pin pin)
{
	return test_stored_byte(TOKEN_AREA_PIN_RECORD_OFFSET(pin) + TOKEN_AREA_PIN_FAILURES_OFFSET);
}

/**
 * @brief Before each test: a paired and configured unit in the factory state, the copy of the
 * area dropped.
 *
 * @param fixture Unused.
 */
static void pin_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_crypto_reset();
	token_store_forget();
}

ZTEST_SUITE(token_pin, NULL, NULL, pin_before, NULL, NULL);

/** @verifies REG-08 */
ZTEST(token_pin, test_setup_writes_the_pins_in_one_update)
{
	zassert_ok(token_store_load());
	fake_crypto_clear_log();

	zassert_ok(test_set_up(false));

	/* The PIN key is made once, then one update of the header and the PIN records. */
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_IMPORT], 1U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM], 1U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 1U);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].call, FAKE_CRYPTO_CALL_UPDATE);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].offset, TOKEN_AREA_ZONE_OFFSET);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].length, TOKEN_AREA_SETUP_SIZE);

	zassert_false(token_area_is_factory(token_store_area()));
	zassert_equal(token_area_pin_length(token_store_area(), TOKEN_PIN_USER),
		      TEST_LENGTH(TEST_USER_PIN));
	zassert_equal(token_area_pin_length(token_store_area(), TOKEN_PIN_RESETTING_CODE), 0U);

	/* The copy and the secure element hold the same area, and no PIN in plaintext. */
	zassert_mem_equal(token_store_area(), &fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET],
			  TOKEN_AREA_SIZE);
	for (size_t offset = 0U; offset + TEST_LENGTH(TEST_USER_PIN) <= TOKEN_AREA_SIZE; offset++) {
		zassert_true(memcmp(token_store_area() + offset, TEST_USER_PIN,
				    TEST_LENGTH(TEST_USER_PIN)) != 0);
	}

	/* The area read again from the secure element is valid. */
	token_store_forget();
	zassert_ok(token_store_load());
	zassert_equal(token_area_pin_length(token_store_area(), TOKEN_PIN_ADMIN),
		      TEST_LENGTH(TEST_ADMIN_PIN));
}

/** @verifies REG-08 */
ZTEST(token_pin, test_pin_key_is_kept)
{
	zassert_ok(token_pin_prepare_key());
	zassert_ok(token_pin_prepare_key());
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_IMPORT], 1U);

	/* Another kind of key in its slot. */
	fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].foreign = true;
	zassert_equal(token_pin_prepare_key(), -EBADMSG);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_unit_without_configuration_or_pairing_is_refused)
{
	fake_crypto.configured = false;
	zassert_equal(token_pin_prepare_key(), -EPERM);
	zassert_equal(test_set_up(false), -EPERM);

	token_store_forget();
	fake_crypto.paired = false;
	zassert_equal(token_store_load(), -EPERM);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_right_pin_is_counted_first)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_BLOCKED;

	zassert_ok(test_set_up(false));
	fake_crypto_clear_log();

	zassert_ok(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_RIGHT);

	/* A wrong presentation is stored, then the HMAC compared, then no wrong presentation. */
	zassert_equal(fake_crypto.log_count, 3U);
	zassert_equal(fake_crypto.log[0].call, FAKE_CRYPTO_CALL_UPDATE);
	zassert_equal(fake_crypto.log[0].first_byte, 1U);
	zassert_equal(fake_crypto.log[1].call, FAKE_CRYPTO_CALL_MAC);
	zassert_equal(fake_crypto.log[2].call, FAKE_CRYPTO_CALL_UPDATE);
	zassert_equal(fake_crypto.log[2].first_byte, 0U);
	zassert_equal(test_stored_failures(TOKEN_PIN_USER), 0U);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_wrong_pins_block_the_pin)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_RIGHT;

	zassert_ok(test_set_up(false));

	for (uint8_t attempt = 1U; attempt <= TOKEN_AREA_PIN_RETRIES; attempt++) {
		zassert_ok(test_present(TOKEN_PIN_ADMIN, "87654321", &outcome));
		zassert_equal(outcome, TOKEN_PIN_OUTCOME_WRONG);
		zassert_equal(test_stored_failures(TOKEN_PIN_ADMIN), attempt);
		zassert_equal(token_area_pin_retries(token_store_area(), TOKEN_PIN_ADMIN),
			      TOKEN_AREA_PIN_RETRIES - attempt);
	}

	/* Blocked: the right PIN is not even compared. */
	fake_crypto_clear_log();
	zassert_ok(test_present(TOKEN_PIN_ADMIN, TEST_ADMIN_PIN, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_BLOCKED);
	zassert_equal(fake_crypto.log_count, 0U);

	/* PW1 has its own count. */
	zassert_ok(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_RIGHT);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_right_pin_clears_the_wrong_presentations)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_RIGHT;

	zassert_ok(test_set_up(false));
	zassert_ok(test_present(TOKEN_PIN_USER, "654321", &outcome));
	zassert_ok(test_present(TOKEN_PIN_USER, "654321", &outcome));
	zassert_equal(test_stored_failures(TOKEN_PIN_USER), 2U);

	zassert_ok(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_RIGHT);
	zassert_equal(test_stored_failures(TOKEN_PIN_USER), 0U);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_pin_of_another_length_is_wrong)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_RIGHT;

	zassert_ok(test_set_up(false));

	/* The right PIN with a byte more, a byte less, and nothing: three wrong PINs. */
	zassert_ok(test_present(TOKEN_PIN_USER, TEST_USER_PIN "7", &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_WRONG);
	zassert_ok(test_present(TOKEN_PIN_USER, "12345", &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_WRONG);
	zassert_ok(token_pin_present(TOKEN_PIN_USER, NULL, 0U, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_WRONG);
	zassert_equal(test_stored_failures(TOKEN_PIN_USER), TOKEN_AREA_PIN_RETRIES);

	zassert_equal(token_pin_present(TOKEN_PIN_USER, NULL, 1U, &outcome), -EINVAL);
	zassert_equal(token_pin_present(TOKEN_PIN_COUNT, NULL, 0U, &outcome), -EINVAL);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_unset_resetting_code_is_blocked)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_RIGHT;

	zassert_ok(test_set_up(false));
	zassert_ok(test_present(TOKEN_PIN_RESETTING_CODE, TEST_RESETTING_PIN, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_BLOCKED);

	zassert_ok(token_pin_set(TOKEN_PIN_RESETTING_CODE, (const uint8_t *)TEST_RESETTING_PIN,
				 TEST_LENGTH(TEST_RESETTING_PIN)));
	zassert_ok(test_present(TOKEN_PIN_RESETTING_CODE, TEST_RESETTING_PIN, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_RIGHT);

	/* Erased again. */
	zassert_ok(token_pin_set(TOKEN_PIN_RESETTING_CODE, NULL, 0U));
	zassert_equal(token_area_pin_length(token_store_area(), TOKEN_PIN_RESETTING_CODE), 0U);
	zassert_ok(test_present(TOKEN_PIN_RESETTING_CODE, TEST_RESETTING_PIN, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_BLOCKED);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_new_pin_has_a_new_salt_and_no_wrong_presentation)
{
	const size_t salt_offset =
		TOKEN_AREA_PIN_RECORD_OFFSET(TOKEN_PIN_USER) + TOKEN_AREA_PIN_SALT_OFFSET;
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_RIGHT;
	uint8_t old_salt[TOKEN_AREA_PIN_SALT_SIZE];

	zassert_ok(test_set_up(true));
	(void)memcpy(old_salt, &token_store_area()[salt_offset], sizeof(old_salt));
	zassert_ok(test_present(TOKEN_PIN_USER, "000000", &outcome));

	zassert_ok(token_pin_set(TOKEN_PIN_USER, (const uint8_t *)TEST_USER_PIN,
				 TEST_LENGTH(TEST_USER_PIN)));
	zassert_true(memcmp(old_salt, &token_store_area()[salt_offset], sizeof(old_salt)) != 0);
	zassert_equal(test_stored_failures(TOKEN_PIN_USER), 0U);
	zassert_ok(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome));
	zassert_equal(outcome, TOKEN_PIN_OUTCOME_RIGHT);

	/* Lengths out of the limits are refused. */
	zassert_equal(token_pin_set(TOKEN_PIN_USER, (const uint8_t *)"12345", 5U), -EINVAL);
	zassert_equal(token_pin_set(TOKEN_PIN_ADMIN, NULL, 0U), -EINVAL);
	zassert_equal(token_pin_set(TOKEN_PIN_RESETTING_CODE, NULL, 8U), -EINVAL);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_failed_count_stops_the_presentation)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_RIGHT;

	zassert_ok(test_set_up(false));
	fake_crypto_clear_log();
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);

	zassert_equal(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome), -ENOSPC);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_MAC], 0U);

	/* The copy is dropped: the next need reads the area again. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	fake_crypto_clear_log();
	zassert_ok(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome));
	zassert_equal(fake_crypto.log[0].call, FAKE_CRYPTO_CALL_READ);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_failed_hmac_keeps_the_wrong_presentation)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_RIGHT;

	zassert_ok(test_set_up(false));
	fake_crypto_fail(FAKE_CRYPTO_CALL_MAC, PSA_ERROR_COMMUNICATION_FAILURE, 0U);

	zassert_equal(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome), -EIO);
	zassert_equal(test_stored_failures(TOKEN_PIN_USER), 1U);

	/* The reset of the count after a right PIN fails: not stored. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_MAC, PSA_SUCCESS, 0U);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 1U);
	zassert_equal(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome), -ENOSPC);
	zassert_equal(test_stored_failures(TOKEN_PIN_USER), 2U);
}

/** @verifies REG-08 */
ZTEST(token_pin, test_failures_of_the_secure_element)
{
	enum token_pin_outcome outcome = TOKEN_PIN_OUTCOME_RIGHT;

	/* Reads: a failure, a stopped crypto service, and an area that is not valid. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_READ, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(token_store_load(), -EIO);
	fake_crypto_fail(FAKE_CRYPTO_CALL_READ, PSA_ERROR_BAD_STATE, 0U);
	zassert_equal(token_store_load(), -ESHUTDOWN);
	fake_crypto_fail(FAKE_CRYPTO_CALL_READ, PSA_SUCCESS, 0U);
	fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_VERSION_OFFSET] = 0x7FU;
	zassert_equal(token_store_load(), -EBADMSG);
	zassert_equal(test_present(TOKEN_PIN_USER, TEST_USER_PIN, &outcome), -EBADMSG);
	fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_VERSION_OFFSET] = 0U;

	/* The PIN key: its attributes, the generators, the hash. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_ATTRIBUTES, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(token_pin_prepare_key(), -EIO);
	fake_crypto_fail(FAKE_CRYPTO_CALL_ATTRIBUTES, PSA_SUCCESS, 0U);
	fake_crypto_fail(FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM, PSA_ERROR_COMMUNICATION_FAILURE,
			 0U);
	zassert_equal(token_pin_prepare_key(), -EIO);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_IMPORT], 0U);
	fake_crypto_fail(FAKE_CRYPTO_CALL_SECURE_ELEMENT_RANDOM, PSA_SUCCESS, 0U);

	/* The HMAC of a new PIN: nothing written. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_MAC, PSA_ERROR_COMMUNICATION_FAILURE, 1U);
	fake_crypto_clear_log();
	zassert_equal(test_set_up(true), -EIO);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	zassert_true(token_area_is_factory(&fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET]));
}

ZTEST(token_pin, test_updates_stay_inside_the_area)
{
	static const uint8_t byte = 1U;

	zassert_ok(token_store_load());
	zassert_equal(token_store_update(TOKEN_AREA_SIZE, &byte, 1U), -EINVAL);
	zassert_equal(token_store_update(TOKEN_AREA_SIZE - 1U, &byte, 2U), -EINVAL);
	zassert_equal(token_store_update(0U, &byte, 0U), -EINVAL);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
}
