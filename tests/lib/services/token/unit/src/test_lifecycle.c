/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the token service: the life cycle of the card and its factory reset, on a fake of
 * the cryptographic interface.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include <tessera/crypto_interface.h>
#include <tessera/token.h>

#include "fake_crypto.h"
#include "token_area.h"
#include "token_key.h"
#include "token_lifecycle.h"
#include "token_pin.h"
#include "token_store.h"

/* PINs of the tests. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/* Bytes before the OpenPGP area and before the certificates, which the erase keeps. */
#define TEST_NEIGHBOUR_BYTE 0x5AU

/* Updates of a whole erase: the state, three certificates (length, then zeros), the rest of the
 * area in two parts, the header of a terminated card.
 */
#define TEST_ERASE_UPDATES (1U + (2U * TOKEN_STORE_CERTIFICATE_COUNT) + 2U + 1U)

/* A private key on NIST P-256. */
static const uint8_t test_p256_private[32] = {0x1C, 0x3F, 0x5A, 0x77, 0x02, 0x9B, 0x41, 0xE8,
					      0x66, 0x0D, 0xC4, 0x93, 0x2E, 0x58, 0xB1, 0x0A,
					      0x7D, 0x34, 0xF0, 0x85, 0x9E, 0x21, 0x4C, 0x6B,
					      0xD3, 0x17, 0xA8, 0x50, 0x3E, 0xC9, 0x62, 0x04};

/**
 * @brief Set the first PINs of the tests: an operational card.
 */
static void test_set_up(void)
{
	const struct token_setup_pins pins = {
		.user_pin = (const uint8_t *)TEST_USER_PIN,
		.user_pin_length = strlen(TEST_USER_PIN),
		.admin_pin = (const uint8_t *)TEST_ADMIN_PIN,
		.admin_pin_length = strlen(TEST_ADMIN_PIN),
	};

	zassert_ok(token_store_load());
	zassert_ok(token_pin_set_up(&pins));
}

/**
 * @brief Give the card everything it can hold: PINs, the three keys, the three certificates and
 * a name.
 */
static void test_fill_card(void)
{
	static const uint8_t name[] = {0x05, 'A', 'l', 'i', 'c', 'e'};
	uint8_t certificate[TOKEN_STORE_CERTIFICATE_SIZE_MAX];
	uint8_t public_key[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t length = 0U;

	test_set_up();
	zassert_ok(
		token_key_generate(TOKEN_KEY_SIGNATURE, public_key, sizeof(public_key), &length));
	zassert_ok(token_key_generate(TOKEN_KEY_AUTHENTICATION, public_key, sizeof(public_key),
				      &length));
	zassert_ok(token_key_import_decryption(test_p256_private, sizeof(test_p256_private), NULL,
					       0U));
	(void)memset(certificate, 0x30, sizeof(certificate));
	for (size_t occurrence = 0U; occurrence < TOKEN_STORE_CERTIFICATE_COUNT; occurrence++) {
		zassert_ok(token_store_write_certificate(occurrence, certificate,
							 sizeof(certificate)));
	}
	zassert_ok(token_store_update(TOKEN_AREA_NAME_OFFSET, name, sizeof(name)));

	zassert_true(fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].present);
	zassert_true(fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].present);
	fake_crypto_clear_log();
}

/**
 * @brief Check that a range of bytes holds one value.
 *
 * @param bytes Bytes.
 * @param length Number of bytes.
 * @param value Value.
 *
 * @return true if every byte holds the value.
 */
static bool test_bytes_are(const uint8_t *bytes, size_t length, uint8_t value)
{
	for (size_t index = 0U; index < length; index++) {
		if (bytes[index] != value) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Check that the token is erased and the card terminated, and that the bytes around it
 * are kept.
 */
static void test_check_erased(void)
{
	uint8_t header[TOKEN_AREA_HEADER_SIZE];
	const uint8_t *area = &fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET];

	zassert_false(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);
	zassert_false(fake_crypto.private_key[TOKEN_KEY_SLOT_AUTHENTICATION].present);
	zassert_false(fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].present);
	zassert_false(fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].present);

	token_area_write_terminated_header(header);
	zassert_mem_equal(area, header, sizeof(header));
	zassert_true(test_bytes_are(&area[TOKEN_AREA_HEADER_SIZE],
				    TOKEN_AREA_SIZE - TOKEN_AREA_HEADER_SIZE, 0U));
	zassert_true(test_bytes_are(
		&fake_crypto.zone_1[TOKEN_STORE_CERTIFICATES_OFFSET],
		TOKEN_STORE_CERTIFICATE_COUNT * TOKEN_STORE_CERTIFICATE_PLACE_SIZE, 0U));

	zassert_true(
		test_bytes_are(fake_crypto.zone_0, TOKEN_AREA_ZONE_OFFSET, TEST_NEIGHBOUR_BYTE));
	zassert_true(test_bytes_are(fake_crypto.zone_1, TOKEN_STORE_CERTIFICATES_OFFSET,
				    TEST_NEIGHBOUR_BYTE));

	/* The area read again is that of a terminated card. */
	token_store_forget();
	zassert_ok(token_store_load());
	zassert_true(token_area_is_terminated(token_store_area()));
	zassert_false(token_area_is_terminating(token_store_area()));
}

/**
 * @brief Before each test: a paired and configured unit in the factory state, with other data
 * before the OpenPGP area and before the certificates.
 *
 * @param fixture Unused.
 */
static void lifecycle_before(void *fixture)
{
	ARG_UNUSED(fixture);

	fake_crypto_reset();
	token_store_forget();
	(void)memset(fake_crypto.zone_0, TEST_NEIGHBOUR_BYTE, TOKEN_AREA_ZONE_OFFSET);
	(void)memset(fake_crypto.zone_1, TEST_NEIGHBOUR_BYTE, TOKEN_STORE_CERTIFICATES_OFFSET);
}

ZTEST_SUITE(token_lifecycle, NULL, NULL, lifecycle_before, NULL, NULL);

/** @verifies REG-08 */
ZTEST(token_lifecycle, test_terminate_erases_the_token)
{
	size_t updates = 0U;

	test_fill_card();
	zassert_ok(token_lifecycle_terminate());

	/* The terminating state first, the header of a terminated card last. */
	zassert_equal(fake_crypto.log[0].call, FAKE_CRYPTO_CALL_UPDATE);
	zassert_equal(fake_crypto.log[0].offset,
		      TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_LIFE_CYCLE_OFFSET);
	zassert_equal(fake_crypto.log[0].first_byte, TOKEN_AREA_LIFE_CYCLE_TERMINATING);
	for (size_t index = 0U; index < fake_crypto.log_count; index++) {
		if (fake_crypto.log[index].call == FAKE_CRYPTO_CALL_UPDATE) {
			updates++;
		}
	}
	zassert_equal(updates, TEST_ERASE_UPDATES);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], TEST_ERASE_UPDATES);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].call, FAKE_CRYPTO_CALL_UPDATE);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].offset,
		      TOKEN_AREA_ZONE_OFFSET + TOKEN_AREA_HEADER_OFFSET);
	zassert_equal(fake_crypto.log[fake_crypto.log_count - 1U].length, TOKEN_AREA_HEADER_SIZE);

	/* A throwaway key pair replaced each key of the secure element. */
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 2U);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_DESTROY], 6U);
	test_check_erased();

	/* Terminating a terminated card erases nothing more. */
	fake_crypto_clear_log();
	zassert_ok(token_lifecycle_terminate());
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);

	/* The factory state has nothing to terminate. */
	fake_crypto_reset();
	token_store_forget();
	zassert_equal(token_lifecycle_terminate(), -EPERM);
	fake_crypto.paired = false;
	zassert_equal(token_lifecycle_terminate(), -EPERM);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
}

/** @verifies REG-08 */
ZTEST(token_lifecycle, test_power_loss_during_the_erase)
{
	/* The first update, of the state, fails: the card stays operational, with its keys. */
	test_fill_card();
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(token_lifecycle_terminate(), -ENOSPC);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	zassert_ok(token_lifecycle_resume());
	zassert_ok(token_store_load());
	zassert_false(token_area_is_terminated(token_store_area()));
	zassert_true(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);

	/* A later update fails: the card is terminating, and the next start finishes the erase. */
	for (unsigned int skip = 1U; skip < TEST_ERASE_UPDATES; skip++) {
		lifecycle_before(NULL);
		test_fill_card();
		fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, skip);
		zassert_equal(token_lifecycle_terminate(), -ENOSPC, "update %u", skip);
		fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);

		token_store_forget();
		zassert_ok(token_store_load());
		zassert_true(token_area_is_terminating(token_store_area()), "update %u", skip);
		zassert_ok(token_lifecycle_resume());
		test_check_erased();
	}

	/* The secure element fails to generate, or to destroy. */
	lifecycle_before(NULL);
	test_fill_card();
	fake_crypto_fail(FAKE_CRYPTO_CALL_GENERATE, PSA_ERROR_COMMUNICATION_FAILURE, 1U);
	zassert_equal(token_lifecycle_terminate(), -EIO);
	fake_crypto_fail(FAKE_CRYPTO_CALL_GENERATE, PSA_SUCCESS, 0U);
	zassert_ok(token_lifecycle_resume());
	test_check_erased();

	lifecycle_before(NULL);
	test_fill_card();
	fake_crypto_fail(FAKE_CRYPTO_CALL_DESTROY, PSA_ERROR_COMMUNICATION_FAILURE, 5U);
	zassert_equal(token_lifecycle_terminate(), -EIO);
	fake_crypto_fail(FAKE_CRYPTO_CALL_DESTROY, PSA_SUCCESS, 0U);
	zassert_true(fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].present);
	zassert_ok(token_lifecycle_terminate());
	test_check_erased();

	/* Nothing to resume on a terminated or an operational card. */
	fake_crypto_clear_log();
	zassert_ok(token_lifecycle_resume());
	zassert_equal(fake_crypto.log_count, 0U);
	lifecycle_before(NULL);
	test_set_up();
	fake_crypto_clear_log();
	zassert_ok(token_lifecycle_resume());
	zassert_equal(fake_crypto.log_count, 0U);
}

/** @verifies REG-08 */
ZTEST(token_lifecycle, test_activate_brings_back_the_factory_state)
{
	uint8_t public_key[TOKEN_AREA_PUBLIC_KEY_SIZE_MAX];
	size_t length = 0U;

	/* Nothing to activate in the factory state, on an operational card, or unpaired. */
	zassert_ok(token_lifecycle_activate());
	test_set_up();
	fake_crypto_clear_log();
	zassert_ok(token_lifecycle_activate());
	zassert_false(token_area_is_factory(token_store_area()));
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);
	token_store_forget();
	fake_crypto.paired = false;
	zassert_ok(token_lifecycle_activate());
	fake_crypto.paired = true;

	/* A terminated card: only its header is written. */
	lifecycle_before(NULL);
	test_fill_card();
	zassert_ok(token_lifecycle_terminate());
	fake_crypto_clear_log();
	zassert_ok(token_lifecycle_activate());
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 1U);
	zassert_true(
		test_bytes_are(&fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET], TOKEN_AREA_SIZE, 0U));
	token_store_forget();
	zassert_ok(token_store_load());
	zassert_true(token_area_is_factory(token_store_area()));

	/* The card is set up again, with new keys. */
	test_set_up();
	zassert_true(fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].present);
	zassert_ok(
		token_key_generate(TOKEN_KEY_SIGNATURE, public_key, sizeof(public_key), &length));
	zassert_equal(token_key_read_public(TOKEN_KEY_DECRYPTION, public_key, sizeof(public_key),
					    &length),
		      -ENOENT);

	/* A terminating card finishes its erase first. */
	lifecycle_before(NULL);
	test_fill_card();
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 3U);
	zassert_equal(token_lifecycle_terminate(), -ENOSPC);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	zassert_ok(token_lifecycle_activate());
	zassert_true(
		test_bytes_are(&fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET], TOKEN_AREA_SIZE, 0U));
	zassert_false(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);

	/* A failed erase leaves the card terminated. */
	lifecycle_before(NULL);
	test_fill_card();
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 3U);
	zassert_equal(token_lifecycle_terminate(), -ENOSPC);
	zassert_equal(token_lifecycle_activate(), -ENOSPC);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	token_store_forget();
	zassert_ok(token_store_load());
	zassert_true(token_area_is_terminating(token_store_area()));
}

/** @verifies REG-08 */
ZTEST(token_lifecycle, test_erase_stays_inside_its_places)
{
	zassert_equal(token_store_erase(TOKEN_AREA_SIZE + 1U, 0U), -EINVAL);
	zassert_equal(token_store_erase(TOKEN_AREA_SIZE, 1U), -EINVAL);
	zassert_equal(token_store_erase(1U, TOKEN_AREA_SIZE), -EINVAL);
	zassert_equal(token_store_erase_certificate(TOKEN_STORE_CERTIFICATE_COUNT), -EINVAL);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 0U);

	/* An erase stops at its first failed update. */
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(
		token_store_erase(TOKEN_AREA_HEADER_SIZE, TOKEN_AREA_SIZE - TOKEN_AREA_HEADER_SIZE),
		-ENOSPC);
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_UPDATE], 1U);
}

/**
 * @brief Run every part of the erase of the user data, going on after an error.
 *
 * @return First error, 0 without one.
 */
static int test_erase_every_part(void)
{
	int error = 0;

	for (size_t part = 0U; part < TOKEN_LIFECYCLE_ERASE_PART_COUNT; part++) {
		const int result = token_lifecycle_erase_part(part);

		if (error == 0) {
			error = result;
		}
	}

	return error;
}

/**
 * @brief Check that no key is left, that the area and the certificates are zeros, and that the
 * bytes around them are kept.
 */
static void test_check_factory(void)
{
	zassert_false(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);
	zassert_false(fake_crypto.private_key[TOKEN_KEY_SLOT_AUTHENTICATION].present);
	zassert_false(fake_crypto.symmetric[TOKEN_KEY_WRAPPING_SLOT].present);
	zassert_false(fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].present);
	zassert_true(
		test_bytes_are(&fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET], TOKEN_AREA_SIZE, 0U));
	zassert_true(test_bytes_are(
		&fake_crypto.zone_1[TOKEN_STORE_CERTIFICATES_OFFSET],
		TOKEN_STORE_CERTIFICATE_COUNT * TOKEN_STORE_CERTIFICATE_PLACE_SIZE, 0U));
	zassert_true(
		test_bytes_are(fake_crypto.zone_0, TOKEN_AREA_ZONE_OFFSET, TEST_NEIGHBOUR_BYTE));
	zassert_true(test_bytes_are(fake_crypto.zone_1, TOKEN_STORE_CERTIFICATES_OFFSET,
				    TEST_NEIGHBOUR_BYTE));

	token_store_forget();
	zassert_ok(token_store_load());
	zassert_true(token_area_is_factory(token_store_area()));
}

/** @verifies REG-08, FW-26 */
ZTEST(token_lifecycle, test_parts_erase_a_card_in_any_state)
{
	/* An operational card. */
	test_fill_card();
	zassert_ok(test_erase_every_part());
	/* A throwaway key pair replaced each key of the secure element. */
	zassert_equal(fake_crypto.calls[FAKE_CRYPTO_CALL_GENERATE], 2U);
	test_check_factory();

	/* The factory state: every part can run again. */
	zassert_ok(test_erase_every_part());
	test_check_factory();

	/* A terminated card. */
	test_fill_card();
	zassert_ok(token_lifecycle_terminate());
	zassert_ok(test_erase_every_part());
	test_check_factory();

	/* An area that is not valid. */
	(void)memset(&fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET], TEST_NEIGHBOUR_BYTE,
		     TOKEN_AREA_SIZE);
	token_store_forget();
	zassert_equal(token_store_load(), -EBADMSG);
	zassert_ok(test_erase_every_part());
	test_check_factory();

	zassert_equal(token_lifecycle_erase_part(TOKEN_LIFECYCLE_ERASE_PART_COUNT), -EINVAL);
}

/** @verifies REG-08, FW-26 */
ZTEST(token_lifecycle, test_part_that_fails_does_not_need_the_others)
{
	/* No key can be destroyed: the area and the certificates are erased. */
	test_fill_card();
	fake_crypto_fail(FAKE_CRYPTO_CALL_DESTROY, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_erase_every_part(), -EIO);
	zassert_true(
		test_bytes_are(&fake_crypto.zone_0[TOKEN_AREA_ZONE_OFFSET], TOKEN_AREA_SIZE, 0U));
	zassert_true(fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].present);
	fake_crypto_fail(FAKE_CRYPTO_CALL_DESTROY, PSA_SUCCESS, 0U);
	zassert_ok(test_erase_every_part());
	test_check_factory();

	/* Nothing can be written: the keys are destroyed. */
	test_fill_card();
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_ERROR_COMMUNICATION_FAILURE, 0U);
	zassert_equal(test_erase_every_part(), -ENOSPC);
	zassert_false(fake_crypto.private_key[TOKEN_KEY_SLOT_SIGNATURE].present);
	zassert_false(fake_crypto.symmetric[TOKEN_PIN_KEY_SLOT].present);
	fake_crypto_fail(FAKE_CRYPTO_CALL_UPDATE, PSA_SUCCESS, 0U);
	zassert_ok(test_erase_every_part());
	test_check_factory();
}
