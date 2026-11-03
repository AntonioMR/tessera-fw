/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the crypto service: status codes of the cryptographic interface.
 */

#include <errno.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include "crypto_status.h"

ZTEST_SUITE(crypto_status, NULL, NULL, NULL, NULL, NULL);

ZTEST(crypto_status, test_error_numbers_map_to_their_status)
{
	static const struct {
		int error;
		psa_status_t status;
	} expected[] = {
		{0, PSA_SUCCESS},
		{-EACCES, PSA_ERROR_NOT_PERMITTED},
		{-ENOENT, PSA_ERROR_DOES_NOT_EXIST},
		{-ENOTCONN, PSA_ERROR_DOES_NOT_EXIST},
		{-EALREADY, PSA_ERROR_ALREADY_EXISTS},
		{-EINVAL, PSA_ERROR_INVALID_ARGUMENT},
		{-ENOTSUP, PSA_ERROR_NOT_SUPPORTED},
		{-ESHUTDOWN, PSA_ERROR_BAD_STATE},
		{-EIO, PSA_ERROR_COMMUNICATION_FAILURE},
		{-EBADMSG, PSA_ERROR_COMMUNICATION_FAILURE},
		{-EAGAIN, PSA_ERROR_COMMUNICATION_FAILURE},
		{-ENODEV, PSA_ERROR_HARDWARE_FAILURE},
	};

	for (size_t index = 0; index < ARRAY_SIZE(expected); index++) {
		zassert_equal(crypto_status_from_error(expected[index].error),
			      expected[index].status, "error %d", expected[index].error);
	}
}

ZTEST(crypto_status, test_unknown_error_number_is_a_generic_error)
{
	zassert_equal(crypto_status_from_error(-ENOMEM), PSA_ERROR_GENERIC_ERROR);
	zassert_equal(crypto_status_from_error(-EPERM), PSA_ERROR_GENERIC_ERROR);
}
