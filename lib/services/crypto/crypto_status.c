/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: status codes of the cryptographic interface.
 *
 * See crypto_status.h.
 */

#include <errno.h>

#include <psa/crypto.h>

#include "crypto_status.h"

/**
 * @brief Map the error number of an operation of the service to a PSA status code.
 *
 * @param error 0, or a negative error number of the STSAFE-A120 driver, of the power management
 *              of the device or of the request slot of the service.
 *
 * @return PSA status code: PSA_ERROR_GENERIC_ERROR for an error number without a match.
 */
psa_status_t crypto_status_from_error(int error)
{
	switch (error) {
	case 0:
		return PSA_SUCCESS;
	case -EACCES:
		/* Host session refused, or access condition not satisfied. */
		return PSA_ERROR_NOT_PERMITTED;
	case -ENOENT:
	case -ENOTCONN:
		/* No host keys in the provisioning data, or none in the secure element. */
		return PSA_ERROR_DOES_NOT_EXIST;
	case -EALREADY:
		return PSA_ERROR_ALREADY_EXISTS;
	case -EINVAL:
		return PSA_ERROR_INVALID_ARGUMENT;
	case -ENOTSUP:
		return PSA_ERROR_NOT_SUPPORTED;
	case -ESHUTDOWN:
		/* The service is stopped: Error state or transient application state. */
		return PSA_ERROR_BAD_STATE;
	case -EIO:
	case -EBADMSG:
	case -EAGAIN:
		/* No answer, corrupted response, or no end within the timeout. */
		return PSA_ERROR_COMMUNICATION_FAILURE;
	case -ENODEV:
		/* Not an STSAFE-A120. */
		return PSA_ERROR_HARDWARE_FAILURE;
	default:
		return PSA_ERROR_GENERIC_ERROR;
	}
}
