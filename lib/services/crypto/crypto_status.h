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
 * Internal to the service.
 */

#ifndef TESSERA_CRYPTO_STATUS_H_
#define TESSERA_CRYPTO_STATUS_H_

#include <psa/crypto.h>

/**
 * @brief Map the error number of an operation of the service to a PSA status code.
 *
 * @param error 0, or a negative error number of the STSAFE-A120 driver, of the power management
 *              of the device or of the request slot of the service.
 *
 * @return PSA status code: PSA_ERROR_GENERIC_ERROR for an error number without a match.
 */
psa_status_t crypto_status_from_error(int error);

#endif /* TESSERA_CRYPTO_STATUS_H_ */
