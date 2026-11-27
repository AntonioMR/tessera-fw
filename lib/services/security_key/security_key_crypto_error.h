/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup security_key
 * @brief Security key service, internal: the error numbers of the operations of the secure element.
 */

#ifndef TESSERA_SECURITY_KEY_CRYPTO_ERROR_H_
#define TESSERA_SECURITY_KEY_CRYPTO_ERROR_H_

#include <errno.h>

#include <psa/crypto.h>

/**
 * @brief Convert a status of the crypto interface to an error number.
 *
 * @param status Status.
 *
 * @retval 0           PSA_SUCCESS.
 * @retval -EPERM      The unit is not paired, or the secure element is not configured.
 * @retval -ESHUTDOWN  The crypto service is stopped.
 * @retval -EIO        Any other status: the secure element or the PSA engine fails.
 */
static inline int security_key_crypto_error(psa_status_t status)
{
	switch (status) {
	case PSA_SUCCESS:
		return 0;
	case PSA_ERROR_NOT_PERMITTED:
	case PSA_ERROR_DOES_NOT_EXIST:
		return -EPERM;
	case PSA_ERROR_BAD_STATE:
		return -ESHUTDOWN;
	default:
		return -EIO;
	}
}

#endif /* TESSERA_SECURITY_KEY_CRYPTO_ERROR_H_ */
