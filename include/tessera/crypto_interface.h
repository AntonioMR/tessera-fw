/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Crypto service: the cryptographic interface of the other modules.
 *
 * The functions have the form of PSA Crypto: PSA types, constants and status codes, with the
 * prefix tessera_crypto_ instead of psa_. The functions of the secure element without a PSA
 * counterpart are part of the same interface.
 *
 * The operations of the secure element (STSAFE-A120) run on the queue of the crypto service, one
 * at a time. A caller waits at most CONFIG_TESSERA_CRYPTO_REQUEST_TIMEOUT_MS for the service and
 * for the operation. The service keeps the secure element powered between close operations and
 * switches it off after CONFIG_TESSERA_CRYPTO_POWER_IDLE_TIMEOUT_MS.
 *
 * Status codes common to every operation of the secure element:
 * - PSA_ERROR_BAD_STATE: the service is not initialised, or it is stopped: the application is in
 *   the Error state, or stops, reboots or enters System OFF.
 * - PSA_ERROR_COMMUNICATION_FAILURE: the secure element does not answer, its response is
 *   corrupted (wrong CRC, length or R-MAC), or the operation did not end within the timeout. An
 *   operation that the caller gave up on still runs to its end.
 * - PSA_ERROR_HARDWARE_FAILURE: the device is not an STSAFE-A120. STSELib v1.1.11 also reports
 *   a device that does not answer its identification this way.
 * - PSA_ERROR_NOT_PERMITTED: a command that needs the host session is refused: no host keys,
 *   wrong C-MAC, host MAC key blocked, or the host session stopped after refused C-MACs.
 */

#ifndef TESSERA_CRYPTO_INTERFACE_H_
#define TESSERA_CRYPTO_INTERFACE_H_

#include <psa/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Pair the secure element with the unit: write the host keys of the provisioning data in
 * it, then check them.
 *
 * For production, once per unit, in a trusted environment: the host keys cross the I2C bus in
 * plaintext, and the secure element accepts them once.
 *
 * @retval PSA_SUCCESS              Paired: the secure element holds the host keys of the unit.
 * @retval PSA_ERROR_DOES_NOT_EXIST No host keys in the provisioning data.
 * @retval PSA_ERROR_ALREADY_EXISTS The secure element already holds host keys. Nothing is written.
 * @retval PSA_ERROR_NOT_PERMITTED  The secure element forbids writing host keys in plaintext, or
 *                                  refuses the C-MAC of the check.
 * @retval other                    Status common to every operation (see the top of this file).
 */
psa_status_t tessera_crypto_pair_secure_element(void);

/**
 * @brief Check that the secure element is paired with the unit: an Echo authenticated by the host
 * session.
 *
 * A secure element paired with other keys refuses the C-MAC; each refusal counts towards the
 * block of its host MAC key.
 *
 * @retval PSA_SUCCESS              Paired.
 * @retval PSA_ERROR_DOES_NOT_EXIST No host keys in the provisioning data, or none in the secure
 *                                  element: not paired.
 * @retval PSA_ERROR_NOT_PERMITTED  The secure element refuses the C-MAC (paired with other keys,
 *                                  or host MAC key blocked), its host keys are not AES-128, or the
 *                                  host session stopped after refused C-MACs.
 * @retval other                    Status common to every operation (see the top of this file).
 */
psa_status_t tessera_crypto_check_secure_element_pairing(void);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_CRYPTO_INTERFACE_H_ */
