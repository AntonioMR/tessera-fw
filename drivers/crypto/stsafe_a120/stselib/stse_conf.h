/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief Configuration of STSELib (the stse_conf.h of its porting guide), from the Kconfig options
 * of the STSAFE-A120 driver.
 *
 * STSAFE-A services on I2C only, with the host session: the commands that the access conditions of
 * the device protect carry a MAC (C-MAC, R-MAC) and, when the device asks for it, encrypted data,
 * computed with the host keys. Key pairs and ECDSA signatures of the private key slots on NIST
 * P-256, P-384 and P-521, which the device computes. No hash: the services that need more
 * host-side cryptography are enabled together with their platform functions.
 *
 * Responses are polled. The device does not acknowledge a read while it processes a command:
 * STSELib waits STSE_FIRST_POLLING_INTERVAL after the request, then reads again every
 * STSE_POLLING_RETRY_INTERVAL, at most STSE_MAX_POLLING_RETRY times. It retries a request that the
 * device does not acknowledge in the same way, which also wakes the device from standby.
 */

#ifndef TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_CONF_H_
#define TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_CONF_H_

#include "stse_platform_generic.h"

#define STSE_CONF_STSAFE_A_SUPPORT /**< Services of the STSAFE-A family. */
#define STSE_CONF_USE_HOST_SESSION /**< Host session: C-MAC and R-MAC. */

#define STSE_CONF_ECC_NIST_P_256 /**< Curve NIST P-256. */
#define STSE_CONF_ECC_NIST_P_384 /**< Curve NIST P-384. */
#define STSE_CONF_ECC_NIST_P_521 /**< Curve NIST P-521. */

/** Poll the responses. */
#define STSE_USE_RSP_POLLING
/** Wait before the first read of a response, in milliseconds. */
#define STSE_FIRST_POLLING_INTERVAL CONFIG_TESSERA_STSAFE_A120_FIRST_POLL_DELAY_MS
/** Wait between two reads of a response, in milliseconds. */
#define STSE_POLLING_RETRY_INTERVAL CONFIG_TESSERA_STSAFE_A120_RETRY_INTERVAL_MS
/** Most reads of a response, and most attempts of a request. */
#define STSE_MAX_POLLING_RETRY      CONFIG_TESSERA_STSAFE_A120_RETRY_COUNT

#endif /* TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_CONF_H_ */
