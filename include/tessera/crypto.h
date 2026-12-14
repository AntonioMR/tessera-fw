/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup crypto
 * @brief Crypto service: public interface.
 */

#ifndef TESSERA_CRYPTO_H_
#define TESSERA_CRYPTO_H_

#include <stdbool.h>

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup crypto Crypto service
 * @ingroup services_layer
 * @brief Activity, health and quiesce state, published on crypto_state_channel.
 * @{
 */

/** Activity of the crypto service. */
enum crypto_activity {
	/** No operation in progress. */
	CRYPTO_ACTIVITY_IDLE,
	/** A secure-element operation is in progress. */
	CRYPTO_ACTIVITY_BUSY,
};

/** Message of crypto_state_channel. */
struct crypto_state_message {
	/** Activity of the service. */
	enum crypto_activity activity;
	/** false after an unrecoverable fault, such as the secure element unreachable. */
	bool healthy;
	/** No operation in flight and the secure element powered off. */
	bool quiesced;
	/**
	 * In Init, the self-test of an image in test mode has run: the secure element answered an
	 * Echo if healthy is true. false outside Init.
	 */
	bool self_test_done;
};

/** State of the crypto service. Published by the crypto service only. */
ZBUS_CHAN_DECLARE(crypto_state_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_CRYPTO_H_ */
