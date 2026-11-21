/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup ble_transport
 * @brief BLE transport: public interface.
 */

#ifndef TESSERA_BLE_TRANSPORT_H_
#define TESSERA_BLE_TRANSPORT_H_

#include <stdbool.h>

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup ble_transport BLE transport
 * @ingroup transport_layer
 * @brief BLE state, health and quiesce state, published on ble_transport_state_channel.
 * @{
 */

/** State of BLE. */
enum ble_transport_state {
	/** BLE stopped. */
	BLE_TRANSPORT_STATE_OFF,
	/** Advertising as a peripheral. */
	BLE_TRANSPORT_STATE_ADVERTISING,
	/** Connected to a central. */
	BLE_TRANSPORT_STATE_CONNECTED,
	/** Scanning as a central (USB power only). */
	BLE_TRANSPORT_STATE_SCANNING,
};

/** Message of ble_transport_state_channel. */
struct ble_transport_state_message {
	/** State of BLE. */
	enum ble_transport_state state;
	/** false after an unrecoverable fault of the transport. */
	bool healthy;
	/** The transport is stopped and ready for System OFF or a reboot. */
	bool quiesced;
};

/** State of BLE. Published by the BLE transport only. */
ZBUS_CHAN_DECLARE(ble_transport_state_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_BLE_TRANSPORT_H_ */
