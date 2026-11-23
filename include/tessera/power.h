/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup power
 * @brief Power service: public interface.
 */

#ifndef TESSERA_POWER_H_
#define TESSERA_POWER_H_

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup power Power service
 * @ingroup platform_layer
 * @brief Power source and charger status, published on power_state_channel.
 * @{
 */

/** Power source of the system. */
enum power_source {
	/**
	 * Li-Po battery. Also the initial value, until the service reads VBUS, except in the
	 * native_sim test images built with CONFIG_TESSERA_POWER_SOURCE_USB_AT_START.
	 */
	POWER_SOURCE_BATTERY,
	/** USB (VBUS present). */
	POWER_SOURCE_USB,
};

/** Charger state. */
enum power_charge_state {
	/** Not charging: no USB power or no battery. */
	POWER_CHARGE_STATE_NONE,
	/** Charging the battery. */
	POWER_CHARGE_STATE_CHARGING,
	/** Charge complete. */
	POWER_CHARGE_STATE_COMPLETE,
};

/** Message of power_state_channel. */
struct power_state_message {
	/** Power source. */
	enum power_source source;
	/** Charger state. */
	enum power_charge_state charge;
};

/** Power source and charger state. Published by the power service only. */
ZBUS_CHAN_DECLARE(power_state_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_POWER_H_ */
