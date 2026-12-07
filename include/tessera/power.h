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

#include <stdbool.h>

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup power Power service
 * @ingroup platform_layer
 * @brief Power source and charger status, published on power_state_channel.
 *
 * The power source is USB while VBUS is present. The USB transport owns the USB device stack,
 * which receives the VBUS events of the controller, and reports them with power_report_vbus(). At
 * its start the service takes the power source from the power-good output of the charger, read
 * at once, so that the first state of the application is right.
 *
 * While VBUS is present the service samples the status outputs of the charger (the charger
 * device of the devicetree, node label "charger") and publishes the charge state once it is
 * stable. On battery it samples nothing and arms no interrupt.
 * @{
 */

/** Power source of the system. */
enum power_source {
	/**
	 * Li-Po battery. Also the initial value of the channel, until the service starts, except in
	 * the native_sim test images built with CONFIG_TESSERA_POWER_SOURCE_USB_AT_START.
	 */
	POWER_SOURCE_BATTERY,
	/** USB (VBUS present). */
	POWER_SOURCE_USB,
};

/** Charger state. */
enum power_charge_state {
	/** Not charging: no USB power, no charger, or the charger without a good input supply. */
	POWER_CHARGE_STATE_NONE,
	/** Charging the battery. */
	POWER_CHARGE_STATE_CHARGING,
	/** Charge complete, or charge disabled. */
	POWER_CHARGE_STATE_COMPLETE,
	/** The charger reports a fault: the charge stopped (overvoltage, safety timer). */
	POWER_CHARGE_STATE_FAULT,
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

/**
 * @brief Report a change of VBUS to the power service.
 *
 * Called by the owner of the USB device stack on each VBUS event of the controller. The report
 * is queued for the service, which publishes the new power source. A repeated report changes
 * nothing.
 *
 * @param present True when VBUS arrived, false when it went.
 *
 * @retval 0 The report is queued.
 * @retval -errno The report is lost: no zbus message buffer in time.
 */
int power_report_vbus(bool present);

/**
 * @brief Arm the wake-up sources of System OFF, once they are inactive.
 *
 * Called by the application right before System OFF, once the services are quiesced. Waits for
 * the wake-up lines of the board (devicetree node label "system_off_wake_up") to become inactive,
 * at most CONFIG_TESSERA_POWER_WAKE_UP_RELEASE_TIMEOUT_MS, then arms them: a button held when
 * System OFF is entered would wake the system at once. VBUS detection wakes the system without
 * preparation. Without wake-up lines there is nothing to arm.
 *
 * @retval 0 The wake-up sources are armed.
 * @retval -EBUSY A wake-up line stayed active: nothing is armed, System OFF must not be entered.
 * @retval -errno A wake-up line cannot be armed.
 */
int power_prepare_system_off(void);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_POWER_H_ */
