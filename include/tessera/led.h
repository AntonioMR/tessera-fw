/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup led
 * @brief LED service: public interface.
 */

#ifndef TESSERA_LED_H_
#define TESSERA_LED_H_

#include <stdbool.h>

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup led LED service
 * @ingroup services_layer
 * @brief LED-2 System Status: the patterns of the system state, by priority. LED-3 USB Session:
 * the token session and the safe eject.
 *
 * The service is a passive consumer of the system state. It observes the state and event channels
 * of the application and of the services, chooses the pattern of the highest-priority state that
 * is true, and times it with one delayable work item on its queue, without busy waits. Nobody
 * sends it pattern commands. The LEDs stay off while nothing is to be shown, with no timer
 * pending.
 *
 * | Priority | State                                              | Pattern                     |
 * |----------|----------------------------------------------------|-----------------------------|
 * | 1        | Error, or a degraded Run: error code N             | Error-code pattern          |
 * | 2        | Image upload window open (bootloader / DFU)        | 500 ms on, 1500 ms off      |
 * | 3        | Gesture accepted, confirmation confirmed           | 500 ms on, once             |
 * | 3        | Gesture refused, request rejected, update reverted | 2 × (100 ms on, 100 ms off) |
 * | 3        | Button held                                        | On only from 1 s to 3 s     |
 * | 4        | Waiting for a user confirmation                    | 100 ms on, 400 ms off       |
 * | 5        | Application start                                  | 3 × (50 ms on, 200 ms off)  |
 * | 6        | Crypto operation in progress                       | 200 ms on, 200 ms off       |
 * | 7        | Charging                                           | 1000 ms on, 1000 ms off     |
 * | 7        | Charge complete                                    | On                          |
 * | 7        | Charger fault                                      | 500 ms on, 500 ms off       |
 * | 8        | NFC event                                          | 5 × (50 ms on, 50 ms off)   |
 * | 9        | BLE connected                                      | 2 × 20 ms on every 2000 ms  |
 * | 10       | BLE advertising                                    | 20 ms on every 2000 ms      |
 * | 11       | Idle                                               | Off                         |
 *
 * Error-code pattern: a burst of 100 ms on and 100 ms off for 2 s, a pause of 1 s, N × (300 ms on,
 * 300 ms off), a pause of 2 s, repeated. N is the error code of the application state.
 *
 * - The one-shots of priority 3 run to their end, unless an error hides them. One that has started
 *   before the upload window opened also ends before the bootloader pattern starts: a confirmed
 *   upload window request shows "accepted", then the bootloader pattern.
 * - The update reverted by the bootloader shows "refused" once the time of the application start
 *   pattern has passed, whether that pattern was visible or not.
 * - The application start one-shot shows over the crypto activity of the services at start-up, and
 *   over a charge. The NFC event one-shot interrupts BLE and idle only. A one-shot that a higher
 *   pattern hides is dropped, not delayed.
 * - Crypto: when the operation ends, a crypto pattern on show ends with its current period of
 *   400 ms, so that it shows at least one blink. An operation that a higher pattern hides shows
 *   nothing.
 * - Erase of the user data: once a running one-shot of priority 3 ends, the crypto pattern shows
 *   during the whole Erase state, over every state but an error.
 * - A pattern that is resumed, or that replaces another, starts from its first step.
 * - Transient states (revert, reboot, bootloader, System OFF): a running one-shot of priority 3
 *   ends, then LED-2 turns off. Once LED-3 is off too, the service reports quiesced on
 *   led_state_channel. Init shows nothing: the patterns start with Run.
 *
 * LED-3 USB Session, with CONFIG_TESSERA_LED_USB_SESSION:
 *
 * - Session: LED-3 is on while the host has the card of the token powered on
 *   (USB_TRANSPORT_STATE_SESSION_OPEN) and the application is in Run, degraded or not. The FIDO,
 *   keyboard and management interfaces do not light it.
 * - Safe eject: after the session, LED-3 stays on while a crypto operation is in progress or the
 *   settings service has changes waiting to be written, unless its last write failed. LED-3 off
 *   means safe to unplug. The wait never lights LED-3.
 * - Commands: during the session, each command of the host announced on
 *   usb_transport_event_channel turns LED-3 off for 50 ms, at most once every 100 ms.
 * - Without USB power LED-3 turns off at once. A suspended bus or a transient state ends the
 *   session: LED-3 turns off after the wait, and on again at the resume of the bus if the
 *   session is still open.
 * @{
 */

/** Message of led_state_channel. */
struct led_state_message {
	/** The service drives its LEDs: their GPIOs answer. */
	bool healthy;
	/**
	 * In a transient state of the application: LED-2 is off, with no one-shot left to show,
	 * and LED-3 is off. false outside the transient states.
	 */
	bool quiesced;
};

/** Health and quiesce state of the LED service. Published by the LED service only. */
ZBUS_CHAN_DECLARE(led_state_channel);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_LED_H_ */
