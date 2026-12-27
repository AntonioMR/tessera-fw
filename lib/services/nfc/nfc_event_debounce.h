/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service, internal: debounce of the RF field events.
 *
 * A reader held near the antenna, a moving hand or a reader that polls make the tag signal the
 * field many times. Each published event restarts the NFC one-shot of LED-2 and the inactivity
 * timer of the application, so a burst of pulses gives one event: a pulse gives an event only
 * after a quiet time without pulses, and every pulse, published or not, starts the quiet time
 * again.
 */

#ifndef TESSERA_NFC_EVENT_DEBOUNCE_H_
#define TESSERA_NFC_EVENT_DEBOUNCE_H_

#include <stdbool.h>
#include <stdint.h>

/** Debounce state. A zero-initialised state has seen no pulse. */
struct nfc_event_debounce {
	/** Time of the last pulse, in milliseconds of uptime. Valid when has_pulse is true. */
	int64_t last_pulse_ms;
	/** A pulse has been seen. */
	bool has_pulse;
};

/**
 * @brief Record a GPO pulse and tell whether it gives an RF field event.
 *
 * @param debounce Debounce state.
 * @param now_ms Time of the pulse, in milliseconds of uptime.
 * @param quiet_time_ms Quiet time, in milliseconds: the shortest time without pulses before a
 *                      pulse gives an event again. 0 makes every pulse an event.
 *
 * @retval true  The pulse gives an event: it is the first one, or the previous pulse is at least
 *               the quiet time ago.
 * @retval false The pulse belongs to the burst of the previous one.
 */
bool nfc_event_debounce_accept(struct nfc_event_debounce *debounce, int64_t now_ms,
			       uint32_t quiet_time_ms);

#endif /* TESSERA_NFC_EVENT_DEBOUNCE_H_ */
