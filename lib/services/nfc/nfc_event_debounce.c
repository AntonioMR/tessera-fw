/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service: debounce of the RF field events.
 *
 * See nfc_event_debounce.h.
 */

#include <stdbool.h>
#include <stdint.h>

#include "nfc_event_debounce.h"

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
			       uint32_t quiet_time_ms)
{
	const bool accepted = !debounce->has_pulse ||
			      ((now_ms - debounce->last_pulse_ms) >= (int64_t)quiet_time_ms);

	debounce->last_pulse_ms = now_ms;
	debounce->has_pulse = true;

	return accepted;
}
