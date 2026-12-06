/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup power
 * @brief Power service, internal: charge state decoder of the charger status outputs.
 *
 * A pure state machine: it reads no clock and no GPIO. The caller samples the power-good and the
 * charge status outputs of the charger at a fixed period, well below the half period of the fault
 * blink, and passes each sample with its time in milliseconds of a monotonic clock.
 *
 * | Outputs                                                   | Charge state           |
 * |-----------------------------------------------------------|------------------------|
 * | power good not asserted                                   | None, at once          |
 * | status stable for the settle time, asserted               | Charging               |
 * | status stable for the settle time, not asserted           | Complete               |
 * | status changed POWER_CHARGER_DECODER_FAULT_CHANGES times   | Fault                  |
 * | within the settle time (the charger blinks it at 1 Hz)    |                        |
 *
 * Until a rule applies, the charge state stays as it was: a single change of the status output
 * takes effect after the settle time. When the power good output becomes asserted, the decoder
 * waits for the settle time before the first charge state.
 */

#ifndef TESSERA_POWER_CHARGER_DECODER_H_
#define TESSERA_POWER_CHARGER_DECODER_H_

#include <stdbool.h>
#include <stdint.h>

#include <tessera/power.h>

/**
 * Changes of the status output within the settle time that mean a fault. The 1 Hz blink of a
 * fault changes the output every 500 ms, so three changes take 1 s. A charge that starts and
 * soon ends gives two changes, which is not a fault.
 */
#define POWER_CHARGER_DECODER_FAULT_CHANGES 3U

/** Charge state decoder. Initialise it with power_charger_decoder_init(). */
struct power_charger_decoder {
	/** Time that an output must stay unchanged before its charge state applies. */
	int64_t settle_ms;
	/** Charge state of the last sample. */
	enum power_charge_state charge;
	/** A sample with the power good output asserted has been seen since the last reset. */
	bool powered;
	/** Status output of the last sample. */
	bool charging;
	/** Time from which the outputs have been unchanged. */
	int64_t stable_since_ms;
	/** Times of the last changes of the status output, oldest first. */
	int64_t change_times_ms[POWER_CHARGER_DECODER_FAULT_CHANGES];
	/** Number of valid entries of change_times_ms. */
	uint32_t change_count;
};

/**
 * @brief Initialise a decoder: charge state none, nothing sampled.
 *
 * @param decoder Decoder.
 * @param settle_ms Time that an output must stay unchanged before its charge state applies.
 */
void power_charger_decoder_init(struct power_charger_decoder *decoder, int64_t settle_ms);

/**
 * @brief Forget the samples: charge state none. For a new period of sampling, after VBUS went.
 *
 * @param decoder Decoder.
 */
void power_charger_decoder_reset(struct power_charger_decoder *decoder);

/**
 * @brief Pass a sample of the charger outputs.
 *
 * @param decoder Decoder.
 * @param time_ms Time of the sample, not before the previous one.
 * @param power_good The power good output is asserted.
 * @param charging The charge status output is asserted.
 *
 * @return Charge state after the sample.
 */
enum power_charge_state power_charger_decoder_sample(struct power_charger_decoder *decoder,
						     int64_t time_ms, bool power_good,
						     bool charging);

#endif /* TESSERA_POWER_CHARGER_DECODER_H_ */
