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
 * See power_charger_decoder.h.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <tessera/power.h>

#include "power_charger_decoder.h"

/**
 * @brief Initialise a decoder: charge state none, nothing sampled.
 *
 * @param decoder Decoder.
 * @param settle_ms Time that an output must stay unchanged before its charge state applies.
 */
void power_charger_decoder_init(struct power_charger_decoder *decoder, int64_t settle_ms)
{
	__ASSERT_NO_MSG(decoder != NULL);

	decoder->settle_ms = settle_ms;
	power_charger_decoder_reset(decoder);
}

/**
 * @brief Forget the samples: charge state none. For a new period of sampling, after VBUS went.
 *
 * @param decoder Decoder.
 */
void power_charger_decoder_reset(struct power_charger_decoder *decoder)
{
	__ASSERT_NO_MSG(decoder != NULL);

	decoder->charge = POWER_CHARGE_STATE_NONE;
	decoder->powered = false;
	decoder->charging = false;
	decoder->stable_since_ms = 0;
	decoder->change_count = 0U;
}

/**
 * @brief Record a change of the status output, keeping the last
 * POWER_CHARGER_DECODER_FAULT_CHANGES ones.
 *
 * @param decoder Decoder.
 * @param time_ms Time of the change.
 */
static void power_charger_decoder_record_change(struct power_charger_decoder *decoder,
						int64_t time_ms)
{
	if (decoder->change_count == ARRAY_SIZE(decoder->change_times_ms)) {
		for (uint32_t index = 1U; index < decoder->change_count; index++) {
			decoder->change_times_ms[index - 1U] = decoder->change_times_ms[index];
		}
		decoder->change_count--;
	}

	decoder->change_times_ms[decoder->change_count] = time_ms;
	decoder->change_count++;
}

/**
 * @brief Tell whether the status output blinks: its last POWER_CHARGER_DECODER_FAULT_CHANGES
 * changes fit in the settle time.
 *
 * @param decoder Decoder.
 *
 * @return True if the output blinks.
 */
static bool power_charger_decoder_is_blinking(const struct power_charger_decoder *decoder)
{
	if (decoder->change_count < POWER_CHARGER_DECODER_FAULT_CHANGES) {
		return false;
	}

	return (decoder->change_times_ms[decoder->change_count - 1U] -
		decoder->change_times_ms[0]) <= decoder->settle_ms;
}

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
						     bool charging)
{
	__ASSERT_NO_MSG(decoder != NULL);

	if (!power_good) {
		/* Without a good input supply the charger is off and its status means nothing. */
		power_charger_decoder_reset(decoder);
		return decoder->charge;
	}

	if (!decoder->powered) {
		/* First sample with a good input supply: wait for the settle time from here. */
		decoder->powered = true;
		decoder->charging = charging;
		decoder->stable_since_ms = time_ms;
		decoder->change_count = 0U;
		return decoder->charge;
	}

	if (charging != decoder->charging) {
		decoder->charging = charging;
		decoder->stable_since_ms = time_ms;
		power_charger_decoder_record_change(decoder, time_ms);
	}

	if ((time_ms - decoder->stable_since_ms) >= decoder->settle_ms) {
		decoder->charge = decoder->charging ? POWER_CHARGE_STATE_CHARGING
						    : POWER_CHARGE_STATE_COMPLETE;
	} else if (power_charger_decoder_is_blinking(decoder)) {
		decoder->charge = POWER_CHARGE_STATE_FAULT;
	} else {
		/* A change that has not settled yet: the charge state stays. */
	}

	return decoder->charge;
}
