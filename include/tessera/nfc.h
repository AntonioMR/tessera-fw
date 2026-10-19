/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * NFC content service: health and quiesce state, published on nfc_state_channel, and RF events,
 * published on nfc_event_channel.
 */

#ifndef TESSERA_NFC_H_
#define TESSERA_NFC_H_

#include <stdbool.h>

#include <zephyr/zbus/zbus.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Message of nfc_state_channel. */
struct nfc_state_message {
	/** false after an unrecoverable fault, such as the ST25DV unreachable. */
	bool healthy;
	/** The ST25DV GPO is armed to signal an RF field, ready for System OFF or a reboot. */
	bool quiesced;
};

/** RF event of the NFC tag. */
enum nfc_event {
	/** An RF field was detected. */
	NFC_EVENT_RF_FIELD_DETECTED,
	/** A reader read the NDEF content. */
	NFC_EVENT_NDEF_READ,
};

/** Message of nfc_event_channel. */
struct nfc_event_message {
	/** Event. */
	enum nfc_event event;
};

/** State of the NFC content service. Published by the NFC content service only. */
ZBUS_CHAN_DECLARE(nfc_state_channel);

/** RF events of the NFC tag. Published by the NFC content service only. */
ZBUS_CHAN_DECLARE(nfc_event_channel);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_NFC_H_ */
