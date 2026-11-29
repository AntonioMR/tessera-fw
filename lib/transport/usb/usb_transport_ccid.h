/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport, module-internal: the CCID interface of the token.
 *
 * The CCID interface is a smart card reader with one slot, whose card is the token. The host
 * finds it by its class and drives it through PC/SC: pcscd and its CCID driver on Linux, the
 * class driver of Windows and macOS. Its commands go to the token service, on the queue of the
 * token, while the queue of the USB transport waits for nothing.
 */

#ifndef TESSERA_USB_TRANSPORT_CCID_H_
#define TESSERA_USB_TRANSPORT_CCID_H_

#include <stdbool.h>

#include <tessera/token.h>

/**
 * @brief Prepare the CCID interface. Called by the init of the module, before the USB device is
 * initialised.
 *
 * Reads the state of the token, published before the module was prepared.
 */
void usb_transport_ccid_init(void);

/**
 * @brief Follow the state of the token: the card is present while the token is available.
 * Runs on the queue of the USB transport.
 *
 * @param message State of the token.
 */
void usb_transport_ccid_on_token_state(const struct token_state_message *message);

/**
 * @brief Take the answer that the token announces. Runs on the queue of the USB transport.
 *
 * @param message Event of the token.
 */
void usb_transport_ccid_on_token_event(const struct token_event_message *message);

/**
 * @brief Tell the module whether the host has the card powered on: a token session is open.
 * Implemented by the module. Runs on the queue of the USB transport only.
 *
 * @param open The session is open.
 */
void usb_transport_module_set_session_open(bool open);

#endif /* TESSERA_USB_TRANSPORT_CCID_H_ */
