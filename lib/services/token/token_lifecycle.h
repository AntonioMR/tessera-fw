/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup token
 * @brief Token service, internal: the life cycle of the card, and its factory reset.
 *
 * - **Factory state.** An area of zeros: the setup of the PINs (token_pin.h) makes the card
 *   operational.
 * - **Terminated.** token_lifecycle_terminate() (TERMINATE DF) records the terminating state
 *   first, then erases the token: the keys of the secure element (token_key_wipe()), the PIN key,
 *   the cardholder certificates, the rest of the OpenPGP area, and last writes the header of a
 *   terminated card. Each step can run again, so a terminating card found later, after a power
 *   loss, finishes its erase (token_lifecycle_resume()).
 * - **Back to the factory state.** token_lifecycle_activate() (ACTIVATE FILE) erases the header
 *   of a terminated card.
 * - **Erase of the user data.** token_lifecycle_erase_part() erases everything and leaves the card
 *   in its factory state, whatever its state, one part at a time.
 *
 * The security key, the passwords, the vCard and the pairing of the secure element are not
 * touched. A unit that is not paired has a card in its factory state.
 *
 * Errors: those of token_store.h, token_key.h and token_pin.h.
 */

#ifndef TESSERA_TOKEN_LIFECYCLE_H_
#define TESSERA_TOKEN_LIFECYCLE_H_

#include <stddef.h>

#include "token_store.h"

/**
 * Parts of token_lifecycle_erase_part(): the signature key, the authentication key, the wrapping
 * key, the PIN key, each certificate, and the OpenPGP area.
 */
#define TOKEN_LIFECYCLE_ERASE_PART_COUNT (5U + TOKEN_STORE_CERTIFICATE_COUNT)

/**
 * @brief Terminate the card and erase the token.
 *
 * A terminated card only finishes its erase if a power loss cut it. The end of the erase is
 * recorded in the security event log.
 *
 * @return 0 once the card is terminated and erased, -EPERM in the factory state, or an error of
 *         the top of this file: the card then stays terminating, and the next call, resume or
 *         activation finishes the erase.
 */
int token_lifecycle_terminate(void);

/**
 * @brief Finish the erase of a terminating card: a power loss cut it.
 *
 * The end of a finished erase is recorded in the security event log.
 *
 * @return 0, also when there is nothing to finish or the unit is not paired, or an error of the
 *         top of this file.
 */
int token_lifecycle_resume(void);

/**
 * @brief Bring a terminated card back to its factory state, after its erase is finished.
 *
 * The return of a terminated card to its factory state is recorded in the security event log.
 *
 * @return 0, also without effect for a card that is not terminated, or an error of the top of
 *         this file.
 */
int token_lifecycle_activate(void);

/**
 * @brief Erase one part of the card in the erase of the user data: a key of the secure element, a
 * certificate, or the OpenPGP area.
 *
 * Does not read the card first: a card that is not valid, terminated or in its factory state is
 * erased too. After every part, the card is in its factory state. Each part can run again, and
 * does not need the others: the caller goes on after an error. A part stops at the first access
 * that fails. Nothing is recorded in the security event log.
 *
 * @param part Part, below TOKEN_LIFECYCLE_ERASE_PART_COUNT.
 *
 * @return 0, -EINVAL for another part, or an error of the top of token_lifecycle.h.
 */
int token_lifecycle_erase_part(size_t part);

#endif /* TESSERA_TOKEN_LIFECYCLE_H_ */
