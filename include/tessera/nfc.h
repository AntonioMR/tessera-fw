/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service: public interface.
 */

#ifndef TESSERA_NFC_H_
#define TESSERA_NFC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/zbus/zbus.h>

#include <tessera/user_data_erase.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup nfc NFC content service
 * @ingroup services_layer
 * @brief Health, tag configuration and quiesce state, published on nfc_state_channel, RF events,
 * published on nfc_event_channel, and the vCard of the tag.
 *
 * The service owns the ST25DV NFC tag. The tag holds the vCard in an NDEF message (NFC Forum Type
 * 5 Tag), which phones read without an application, also when the badge is not powered.
 *
 * - Tag configuration: at start-up and on nfc_configure_tag(), the service checks the
 *   configuration of the tag and writes what differs, in an I2C security session opened with the
 *   ST25DV password of the provisioning data. The configured tag forbids RF writes to its memory
 *   and to its configuration, signals the RF field on its GPO and powers the RF presence LED from
 *   the field. Without the password, or with a wrong one, the tag stays as it is and the state
 *   reports it as not configured.
 * - vCard: nfc_write_vcard() and nfc_read_vcard() write and read the vCard over I2C. RF readers
 *   cannot change it on a configured tag.
 * - RF events: the tag pulses its GPO when the field of a reader appears, also in low power down,
 *   and the service publishes NFC_EVENT_RF_FIELD_DETECTED on nfc_event_channel. A burst of
 *   pulses gives one event: a pulse gives an event only after
 *   CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS without pulses. The service publishes no event while
 *   it is quiesced. The tag signals no RF read: a phone that reads the vCard shows as the field
 *   of its approach.
 * - Calls: the functions below run on the queue of the service. They queue the request and wait
 *   for its end, bounded by a timeout. One request runs at a time.
 *
 * Errors common to the functions below:
 * - -ENODEV: the service is not running, or the device is not an ST25DV.
 * - -EAGAIN: the request did not end within the timeout. A request still waiting for another
 *   one is cancelled. A request already queued still runs to its end.
 * - -EBUSY: the tag does not answer: an RF request has priority until it ends. Before that, the
 *   service has run the whole operation again, which is harmless, for as long as
 *   CONFIG_TESSERA_NFC_RF_BUSY_RETRY_TIME_MS. Transient: the caller may retry later.
 * @{
 */

/** Largest vCard, in bytes. */
#define NFC_VCARD_SIZE_MAX 483

/** Message of nfc_state_channel. */
struct nfc_state_message {
	/**
	 * false after a fault of the tag: not an ST25DV, I2C error, or data that does not read
	 * back. The next successful operation sets it again.
	 */
	bool healthy;
	/** The ST25DV GPO is armed to signal an RF field, ready for System OFF or a reboot. */
	bool quiesced;
	/**
	 * The tag configuration is applied: RF writes forbidden, configuration locked against RF,
	 * GPO on the RF field, energy harvesting on.
	 */
	bool configured;
	/**
	 * In the services step of the erase of the user data: whether the vCard is erased.
	 * USER_DATA_ERASE_RESULT_NONE before the end, and outside that step.
	 */
	enum user_data_erase_result erase_result;
};

/** RF event of the NFC tag. */
enum nfc_event {
	/** The field of a reader appeared at the antenna of the tag. */
	NFC_EVENT_RF_FIELD_DETECTED,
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

/**
 * @brief Check the tag configuration and write what differs.
 *
 * Writes nothing when the tag is already configured. The state channel reports the result.
 *
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0          The tag is configured.
 * @retval -ENOENT    The provisioning data holds no ST25DV password: the tag is left as it is.
 * @retval -EACCES    The tag refused the password: the tag is left as it is.
 * @retval -ESHUTDOWN The service is quiesced for a reboot or System OFF.
 * @retval -ENODEV    See the common errors.
 * @retval -EAGAIN    See the common errors.
 * @retval -EBUSY     See the common errors. The configuration may be partly written.
 * @retval <0         Other error from the ST25DV driver.
 */
int nfc_configure_tag(k_timeout_t timeout);

/**
 * @brief Write the vCard to the tag.
 *
 * The service copies the vCard, so the caller may reuse its buffer as soon as the call returns.
 * The content is not checked: the caller supplies a vCard (text/vcard).
 *
 * The tag shows either the previous vCard or, while the new one is written, an empty NDEF
 * message: RF readers never see a partial vCard. If the write fails, the tag may hold the empty
 * message. Before the write, the service applies the tag configuration if it is not applied, and
 * unlocks the blocks of the capability container if an RF reader has locked them.
 *
 * @param vcard vCard. May be NULL if length is 0.
 * @param length Length of the vCard, 0 to NFC_VCARD_SIZE_MAX. 0 erases the vCard: the tag holds
 *               an empty NDEF message.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0          The tag holds the vCard and it reads back.
 * @retval -EINVAL    vcard is NULL with a length other than 0.
 * @retval -EMSGSIZE  The vCard is longer than NFC_VCARD_SIZE_MAX.
 * @retval -EACCES    The tag refused the write, for example blocks locked by an RF reader that
 *                    the service cannot unlock without the ST25DV password.
 * @retval -EIO       The tag content does not read back as written.
 * @retval -ESHUTDOWN The service is quiesced for a reboot or System OFF, or the user data are being
 *                    erased.
 * @retval -ENODEV    See the common errors.
 * @retval -EAGAIN    See the common errors.
 * @retval -EBUSY     See the common errors.
 * @retval <0         Other error from the ST25DV driver.
 */
int nfc_write_vcard(const uint8_t *vcard, size_t length, k_timeout_t timeout);

/**
 * @brief Read the vCard of the tag.
 *
 * @param[out] buffer vCard.
 * @param size Size of the buffer. NFC_VCARD_SIZE_MAX holds every vCard.
 * @param[out] length Length of the vCard, also on -ENOBUFS. 0 if the tag holds an empty NDEF
 *                    message.
 * @param timeout Longest wait for the end of the request.
 *
 * @retval 0        Success.
 * @retval -ENOBUFS The buffer is smaller than the vCard. Nothing is copied.
 * @retval -ENODATA The tag holds no NDEF content, as a factory-new tag.
 * @retval -EBADMSG The tag holds content that the service did not write.
 * @retval -ENODEV  See the common errors.
 * @retval -EAGAIN  See the common errors.
 * @retval -EBUSY   See the common errors.
 * @retval <0       Other error from the ST25DV driver.
 */
int nfc_read_vcard(uint8_t *buffer, size_t size, size_t *length, k_timeout_t timeout);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_NFC_H_ */
