/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service, internal: operations on the ST25DV tag.
 *
 * They run on the queue of the module, which owns the tag (nfc_module.c), one at a time.
 */

#ifndef TESSERA_NFC_TAG_H_
#define TESSERA_NFC_TAG_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/drivers/st25dv.h>

/**
 * @brief Check that the ST25DV device is ready.
 *
 * @retval true  The device initialised.
 * @retval false The device did not initialise.
 */
bool nfc_tag_is_ready(void);

/**
 * @brief Set the callback of the GPO pulses of the tag.
 *
 * The callback runs in interrupt context on each pulse: the configured tag pulses when the RF
 * field appears, also in low power down.
 *
 * @param callback Callback, or NULL to stop the GPO interrupt.
 * @param user_data Passed to the callback.
 *
 * @retval 0        Success.
 * @retval -ENOTSUP The devicetree gives the tag no GPO line.
 * @retval <0       Other error from the ST25DV driver.
 */
int nfc_tag_set_event_callback(st25dv_gpo_callback_t callback, void *user_data);

/**
 * @brief Keep the tag powered for one operation.
 *
 * Between two driver calls the tag would go back to low power down, and the driver would boot and
 * identify it again on the next call. Each operation below runs between nfc_tag_power_on() and
 * nfc_tag_power_off().
 *
 * @retval 0  The tag is powered.
 * @retval <0 Error from device power management.
 */
int nfc_tag_power_on(void);

/**
 * @brief Let the tag go back to low power down after an operation.
 */
void nfc_tag_power_off(void);

/**
 * @brief Check the tag configuration and write the registers that differ.
 *
 * Opens the I2C security session only when a register differs, with the ST25DV password of the
 * provisioning data, and closes it before returning.
 *
 * @retval 0       The tag is configured.
 * @retval -ENOENT The provisioning data holds no ST25DV password.
 * @retval -EACCES The tag refused the password, or a write.
 * @retval <0      Other error from the ST25DV or provisioning-data driver.
 */
int nfc_tag_configure(void);

/**
 * @brief Unlock the blocks of the capability container if an RF reader has locked them.
 *
 * @retval 0       The blocks are writable from I2C.
 * @retval -EACCES The blocks are locked and the session does not open: no ST25DV password, or a
 *                 wrong one.
 * @retval <0      Other error from the ST25DV or provisioning-data driver.
 */
int nfc_tag_unlock_capability_container(void);

/**
 * @brief Write the tag content for a vCard and read it back.
 *
 * Writes only the rows that change. The tag holds an empty NDEF message while the rows are
 * written, and the first row, written last, makes the new vCard visible.
 *
 * @param vcard vCard. May be NULL if length is 0.
 * @param length Length of the vCard, 0 to NFC_TAG_CONTENT_VCARD_SIZE_MAX.
 *
 * @retval 0         The tag holds the vCard.
 * @retval -EMSGSIZE The vCard is too long.
 * @retval -EIO      The tag content does not read back as written.
 * @retval <0        Other error from the ST25DV driver.
 */
int nfc_tag_write_vcard(const uint8_t *vcard, size_t length);

/**
 * @brief Read the vCard of the tag.
 *
 * @param[out] vcard vCard, NFC_TAG_CONTENT_VCARD_SIZE_MAX bytes.
 * @param[out] length Length of the vCard. 0 for an empty NDEF message.
 *
 * @retval 0        Success.
 * @retval -ENODATA The tag holds no capability container.
 * @retval -EBADMSG The tag content does not have the layout of the service.
 * @retval <0       Other error from the ST25DV driver.
 */
int nfc_tag_read_vcard(uint8_t *vcard, size_t *length);

#endif /* TESSERA_NFC_TAG_H_ */
