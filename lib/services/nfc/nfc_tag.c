/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup nfc
 * @brief NFC content service: operations on the ST25DV tag.
 *
 * See nfc_tag.h.
 *
 * Tag configuration, kept in the EEPROM of the tag:
 *
 * | Register    | Value                  | Reason                                                 |
 * |-------------|------------------------|--------------------------------------------------------|
 * | GPO1        | GPO_EN, FIELD_CHANGE   | The GPO signals the RF field, also in low power down,  |
 * |             |                        | which wakes the badge from System OFF                  |
 * | EH_MODE     | 0                      | Energy harvesting after boot: V_EH powers the RF       |
 * |             |                        | presence LED in a field                                |
 * | RF_MNGT     | 0                      | RF interface enabled                                   |
 * | RFA1SS      | Writes forbidden       | No RF reader rewrites the vCard, and no RF password    |
 * |             |                        | opens it                                               |
 * | ENDA1-ENDA3 | End of the user memory | One area, so RFA1SS protects the whole memory          |
 * | LOCK_CCFILE | 0                      | Blocks 0 and 1, the capability container, writable     |
 * | LOCK_CFG    | Locked                 | RF readers cannot change the configuration             |
 *
 * Before the configuration is written, an RF reader can change the vCard and, with the factory
 * RF password, the configuration. Even on a configured tag, an RF reader can lock blocks 0 and 1
 * without password, which also stops I2C writes there until the I2C host unlocks them.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/st25dv.h>

#include "nfc_tag.h"
#include "nfc_tag_content.h"

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-1: Zephyr logging macro */
LOG_MODULE_DECLARE(nfc, CONFIG_TESSERA_NFC_LOG_LEVEL);

/** EEPROM row of the ST25DV: the unit of one write cycle. */
#define NFC_TAG_ROW_SIZE 16U

/** Rows of the tag content. */
#define NFC_TAG_ROW_COUNT (NFC_TAG_CONTENT_SIZE / NFC_TAG_ROW_SIZE)

/** Attempts to close the I2C security session, which keeps the tag out of low power down. */
#define NFC_TAG_CLOSE_ATTEMPTS 3

/** Wait between two attempts: an RF request lasts a few milliseconds. */
#define NFC_TAG_CLOSE_RETRY_DELAY K_MSEC(5)

BUILD_ASSERT((NFC_TAG_CONTENT_SIZE % NFC_TAG_ROW_SIZE) == 0U, "tag content not in whole rows");
BUILD_ASSERT(NFC_TAG_ROW_COUNT <= 32U, "one bit per row in a uint32_t");
BUILD_ASSERT(NFC_TAG_CONTENT_EMPTY_HEADER_SIZE <= NFC_TAG_ROW_SIZE, "empty header beyond row 0");
BUILD_ASSERT(NFC_TAG_CONTENT_SIZE <= ST25DV_MEMORY_SIZE_04KC, "tag content larger than 512 B");
BUILD_ASSERT(PROVISIONING_DATA_ST25DV_PASSWORD_SIZE == ST25DV_PASSWORD_SIZE,
	     "password sizes of the provisioning data and of the ST25DV differ");

/** Value of a static register in the tag configuration. */
struct nfc_tag_setting {
	/** Register address. */
	uint16_t address;
	/** Configured value. */
	uint8_t value;
};

/** Tag configuration, without the area ends, which depend on the memory size. */
static const struct nfc_tag_setting nfc_tag_settings[] = {
	{ST25DV_REGISTER_GPO1, ST25DV_GPO1_GPO_EN | ST25DV_GPO1_FIELD_CHANGE_EN},
	{ST25DV_REGISTER_EH_MODE, 0x00},
	{ST25DV_REGISTER_RF_MNGT, 0x00},
	{ST25DV_REGISTER_RFA1SS, ST25DV_RFASS_WRITE_FORBIDDEN},
	{ST25DV_REGISTER_LOCK_CCFILE, 0x00},
	{ST25DV_REGISTER_LOCK_CFG, ST25DV_LOCK_CFG_LOCKED},
};

BUILD_ASSERT(ARRAY_SIZE(nfc_tag_settings) <= 32U, "one bit per setting in a uint32_t");

/** Static registers of the area ends, ENDA1 to ENDA3. */
static const uint16_t nfc_tag_area_end_registers[ST25DV_AREA_END_COUNT] = {
	ST25DV_REGISTER_ENDA1,
	ST25DV_REGISTER_ENDA2,
	ST25DV_REGISTER_ENDA3,
};

/** The tag. */
static const struct device *const nfc_tag_device = DEVICE_DT_GET_ONE(st_st25dv);

/** Provisioning-data device of the chosen node, or NULL if the devicetree has none. */
#define NFC_TAG_PROVISIONING_DATA_DEVICE                                                           \
	COND_CODE_1(DT_HAS_CHOSEN(tessera_provisioning_data),                                      \
		    (DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data))), (NULL))

/** Provisioning data, which holds the ST25DV password. */
static const struct device *const nfc_tag_provisioning_data = NFC_TAG_PROVISIONING_DATA_DEVICE;

/** Image to write to the tag. */
static uint8_t nfc_tag_image[NFC_TAG_CONTENT_SIZE];
/** Content read from the tag. */
static uint8_t nfc_tag_current[NFC_TAG_CONTENT_SIZE];

/**
 * @brief Check that the ST25DV device is ready.
 *
 * @retval true  The device initialised.
 * @retval false The device did not initialise.
 */
bool nfc_tag_is_ready(void)
{
	return device_is_ready(nfc_tag_device);
}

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
int nfc_tag_set_event_callback(st25dv_gpo_callback_t callback, void *user_data)
{
	return st25dv_set_gpo_callback(nfc_tag_device, callback, user_data);
}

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
int nfc_tag_power_on(void)
{
	return pm_device_runtime_get(nfc_tag_device);
}

/**
 * @brief Let the tag go back to low power down after an operation.
 */
void nfc_tag_power_off(void)
{
	int result = pm_device_runtime_put(nfc_tag_device);

	if (result < 0) {
		LOG_WRN("Cannot release the power of the tag (%d)", result);
	}
}

/**
 * @brief Erase a buffer that held a password, so that no copy stays in memory.
 *
 * Volatile accesses: the compiler cannot drop the stores to a buffer that is not used again.
 *
 * @param buffer Buffer to erase.
 * @param length Length of the buffer in bytes.
 */
static void nfc_tag_erase(uint8_t *buffer, size_t length)
{
	volatile uint8_t *byte = buffer;

	for (size_t index = 0; index < length; index++) {
		byte[index] = 0;
	}
}

/**
 * @brief Open the I2C security session with the ST25DV password of the provisioning data.
 *
 * The password is read into a local buffer and erased once presented.
 *
 * @retval 0       The session is open.
 * @retval -ENOENT No provisioning data, or no ST25DV password in it.
 * @retval -EACCES The tag refused the password.
 * @retval <0      Other error from the ST25DV or provisioning-data driver.
 */
static int nfc_tag_open_session(void)
{
	uint8_t password[ST25DV_PASSWORD_SIZE];
	int result;

	if ((nfc_tag_provisioning_data == NULL) || !device_is_ready(nfc_tag_provisioning_data)) {
		return -ENOENT;
	}

	result = provisioning_data_read(nfc_tag_provisioning_data,
					PROVISIONING_DATA_ITEM_ST25DV_PASSWORD, password,
					sizeof(password));
	if (result == 0) {
		result = st25dv_open_session(nfc_tag_device, password);
	}

	nfc_tag_erase(password, sizeof(password));

	return result;
}

/**
 * @brief Close the I2C security session, so that the tag goes back to low power down.
 *
 * Retries while an RF request keeps the tag busy.
 *
 * @retval 0  The session is closed.
 * @retval <0 Error from the ST25DV driver: the session may still be open.
 */
static int nfc_tag_close_session(void)
{
	int result = -EBUSY;

	for (int attempt = 0; attempt < NFC_TAG_CLOSE_ATTEMPTS; attempt++) {
		if (attempt > 0) {
			k_sleep(NFC_TAG_CLOSE_RETRY_DELAY);
		}
		result = st25dv_close_session(nfc_tag_device);
		if (result != -EBUSY) {
			break;
		}
	}

	if (result != 0) {
		LOG_WRN("Cannot close the I2C security session (%d)", result);
	}

	return result;
}

/**
 * @brief Find the registers of the tag configuration that differ.
 *
 * @param[out] differing_settings One bit per entry of nfc_tag_settings that differs.
 * @param[out] area_ends Area ends of the configuration: one area.
 * @param[out] areas_differ The tag has more than one area.
 *
 * @retval 0  Success.
 * @retval <0 Error from the ST25DV driver.
 */
static int nfc_tag_compare_configuration(uint32_t *differing_settings, uint8_t *area_ends,
					 bool *areas_differ)
{
	struct st25dv_information information;
	uint8_t value;
	int result;

	result = st25dv_get_information(nfc_tag_device, &information);
	if (result != 0) {
		return result;
	}

	*differing_settings = 0U;
	for (size_t index = 0; index < ARRAY_SIZE(nfc_tag_settings); index++) {
		result = st25dv_read_configuration(nfc_tag_device, nfc_tag_settings[index].address,
						   &value);
		if (result != 0) {
			return result;
		}
		if (value != nfc_tag_settings[index].value) {
			*differing_settings |= BIT(index);
		}
	}

	*areas_differ = false;
	for (size_t index = 0; index < ST25DV_AREA_END_COUNT; index++) {
		area_ends[index] = ST25DV_AREA_END(information.memory_size - 1U);

		result = st25dv_read_configuration(nfc_tag_device,
						   nfc_tag_area_end_registers[index], &value);
		if (result != 0) {
			return result;
		}
		if (value != area_ends[index]) {
			*areas_differ = true;
		}
	}

	return 0;
}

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
int nfc_tag_configure(void)
{
	uint8_t area_ends[ST25DV_AREA_END_COUNT];
	uint32_t differing_settings = 0U;
	bool areas_differ = false;
	int close_result;
	int result;

	result = nfc_tag_compare_configuration(&differing_settings, area_ends, &areas_differ);
	if ((result != 0) || ((differing_settings == 0U) && !areas_differ)) {
		return result;
	}

	result = nfc_tag_open_session();
	if (result != 0) {
		/* A wrong password also closes the session: nothing to release. */
		return result;
	}

	if (areas_differ) {
		result = st25dv_set_area_ends(nfc_tag_device, area_ends);
	}
	for (size_t index = 0; (result == 0) && (index < ARRAY_SIZE(nfc_tag_settings)); index++) {
		if ((differing_settings & BIT(index)) != 0U) {
			result = st25dv_write_configuration(nfc_tag_device,
							    nfc_tag_settings[index].address,
							    nfc_tag_settings[index].value);
		}
	}

	close_result = nfc_tag_close_session();

	if (result == 0) {
		LOG_INF("Tag configuration written");
	}

	return (result != 0) ? result : close_result;
}

/**
 * @brief Unlock the blocks of the capability container if an RF reader has locked them.
 *
 * @retval 0       The blocks are writable from I2C.
 * @retval -EACCES The blocks are locked and the session does not open: no ST25DV password, or a
 *                 wrong one.
 * @retval <0      Other error from the ST25DV or provisioning-data driver.
 */
int nfc_tag_unlock_capability_container(void)
{
	int close_result;
	uint8_t locks;
	int result;

	result = st25dv_read_configuration(nfc_tag_device, ST25DV_REGISTER_LOCK_CCFILE, &locks);
	if ((result != 0) || (locks == 0U)) {
		return result;
	}

	LOG_WRN("Capability container locked by an RF reader");

	result = nfc_tag_open_session();
	if (result == -ENOENT) {
		return -EACCES;
	}
	if (result != 0) {
		return result;
	}

	result = st25dv_write_configuration(nfc_tag_device, ST25DV_REGISTER_LOCK_CCFILE, 0x00);
	close_result = nfc_tag_close_session();

	return (result != 0) ? result : close_result;
}

/**
 * @brief Find the rows of the tag content that change.
 *
 * @return One bit per row of nfc_tag_image that differs from nfc_tag_current.
 */
static uint32_t nfc_tag_changed_rows(void)
{
	uint32_t changed_rows = 0U;

	for (size_t row = 0; row < NFC_TAG_ROW_COUNT; row++) {
		const size_t offset = row * NFC_TAG_ROW_SIZE;

		if (memcmp(&nfc_tag_image[offset], &nfc_tag_current[offset], NFC_TAG_ROW_SIZE) !=
		    0) {
			changed_rows |= BIT(row);
		}
	}

	return changed_rows;
}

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
int nfc_tag_write_vcard(const uint8_t *vcard, size_t length)
{
	uint32_t changed_rows;
	int result;

	result = nfc_tag_content_build(vcard, length, nfc_tag_image);
	if (result != 0) {
		return result;
	}

	result = st25dv_read(nfc_tag_device, 0, nfc_tag_current, sizeof(nfc_tag_current));
	if (result != 0) {
		return result;
	}

	changed_rows = nfc_tag_changed_rows();
	if (changed_rows == 0U) {
		return 0;
	}

	/* An empty message first, so that readers see no vCard until row 0 is written. */
	(void)nfc_tag_content_build(NULL, 0, nfc_tag_current);
	result =
		st25dv_write(nfc_tag_device, 0, nfc_tag_current, NFC_TAG_CONTENT_EMPTY_HEADER_SIZE);

	for (size_t row = 1; (result == 0) && (row < NFC_TAG_ROW_COUNT); row++) {
		if ((changed_rows & BIT(row)) != 0U) {
			const size_t offset = row * NFC_TAG_ROW_SIZE;

			result = st25dv_write(nfc_tag_device, (uint16_t)offset,
					      &nfc_tag_image[offset], NFC_TAG_ROW_SIZE);
		}
	}

	if (result == 0) {
		result = st25dv_write(nfc_tag_device, 0, nfc_tag_image, NFC_TAG_ROW_SIZE);
	}
	if (result != 0) {
		return result;
	}

	result = st25dv_read(nfc_tag_device, 0, nfc_tag_current, sizeof(nfc_tag_current));
	if (result != 0) {
		return result;
	}

	return (memcmp(nfc_tag_current, nfc_tag_image, sizeof(nfc_tag_image)) == 0) ? 0 : -EIO;
}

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
int nfc_tag_read_vcard(uint8_t *vcard, size_t *length)
{
	size_t offset;
	int result;

	result = st25dv_read(nfc_tag_device, 0, nfc_tag_current, sizeof(nfc_tag_current));
	if (result != 0) {
		return result;
	}

	result = nfc_tag_content_parse(nfc_tag_current, &offset, length);
	if (result != 0) {
		return result;
	}

	(void)memcpy(vcard, &nfc_tag_current[offset], *length);

	return 0;
}
