/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup provisioning_data
 * @brief Provisioning-data driver: public interface.
 */

#ifndef TESSERA_DRIVERS_PROVISIONING_DATA_H_
#define TESSERA_DRIVERS_PROVISIONING_DATA_H_

#include <stddef.h>

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup provisioning_data Provisioning-data driver
 * @ingroup drivers_layer
 * @brief The factory data of the unit, written once during production and read by the firmware.
 *
 * The device is the devicetree chosen node "tessera,provisioning-data".
 *
 * - Items: each item has a fixed size, given by provisioning_data_item_size(). An item that
 *   production has not written reads as -ENOENT, so the firmware also runs on a unit without
 *   provisioning data and decides itself what to do without the item.
 * - Backends: the emulated backend (compatible "tessera,provisioning-data-emulated") holds the
 *   items in RAM and the tests write them (<tessera/drivers/provisioning_data_emulated.h>). The
 *   backend of the product reads the UICR of the nRF52840.
 * - Secrets: some items, such as passwords, are secrets. The caller erases its copy as soon as it
 *   has used it. The driver keeps no copy outside its storage.
 * @{
 */

/** Size of the I2C password of the ST25DV NFC tag: 64 bits. */
#define PROVISIONING_DATA_ST25DV_PASSWORD_SIZE 8

/** Size of one host key of the STSAFE-A120 secure element: AES-128. */
#define PROVISIONING_DATA_STSAFE_A120_HOST_KEY_SIZE 16

/** Size of the host keys of the STSAFE-A120: the host MAC key, then the host cipher key. */
#define PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE                                               \
	(2 * PROVISIONING_DATA_STSAFE_A120_HOST_KEY_SIZE)

/** Size of the product serial number: an unsigned 32-bit number. */
#define PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_SIZE 4

/** Largest valid product serial number: the serial number has 8 decimal digits. */
#define PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_MAX 99999999U

/** Largest item, in bytes. */
#define PROVISIONING_DATA_ITEM_SIZE_MAX PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE

/** Item of the provisioning data. */
enum provisioning_data_item {
	/** I2C password of the ST25DV NFC tag, most significant byte first. A secret. */
	PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
	/**
	 * Host keys of the STSAFE-A120 secure element, which protect the commands and responses on
	 * I2C: the host MAC key, then the host cipher key, AES-128. Written in the device once,
	 * when the unit is paired with it. A secret.
	 */
	PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS,
	/**
	 * Product serial number of the unit, assigned by production and printed on its label: an
	 * unsigned 32-bit number, most significant byte first, from 1 to
	 * PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_MAX. Not a secret.
	 */
	PROVISIONING_DATA_ITEM_PRODUCT_SERIAL_NUMBER,
	/** Number of items. Not an item. */
	PROVISIONING_DATA_ITEM_COUNT,
};

/**
 * @brief Size of an item.
 *
 * @param item Item.
 *
 * @return Size of the item in bytes, or 0 if the item is unknown.
 */
static inline size_t provisioning_data_item_size(enum provisioning_data_item item)
{
	switch (item) {
	case PROVISIONING_DATA_ITEM_ST25DV_PASSWORD:
		return PROVISIONING_DATA_ST25DV_PASSWORD_SIZE;
	case PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS:
		return PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE;
	case PROVISIONING_DATA_ITEM_PRODUCT_SERIAL_NUMBER:
		return PROVISIONING_DATA_PRODUCT_SERIAL_NUMBER_SIZE;
	default:
		return 0;
	}
}

/**
 * @cond INTERNAL_HIDDEN
 *
 * Driver API. Use the functions below instead.
 */

typedef int (*provisioning_data_read_t)(const struct device *dev, enum provisioning_data_item item,
					void *buffer, size_t size);

__subsystem struct provisioning_data_driver_api {
	provisioning_data_read_t read;
};

/** @endcond */

/**
 * @brief Read an item of the provisioning data.
 *
 * @param dev Provisioning-data device.
 * @param item Item to read.
 * @param[out] buffer Value of the item. Erase it after use if the item is a secret.
 * @param size Size of the buffer: provisioning_data_item_size(item).
 *
 * @retval 0       Success.
 * @retval -EINVAL Unknown item, or size is not the size of the item.
 * @retval -ENOENT The item is not provisioned. The buffer is unchanged.
 * @retval <0      Other error from the backend.
 */
static inline int provisioning_data_read(const struct device *dev, enum provisioning_data_item item,
					 void *buffer, size_t size)
{
	return DEVICE_API_GET(provisioning_data, dev)->read(dev, item, buffer, size);
}

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_PROVISIONING_DATA_H_ */
