/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup provisioning_data_emulated
 * @brief Emulated provisioning data: the items in RAM, written by the tests.
 *
 * See <tessera/drivers/provisioning_data.h> and <tessera/drivers/provisioning_data_emulated.h>.
 */

/** Devicetree compatible of the emulated provisioning data. */
#define DT_DRV_COMPAT tessera_provisioning_data_emulated

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/spinlock.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>

/** Run-time data of one device. */
struct provisioning_data_emulated_data {
	/** Protects the items: the tests write them while the firmware may read them. */
	struct k_spinlock lock;
	/** Value of each item, valid when provisioned. */
	uint8_t values[PROVISIONING_DATA_ITEM_COUNT][PROVISIONING_DATA_ITEM_SIZE_MAX];
	/** The item has been written. */
	bool provisioned[PROVISIONING_DATA_ITEM_COUNT];
};

/**
 * @brief Check an item and the size of its value.
 *
 * @param item Item.
 * @param size Size of the value.
 *
 * @retval true  Known item, and size is its size.
 * @retval false Unknown item, or another size.
 */
static bool provisioning_data_emulated_is_valid(enum provisioning_data_item item, size_t size)
{
	const size_t item_size = provisioning_data_item_size(item);

	return (item_size != 0U) && (size == item_size);
}

/**
 * @brief Read an item. Driver API function, see provisioning_data_read().
 *
 * @param dev Emulated provisioning-data device.
 * @param item Item to read.
 * @param[out] buffer Value of the item.
 * @param size Size of the buffer.
 *
 * @retval 0       Success.
 * @retval -EINVAL Unknown item, or size is not the size of the item.
 * @retval -ENOENT The item is not provisioned.
 */
static int provisioning_data_emulated_read(const struct device *dev,
					   enum provisioning_data_item item, void *buffer,
					   size_t size)
{
	struct provisioning_data_emulated_data *data = dev->data;
	k_spinlock_key_t key;
	int result = 0;

	if (!provisioning_data_emulated_is_valid(item, size)) {
		return -EINVAL;
	}

	key = k_spin_lock(&data->lock);
	if (data->provisioned[item]) {
		(void)memcpy(buffer, data->values[item], size);
	} else {
		result = -ENOENT;
	}
	k_spin_unlock(&data->lock, key);

	return result;
}

/**
 * @brief Provision an item, as production would.
 *
 * @param dev Emulated provisioning-data device.
 * @param item Item to write.
 * @param data Value of the item.
 * @param size Size of the value: provisioning_data_item_size(item).
 *
 * @retval 0       Success. A provisioned item is replaced.
 * @retval -EINVAL Unknown item, or size is not the size of the item.
 */
int provisioning_data_emulated_write(const struct device *dev, enum provisioning_data_item item,
				     const void *data, size_t size)
{
	struct provisioning_data_emulated_data *device_data = dev->data;
	k_spinlock_key_t key;

	if (!provisioning_data_emulated_is_valid(item, size)) {
		return -EINVAL;
	}

	key = k_spin_lock(&device_data->lock);
	(void)memcpy(device_data->values[item], data, size);
	device_data->provisioned[item] = true;
	k_spin_unlock(&device_data->lock, key);

	return 0;
}

/**
 * @brief Erase every item: the provisioning data of a unit before production.
 *
 * @param dev Emulated provisioning-data device.
 */
void provisioning_data_emulated_erase(const struct device *dev)
{
	struct provisioning_data_emulated_data *data = dev->data;
	volatile uint8_t *byte = &data->values[0][0];
	k_spinlock_key_t key;

	key = k_spin_lock(&data->lock);
	/* Volatile accesses: the compiler cannot drop the stores that erase the secrets. */
	for (size_t index = 0; index < sizeof(data->values); index++) {
		byte[index] = 0;
	}
	for (size_t item = 0; item < ARRAY_SIZE(data->provisioned); item++) {
		data->provisioned[item] = false;
	}
	k_spin_unlock(&data->lock, key);
}

/** Driver API of the emulated provisioning data. */
static DEVICE_API(provisioning_data, provisioning_data_emulated_api) = {
	.read = provisioning_data_emulated_read,
};

/**
 * @brief Define the device of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define PROVISIONING_DATA_EMULATED_DEFINE(inst)                                                    \
	static struct provisioning_data_emulated_data provisioning_data_emulated_data_##inst;      \
                                                                                                   \
	DEVICE_DT_INST_DEFINE(inst, NULL, NULL, &provisioning_data_emulated_data_##inst, NULL,     \
			      POST_KERNEL, CONFIG_KERNEL_INIT_PRIORITY_DEVICE,                     \
			      &provisioning_data_emulated_api);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(PROVISIONING_DATA_EMULATED_DEFINE)
