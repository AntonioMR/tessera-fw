/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Emulated provisioning data (devicetree compatible "tessera,provisioning-data-emulated"):
 * backend functions for the tests. The items are held in RAM. After boot no item is
 * provisioned, as on a unit before production.
 */

#ifndef TESSERA_DRIVERS_PROVISIONING_DATA_EMULATED_H_
#define TESSERA_DRIVERS_PROVISIONING_DATA_EMULATED_H_

#include <stddef.h>

#include <zephyr/device.h>

#include <tessera/drivers/provisioning_data.h>

#ifdef __cplusplus
extern "C" {
#endif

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
				     const void *data, size_t size);

/**
 * @brief Erase every item: the provisioning data of a unit before production.
 *
 * @param dev Emulated provisioning-data device.
 */
void provisioning_data_emulated_erase(const struct device *dev);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_PROVISIONING_DATA_EMULATED_H_ */
