/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_slots
 * @brief Bootloader slots driver: the slots of b0, the nRF Secure Immutable Bootloader.
 *
 * See <tessera/drivers/bootloader_slots.h>. The MCUboot of each slot carries the fw_info structure
 * of the nRF Connect SDK: its firmware version, which b0 compares with its monotonic counter, the
 * value that b0 writes over it when the image fails its checks (invalidated for good), and the
 * address b0 jumps to, the start of the code. The structure is found with the API of the SDK,
 * without a structure of the application itself (CONFIG_FW_INFO_API). The internal flash is mapped
 * in memory and readable: MCUboot only write-protects S0 and S1. The device has no init.
 */

/** Devicetree compatible of the nRF bootloader slots. */
#define DT_DRV_COMPAT tessera_nrf_bootloader_slots

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <fw_info.h>

#include <tessera/drivers/bootloader_slots.h>

#include "bootloader_slots_b0.h"

/** Configuration of an nRF bootloader slots device: the partitions of S0 and S1. */
struct bootloader_slots_nrf_config {
	/** Address of each slot in the memory map. */
	uint32_t slot_addresses[BOOTLOADER_SLOTS_COUNT];
	/** Size of each slot. */
	uint32_t slot_sizes[BOOTLOADER_SLOTS_COUNT];
};

/**
 * @brief Read the state of the slots from their fw_info structures.
 *
 * @param dev Bootloader slots device.
 * @param[out] state State of the slots.
 *
 * @retval 0 Always: a slot without a structure holds no bootloader.
 */
static int bootloader_slots_nrf_read(const struct device *dev, struct bootloader_slots_state *state)
{
	const struct bootloader_slots_nrf_config *config = dev->config;

	__ASSERT_NO_MSG(state != NULL);

	for (size_t slot = 0; slot < BOOTLOADER_SLOTS_COUNT; slot++) {
		const struct fw_info *info = fw_info_find(config->slot_addresses[slot]);

		state->slots[slot].present = (info != NULL);
		state->slots[slot].valid =
			(info != NULL) && (info->valid == CONFIG_FW_INFO_VALID_VAL);
		state->slots[slot].firmware_version = (info != NULL) ? info->version : 0U;
	}
	state->active = bootloader_slots_b0_choose(state->slots);

	return 0;
}

/**
 * @brief Read bytes of the code of the bootloader of a slot, from the address b0 jumps to.
 *
 * @param dev Bootloader slots device.
 * @param slot Slot, BOOTLOADER_SLOTS_S0 or BOOTLOADER_SLOTS_S1.
 * @param offset Offset from the start of the code.
 * @param[out] buffer Bytes read.
 * @param size Number of bytes.
 *
 * @retval 0       Success.
 * @retval -EINVAL No such slot, or the bytes are outside the slot.
 * @retval -ENOENT The slot holds no bootloader.
 */
static int bootloader_slots_nrf_read_code(const struct device *dev, int slot, uint32_t offset,
					  void *buffer, size_t size)
{
	const struct bootloader_slots_nrf_config *config = dev->config;
	const struct fw_info *info;
	uint32_t slot_end;
	uint32_t start;

	if ((slot != BOOTLOADER_SLOTS_S0) && (slot != BOOTLOADER_SLOTS_S1)) {
		return -EINVAL;
	}

	info = fw_info_find(config->slot_addresses[slot]);
	if (info == NULL) {
		return -ENOENT;
	}

	slot_end = config->slot_addresses[slot] + config->slot_sizes[slot];
	start = info->boot_address + offset;
	if ((info->boot_address < config->slot_addresses[slot]) || (start < info->boot_address) ||
	    (start > slot_end) || (size > (slot_end - start))) {
		return -EINVAL;
	}

	/* The internal flash is mapped in memory. */
	(void)memcpy(buffer, (const void *)(uintptr_t)start, size);

	return 0;
}

/** Driver API of the nRF bootloader slots. */
static DEVICE_API(bootloader_slots, bootloader_slots_nrf_api) = {
	.read = bootloader_slots_nrf_read,
	.read_code = bootloader_slots_nrf_read_code,
};

/**
 * @brief Address of slot @p index of instance @p inst: its partition in the memory map.
 *
 * @param inst Devicetree instance number.
 * @param index Index of the slot in the slots property.
 */
#define BOOTLOADER_SLOTS_NRF_ADDRESS(inst, index)                                                  \
	PARTITION_NODE_ADDRESS(DT_INST_PHANDLE_BY_IDX(inst, slots, index))

/**
 * @brief Size of slot @p index of instance @p inst.
 *
 * @param inst Devicetree instance number.
 * @param index Index of the slot in the slots property.
 */
#define BOOTLOADER_SLOTS_NRF_SIZE(inst, index)                                                     \
	DT_REG_SIZE(DT_INST_PHANDLE_BY_IDX(inst, slots, index))

/**
 * @brief Define the device of a devicetree instance.
 *
 * @param inst Devicetree instance number.
 */
#define BOOTLOADER_SLOTS_NRF_DEFINE(inst)                                                          \
	BUILD_ASSERT(DT_INST_PROP_LEN(inst, slots) == BOOTLOADER_SLOTS_COUNT,                      \
		     "the slots property lists S0 and S1");                                        \
	static const struct bootloader_slots_nrf_config bootloader_slots_nrf_config_##inst = {     \
		.slot_addresses = {BOOTLOADER_SLOTS_NRF_ADDRESS(inst, BOOTLOADER_SLOTS_S0),        \
				   BOOTLOADER_SLOTS_NRF_ADDRESS(inst, BOOTLOADER_SLOTS_S1)},       \
		.slot_sizes = {BOOTLOADER_SLOTS_NRF_SIZE(inst, BOOTLOADER_SLOTS_S0),               \
			       BOOTLOADER_SLOTS_NRF_SIZE(inst, BOOTLOADER_SLOTS_S1)},              \
	};                                                                                         \
	DEVICE_DT_INST_DEFINE(inst, NULL, NULL, NULL, &bootloader_slots_nrf_config_##inst,         \
			      POST_KERNEL, CONFIG_KERNEL_INIT_PRIORITY_DEVICE,                     \
			      &bootloader_slots_nrf_api);

/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-4: Zephyr device macros */
DT_INST_FOREACH_STATUS_OKAY(BOOTLOADER_SLOTS_NRF_DEFINE)
