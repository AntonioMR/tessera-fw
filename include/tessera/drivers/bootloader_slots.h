/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup bootloader_slots
 * @brief Bootloader slots driver: public interface.
 */

#ifndef TESSERA_DRIVERS_BOOTLOADER_SLOTS_H_
#define TESSERA_DRIVERS_BOOTLOADER_SLOTS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup bootloader_slots Bootloader slots driver
 * @ingroup drivers_layer
 * @brief The slots of the updatable bootloader, as the first-stage bootloader sees them.
 *
 * The first-stage bootloader, which cannot be updated, starts one of two copies of the updatable
 * bootloader, one in each slot (S0 and S1). The driver tells which slots hold a bootloader, its
 * firmware version, whether the first-stage bootloader still accepts it, and which slot runs, by
 * the rule of the first-stage bootloader. Each microcontroller family has its own backend; the
 * users reach it through this interface only. On the nRF52840: the slots of the nRF Secure
 * Immutable Bootloader (b0) of the nRF Connect SDK, read from their fw_info structures (devicetree
 * compatible "tessera,nrf-bootloader-slots").
 * @{
 */

/** Slots of the updatable bootloader: S0 and S1. */
#define BOOTLOADER_SLOTS_COUNT 2U

/** Slot S0. */
#define BOOTLOADER_SLOTS_S0 0

/** Slot S1. */
#define BOOTLOADER_SLOTS_S1 1

/** No slot runs a bootloader: none is valid. */
#define BOOTLOADER_SLOTS_NONE (-1)

/** State of one slot. */
struct bootloader_slot_state {
	/** The slot holds a bootloader: its metadata is found. */
	bool present;
	/** The first-stage bootloader accepts it: it has not invalidated it. */
	bool valid;
	/** Firmware version of the bootloader, which the first-stage bootloader compares; 0 when
	 * the slot holds none.
	 */
	uint32_t firmware_version;
};

/** State of the slots. */
struct bootloader_slots_state {
	/** State of S0 and S1. */
	struct bootloader_slot_state slots[BOOTLOADER_SLOTS_COUNT];
	/** Slot that runs, BOOTLOADER_SLOTS_S0 or BOOTLOADER_SLOTS_S1, or BOOTLOADER_SLOTS_NONE. */
	int active;
};

/**
 * @brief Read the state of the slots: implementation of bootloader_slots_read().
 *
 * @param dev Bootloader slots device.
 * @param[out] state State of the slots.
 *
 * @return See bootloader_slots_read().
 */
typedef int (*bootloader_slots_read_t)(const struct device *dev,
				       struct bootloader_slots_state *state);

/**
 * @brief Read bytes of the code of the bootloader of a slot: implementation of
 * bootloader_slots_read_code().
 *
 * @param dev Bootloader slots device.
 * @param slot Slot, BOOTLOADER_SLOTS_S0 or BOOTLOADER_SLOTS_S1.
 * @param offset Offset from the start of the code.
 * @param[out] buffer Bytes read.
 * @param size Number of bytes.
 *
 * @return See bootloader_slots_read_code().
 */
typedef int (*bootloader_slots_read_code_t)(const struct device *dev, int slot, uint32_t offset,
					    void *buffer, size_t size);

/** Driver API of the bootloader slots. */
__subsystem struct bootloader_slots_driver_api {
	/** Read the state of the slots. */
	bootloader_slots_read_t read;
	/** Read bytes of the code of the bootloader of a slot. */
	bootloader_slots_read_code_t read_code;
};

/**
 * @brief Read the state of the slots: what each holds, and which one runs.
 *
 * @param dev Bootloader slots device.
 * @param[out] state State of the slots.
 *
 * @retval 0  Success.
 * @retval <0 The slots cannot be read.
 */
static inline int bootloader_slots_read(const struct device *dev,
					struct bootloader_slots_state *state)
{
	return DEVICE_API_GET(bootloader_slots, dev)->read(dev, state);
}

/**
 * @brief Read bytes of the code of the bootloader of a slot, from the start of its code: its
 * vector table.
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
static inline int bootloader_slots_read_code(const struct device *dev, int slot, uint32_t offset,
					     void *buffer, size_t size)
{
	return DEVICE_API_GET(bootloader_slots, dev)->read_code(dev, slot, offset, buffer, size);
}

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_BOOTLOADER_SLOTS_H_ */
