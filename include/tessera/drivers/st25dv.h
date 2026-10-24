/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * ST25DV driver: the I2C side of the STMicroelectronics ST25DV04KC, ST25DV16KC and ST25DV64KC
 * dynamic NFC tags (devicetree compatible "st,st25dv").
 *
 * - Variant: the identification, with the user memory size, is read from the device on the first
 *   call after each power-up, so the three variants are interchangeable without a firmware
 *   change. Initialisation does no I2C transfer.
 * - Power: the low-power-down line (lpd-gpios) is driven by device power management. With
 *   CONFIG_PM_DEVICE_RUNTIME and "zephyr,pm-device-runtime-auto" in the devicetree node, the
 *   device stays in low power down between calls. Each call resumes it and suspends it again, so
 *   volatile device state is lost between calls unless the caller holds a
 *   pm_device_runtime_get() reference. Without runtime power management the device is always
 *   powered.
 * - Timing: each call waits for the end of the EEPROM write cycles it starts, so the next call
 *   finds the device ready.
 * - Concurrency: the calls on one device are serialised.
 *
 * Errors common to every call:
 * - -EBUSY: the device does not answer. The RF interface is busy (an RF request has priority
 *   until it ends), or the device is not powered. Transient: the caller may retry later.
 * - -ENODEV: the device answers but is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 */

#ifndef TESSERA_DRIVERS_ST25DV_H_
#define TESSERA_DRIVERS_ST25DV_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Size of the unique identifier (ISO/IEC 15693 UID). */
#define ST25DV_UID_SIZE 8

/** IC reference of the ST25DV04KC. */
#define ST25DV_IC_REFERENCE_04KC 0x50

/** IC reference of the ST25DV16KC and ST25DV64KC. */
#define ST25DV_IC_REFERENCE_16KC_64KC 0x51

/** User memory size of the ST25DV04KC, in bytes. */
#define ST25DV_MEMORY_SIZE_04KC 512

/** User memory size of the ST25DV16KC, in bytes. */
#define ST25DV_MEMORY_SIZE_16KC 2048

/** User memory size of the ST25DV64KC, in bytes. */
#define ST25DV_MEMORY_SIZE_64KC 8192

/**
 * @name Static registers
 *
 * Addresses in the system configuration area, with the datasheet register names. The values are
 * stored in EEPROM and survive a power cycle.
 * @{
 */
#define ST25DV_REGISTER_GPO1        0x0000 /**< GPO events of the RF interface, GPO enable */
#define ST25DV_REGISTER_GPO2        0x0001 /**< GPO events of the I2C interface, pulse time */
#define ST25DV_REGISTER_EH_MODE     0x0002 /**< Energy harvesting after boot */
#define ST25DV_REGISTER_RF_MNGT     0x0003 /**< RF interface state after boot */
#define ST25DV_REGISTER_RFA1SS      0x0004 /**< Area 1 RF access protection */
#define ST25DV_REGISTER_ENDA1       0x0005 /**< Area 1 end */
#define ST25DV_REGISTER_RFA2SS      0x0006 /**< Area 2 RF access protection */
#define ST25DV_REGISTER_ENDA2       0x0007 /**< Area 2 end */
#define ST25DV_REGISTER_RFA3SS      0x0008 /**< Area 3 RF access protection */
#define ST25DV_REGISTER_ENDA3       0x0009 /**< Area 3 end */
#define ST25DV_REGISTER_RFA4SS      0x000a /**< Area 4 RF access protection */
#define ST25DV_REGISTER_I2CSS       0x000b /**< Areas 1 to 4 I2C access protection */
#define ST25DV_REGISTER_LOCK_CCFILE 0x000c /**< Write lock of blocks 0 and 1 */
#define ST25DV_REGISTER_FTM         0x000d /**< Fast transfer mode authorisation, watchdog */
#define ST25DV_REGISTER_I2C_CFG     0x000e /**< I2C device code, RF switch-off from I2C */
#define ST25DV_REGISTER_LOCK_CFG    0x000f /**< Lock of the configuration against RF writes */
#define ST25DV_REGISTER_LOCK_DSFID  0x0010 /**< DSFID lock (read only) */
#define ST25DV_REGISTER_LOCK_AFI    0x0011 /**< AFI lock (read only) */
#define ST25DV_REGISTER_DSFID       0x0012 /**< ISO/IEC 15693 DSFID (read only) */
#define ST25DV_REGISTER_AFI         0x0013 /**< ISO/IEC 15693 AFI (read only) */
#define ST25DV_REGISTER_MEM_SIZE    0x0014 /**< Memory size in blocks - 1, 2 bytes (read only) */
#define ST25DV_REGISTER_BLK_SIZE    0x0016 /**< Block size in bytes - 1 (read only) */
#define ST25DV_REGISTER_IC_REF      0x0017 /**< IC reference (read only) */
#define ST25DV_REGISTER_UID         0x0018 /**< Unique identifier, 8 bytes (read only) */
#define ST25DV_REGISTER_IC_REV      0x0020 /**< IC revision (read only) */
/** @} */

/** Identification of the device, read from its system configuration area. */
struct st25dv_information {
	/** Unique identifier, byte 0 (least significant) first, as stored in the device. */
	uint8_t uid[ST25DV_UID_SIZE];
	/** IC reference: ST25DV_IC_REFERENCE_04KC or ST25DV_IC_REFERENCE_16KC_64KC. */
	uint8_t ic_reference;
	/** IC revision. */
	uint8_t ic_revision;
	/** User memory size in bytes: one of the ST25DV_MEMORY_SIZE_* values. */
	uint16_t memory_size;
};

/**
 * @cond INTERNAL_HIDDEN
 *
 * Driver API. Use the functions below instead.
 */

typedef int (*st25dv_get_information_t)(const struct device *dev,
					struct st25dv_information *information);
typedef int (*st25dv_read_t)(const struct device *dev, uint16_t offset, void *buffer,
			     size_t length);
typedef int (*st25dv_write_t)(const struct device *dev, uint16_t offset, const void *data,
			      size_t length);

__subsystem struct st25dv_driver_api {
	st25dv_get_information_t get_information;
	st25dv_read_t read;
	st25dv_write_t write;
};

/** @endcond */

/**
 * @brief Read the identification of the device.
 *
 * @param dev ST25DV device.
 * @param[out] information Identification of the device.
 *
 * @retval 0       Success.
 * @retval -EBUSY  The device does not answer.
 * @retval -ENODEV The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0      Other error from the I2C or GPIO driver.
 */
static inline int st25dv_get_information(const struct device *dev,
					 struct st25dv_information *information)
{
	return DEVICE_API_GET(st25dv, dev)->get_information(dev, information);
}

/**
 * @brief Read user memory.
 *
 * A read may cross memory area borders. Bytes of an area that is read protected for I2C, while
 * the I2C security session is closed, read as 0xff.
 *
 * @param dev ST25DV device.
 * @param offset Offset of the first byte in the user memory.
 * @param[out] buffer Data read.
 * @param length Number of bytes to read. Zero does nothing.
 *
 * @retval 0       Success.
 * @retval -EINVAL The range is outside the user memory.
 * @retval -EBUSY  The device does not answer. Part of the buffer may have been filled.
 * @retval -ENODEV The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0      Other error from the I2C or GPIO driver.
 */
static inline int st25dv_read(const struct device *dev, uint16_t offset, void *buffer,
			      size_t length)
{
	return DEVICE_API_GET(st25dv, dev)->read(dev, offset, buffer, length);
}

/**
 * @brief Write user memory.
 *
 * The data is programmed one EEPROM row (16 bytes) at a time, and the call waits for each write
 * cycle to end. On error, the rows before the failing one stay written.
 *
 * @param dev ST25DV device.
 * @param offset Offset of the first byte in the user memory.
 * @param data Data to write.
 * @param length Number of bytes to write. Zero does nothing.
 *
 * @retval 0          Success.
 * @retval -EINVAL    The range is outside the user memory.
 * @retval -EACCES    The device refused the write: write-protected area or bytes, or fast
 *                    transfer mode enabled.
 * @retval -EBUSY     The device does not answer.
 * @retval -ETIMEDOUT A write cycle did not end within the maximum write time.
 * @retval -ENODEV    The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0         Other error from the I2C or GPIO driver.
 */
static inline int st25dv_write(const struct device *dev, uint16_t offset, const void *data,
			       size_t length)
{
	return DEVICE_API_GET(st25dv, dev)->write(dev, offset, data, length);
}

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_ST25DV_H_ */
