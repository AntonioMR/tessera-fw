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
 *   pm_device_runtime_get() reference. The I2C security session holds one itself while it is
 *   open. Without runtime power management the device is always powered.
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
#include <zephyr/sys/util.h>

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

/** Last writable static register: GPO1 to LOCK_CFG can be written. */
#define ST25DV_REGISTER_WRITABLE_LAST ST25DV_REGISTER_LOCK_CFG

/**
 * @name I2CSS: I2C access protection of each area, two bits per area
 * @{
 */
/** Bit position of the protection of an area (1 to 4). */
#define ST25DV_I2CSS_SHIFT(area)         (2U * ((area) - 1U))
/** No protection. */
#define ST25DV_I2C_PROTECTION_NONE       0x0U
/** Writes need the I2C security session. */
#define ST25DV_I2C_PROTECTION_WRITE      0x1U
/** Reads and writes need the I2C security session. Not for area 1, which is always readable. */
#define ST25DV_I2C_PROTECTION_READ_WRITE 0x3U
/** @} */

/**
 * @name LOCK_CCFILE: write lock of the first two RF blocks (bytes 0–3 and 4–7)
 * @{
 */
#define ST25DV_LOCK_CCFILE_BLOCK0 BIT(0)
#define ST25DV_LOCK_CCFILE_BLOCK1 BIT(1)
/** @} */

/**
 * @name I2C_CFG: I2C device code and RF switch-off from I2C
 * @{
 */
/** Device code (address bits 6–3) and E0 (address bit 0): fixed by the devicetree address. */
#define ST25DV_I2C_CFG_ADDRESS_MASK        0x1fU
/** RFSwitchOff and RFSwitchOn commands allowed from I2C. */
#define ST25DV_I2C_CFG_RF_SWITCHOFF_ENABLE BIT(5)
/** @} */

/**
 * @name Dynamic registers
 *
 * Addresses in the user memory device select. The values are volatile.
 * @{
 */
#define ST25DV_DYNAMIC_REGISTER_GPO_CTRL 0x2000 /**< GPO output enable */
#define ST25DV_DYNAMIC_REGISTER_EH_CTRL  0x2002 /**< Energy harvesting control and power state */
#define ST25DV_DYNAMIC_REGISTER_RF_MNGT  0x2003 /**< RF interface disable and sleep */
#define ST25DV_DYNAMIC_REGISTER_I2C_SSO  0x2004 /**< I2C security session status (read only) */
#define ST25DV_DYNAMIC_REGISTER_IT_STS   0x2005 /**< Interrupt status, cleared on read */
#define ST25DV_DYNAMIC_REGISTER_MB_CTRL  0x2006 /**< Fast transfer mode control and status */
#define ST25DV_DYNAMIC_REGISTER_MB_LEN   0x2007 /**< Fast transfer mode message length */
/** @} */

/** I2C_SSO_Dyn: the I2C security session is open. */
#define ST25DV_I2C_SSO_OPEN BIT(0)

/** Size of the I2C password: 64 bits. */
#define ST25DV_PASSWORD_SIZE 8

/** Number of area end registers (ENDA1, ENDA2, ENDA3). Area 4 ends at the end of memory. */
#define ST25DV_AREA_END_COUNT 3

/** Granularity of the area ends, in bytes: area n ends at byte 32 x ENDAn + 31. */
#define ST25DV_AREA_GRANULARITY 32

/** Value of an area end register for an area whose last byte is at an offset. */
#define ST25DV_AREA_END(last_offset) ((uint8_t)((last_offset) / ST25DV_AREA_GRANULARITY))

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
typedef int (*st25dv_open_session_t)(const struct device *dev, const uint8_t *password);
typedef int (*st25dv_close_session_t)(const struct device *dev);
typedef int (*st25dv_change_password_t)(const struct device *dev, const uint8_t *new_password);
typedef int (*st25dv_read_configuration_t)(const struct device *dev, uint16_t address,
					   uint8_t *value);
typedef int (*st25dv_write_configuration_t)(const struct device *dev, uint16_t address,
					    uint8_t value);
typedef int (*st25dv_set_area_ends_t)(const struct device *dev, const uint8_t *area_ends);

__subsystem struct st25dv_driver_api {
	st25dv_get_information_t get_information;
	st25dv_read_t read;
	st25dv_write_t write;
	st25dv_open_session_t open_session;
	st25dv_close_session_t close_session;
	st25dv_change_password_t change_password;
	st25dv_read_configuration_t read_configuration;
	st25dv_write_configuration_t write_configuration;
	st25dv_set_area_ends_t set_area_ends;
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

/**
 * @brief Open the I2C security session by presenting the I2C password.
 *
 * The session grants write access to the static registers and to the I2C password, and the
 * access to the areas protected for I2C (I2CSS). An open session keeps the device powered (out of
 * low power down) until st25dv_close_session(), because power-down closes it. Presenting a
 * wrong password closes the session.
 *
 * The password is not kept by the driver. The caller supplies it, from the provisioning data of
 * the unit: no password is built into the firmware.
 *
 * @param dev ST25DV device.
 * @param password I2C password, ST25DV_PASSWORD_SIZE bytes, most significant byte first.
 *
 * @retval 0       The session is open.
 * @retval -EACCES Wrong password: the session is closed.
 * @retval -EBUSY  The device does not answer.
 * @retval -ENODEV The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0      Other error from the I2C or GPIO driver, or from power management.
 */
static inline int st25dv_open_session(const struct device *dev, const uint8_t *password)
{
	return DEVICE_API_GET(st25dv, dev)->open_session(dev, password);
}

/**
 * @brief Close the I2C security session.
 *
 * Presents a wrong password, which closes the session, and lets the device go back to low power
 * down. Does nothing harmful if the session is already closed.
 *
 * @param dev ST25DV device.
 *
 * @retval 0       The session is closed.
 * @retval -EBUSY  The device does not answer: the session may still be open, call again.
 * @retval -ENODEV The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0      Other error from the I2C or GPIO driver, or from power management.
 */
static inline int st25dv_close_session(const struct device *dev)
{
	return DEVICE_API_GET(st25dv, dev)->close_session(dev);
}

/**
 * @brief Change the I2C password.
 *
 * Needs the I2C security session. The new password takes effect at the end of the write cycle,
 * and the session stays open.
 *
 * @param dev ST25DV device.
 * @param new_password New I2C password, ST25DV_PASSWORD_SIZE bytes, most significant byte first.
 *
 * @retval 0          Success.
 * @retval -EACCES    The I2C security session is closed.
 * @retval -EBUSY     The device does not answer.
 * @retval -ETIMEDOUT The write cycle did not end within the maximum write time.
 * @retval -ENODEV    The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0         Other error from the I2C or GPIO driver.
 */
static inline int st25dv_change_password(const struct device *dev, const uint8_t *new_password)
{
	return DEVICE_API_GET(st25dv, dev)->change_password(dev, new_password);
}

/**
 * @brief Read a static register of the system configuration area.
 *
 * Reading needs no security session.
 *
 * @param dev ST25DV device.
 * @param address Register address: one of the ST25DV_REGISTER_* values, or a byte of a
 *                multi-byte register.
 * @param[out] value Register value.
 *
 * @retval 0       Success.
 * @retval -EINVAL No static register at this address.
 * @retval -EBUSY  The device does not answer.
 * @retval -ENODEV The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0      Other error from the I2C or GPIO driver.
 */
static inline int st25dv_read_configuration(const struct device *dev, uint16_t address,
					    uint8_t *value)
{
	return DEVICE_API_GET(st25dv, dev)->read_configuration(dev, address, value);
}

/**
 * @brief Write a static register of the system configuration area.
 *
 * Needs the I2C security session. The new value takes effect at once and is kept in EEPROM. The
 * area ends are set with st25dv_set_area_ends(), which respects their programming order.
 *
 * @param dev ST25DV device.
 * @param address Register address, ST25DV_REGISTER_GPO1 to ST25DV_REGISTER_WRITABLE_LAST.
 * @param value New value. For I2C_CFG, the device code and E0 bits must match the devicetree
 *              address: the driver does not move the device to another address.
 *
 * @retval 0          Success.
 * @retval -EINVAL    Not a writable register, or a change of the I2C address.
 * @retval -EACCES    The device refused the write: I2C security session closed, or an area end
 *                    that breaks the programming rules.
 * @retval -EBUSY     The device does not answer.
 * @retval -ETIMEDOUT The write cycle did not end within the maximum write time.
 * @retval -ENODEV    The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0         Other error from the I2C or GPIO driver.
 */
static inline int st25dv_write_configuration(const struct device *dev, uint16_t address,
					     uint8_t value)
{
	return DEVICE_API_GET(st25dv, dev)->write_configuration(dev, address, value);
}

/**
 * @brief Split the user memory into areas.
 *
 * Writes ENDA1, ENDA2 and ENDA3 in the order the device requires, and skips the registers that
 * already hold their value. Needs the I2C security session. The area protections (RFAnSS, I2CSS)
 * do not move with the areas.
 *
 * Valid ends, with "last" = ST25DV_AREA_END(memory size - 1):
 * - 1 area: last, last, last.
 * - 2 areas: end1 < last, last, last.
 * - 3 areas: end1 < end2 < last, last.
 * - 4 areas: end1 < end2 < end3 < last.
 *
 * @param dev ST25DV device.
 * @param area_ends ENDA1, ENDA2 and ENDA3: area n ends at byte 32 x ENDAn + 31 (see
 *                  ST25DV_AREA_END()).
 *
 * @retval 0          Success.
 * @retval -EINVAL    Invalid area ends for the memory size of the device.
 * @retval -EACCES    The device refused a write: I2C security session closed.
 * @retval -EBUSY     The device does not answer. The areas may be partly changed.
 * @retval -ETIMEDOUT A write cycle did not end within the maximum write time.
 * @retval -ENODEV    The device is not an ST25DV04KC, ST25DV16KC or ST25DV64KC.
 * @retval <0         Other error from the I2C or GPIO driver.
 */
static inline int st25dv_set_area_ends(const struct device *dev, const uint8_t *area_ends)
{
	return DEVICE_API_GET(st25dv, dev)->set_area_ends(dev, area_ends);
}

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_ST25DV_H_ */
