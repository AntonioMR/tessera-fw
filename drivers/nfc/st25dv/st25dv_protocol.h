/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * ST25DV driver: I2C protocol constants shared by the driver and its emulator. Values from the
 * ST25DV04KC/16KC/64KC datasheet (DS13519).
 */

#ifndef TESSERA_DRIVERS_NFC_ST25DV_PROTOCOL_H_
#define TESSERA_DRIVERS_NFC_ST25DV_PROTOCOL_H_

#include <zephyr/sys/util.h>

#include <tessera/drivers/st25dv.h>

/*
 * Device select (7-bit address) = device code (4 bits), E2, E1, E0. E2 selects the system
 * configuration area (1) or the user memory, dynamic registers and mailbox (0). E1 is 1 for both;
 * E1 = 0 selects the RFSwitchOn/RFSwitchOff commands, which this driver does not use.
 */
#define ST25DV_DEVICE_SELECT_SYSTEM_AREA BIT(2)
#define ST25DV_DEVICE_SELECT_E1          BIT(1)

/* Every memory and register address is sent as two bytes, most significant first. */
#define ST25DV_ADDRESS_SIZE 2U

/*
 * The EEPROM is programmed in rows of 16 bytes (same address bits b15–b4). Each row written by
 * one sequential write costs one write cycle. Memory areas end on 32-byte boundaries, so a row
 * never crosses an area border.
 */
#define ST25DV_ROW_SIZE 16U

/* Maximum number of bytes of one sequential write. */
#define ST25DV_SEQUENTIAL_WRITE_MAX 256U

/* Block size of the RF interface, which MEM_SIZE counts in. */
#define ST25DV_BLOCK_SIZE 4U

/* Maximum EEPROM write time of one row (tW), up to 85 °C. */
#define ST25DV_WRITE_TIME_MAX_US 5000U

/* Maximum boot time after the low-power-down line goes low (tboot_LPD). */
#define ST25DV_BOOT_TIME_MAX_US 600U

/* Start of the dynamic registers, the first address after the largest user memory. */
#define ST25DV_DYNAMIC_REGISTERS_START 0x2000

/* Number of dynamic registers: 0x2000 to 0x2007. The mailbox follows. */
#define ST25DV_DYNAMIC_REGISTER_COUNT 8U

/*
 * I2C password commands, in the system configuration area: password address, password (MSB
 * first), validation code, password again. Present opens or closes the I2C security session at
 * the stop condition, with no write cycle. Write needs the session and starts a write cycle.
 */
#define ST25DV_PASSWORD_ADDRESS        0x0900
#define ST25DV_PASSWORD_PRESENT_CODE   0x09
#define ST25DV_PASSWORD_WRITE_CODE     0x07
#define ST25DV_PASSWORD_COMMAND_LENGTH (ST25DV_PASSWORD_SIZE + 1U + ST25DV_PASSWORD_SIZE)

/* Number of static registers: addresses 0x0000 to 0x0023, the last three reserved by ST. */
#define ST25DV_STATIC_REGISTER_COUNT 0x24U

/* Identification registers, contiguous in the system configuration area: MEM_SIZE to IC_REV. */
#define ST25DV_IDENTIFICATION_START ST25DV_REGISTER_MEM_SIZE
#define ST25DV_IDENTIFICATION_SIZE  13U

/* Offsets in the identification registers. */
#define ST25DV_IDENTIFICATION_MEMORY_SIZE  0  /* MEM_SIZE, 2 bytes, blocks - 1, LSB first */
#define ST25DV_IDENTIFICATION_BLOCK_SIZE   2  /* BLK_SIZE, bytes - 1 */
#define ST25DV_IDENTIFICATION_IC_REFERENCE 3  /* IC_REF */
#define ST25DV_IDENTIFICATION_UID          4  /* UID, 8 bytes, byte 0 (LSB) first */
#define ST25DV_IDENTIFICATION_IC_REVISION  12 /* IC_REV */

/* Fixed UID bytes: IC manufacturer code (ST) and the ISO/IEC 15693 allocation class. */
#define ST25DV_UID_MANUFACTURER_CODE      0x02
#define ST25DV_UID_MANUFACTURER_CODE_BYTE 6
#define ST25DV_UID_ALLOCATION_CLASS       0xe0
#define ST25DV_UID_ALLOCATION_CLASS_BYTE  7

#endif /* TESSERA_DRIVERS_NFC_ST25DV_PROTOCOL_H_ */
