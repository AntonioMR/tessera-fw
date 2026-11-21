/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120
 * @brief Platform types of STSELib (the stse_platform_generic.h of its porting guide).
 */

#ifndef TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_PLATFORM_GENERIC_H_
#define TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_PLATFORM_GENERIC_H_

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/toolchain.h>

#define PLAT_UI8  uint8_t  /**< Unsigned 8-bit integer. */
#define PLAT_UI16 uint16_t /**< Unsigned 16-bit integer. */
#define PLAT_UI32 uint32_t /**< Unsigned 32-bit integer. */
#define PLAT_UI64 uint64_t /**< Unsigned 64-bit integer. */
#define PLAT_I8   int8_t   /**< Signed 8-bit integer. */
#define PLAT_I16  int16_t  /**< Signed 16-bit integer. */
#define PLAT_I32  int32_t  /**< Signed 32-bit integer. */

#define PLAT_PACKED_STRUCT __packed /**< Attribute of a packed structure. */

#endif /* TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_PLATFORM_GENERIC_H_ */
