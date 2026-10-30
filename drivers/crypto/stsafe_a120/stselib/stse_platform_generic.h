/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Platform types of STSELib (the stse_platform_generic.h of its porting guide).
 */

#ifndef TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_PLATFORM_GENERIC_H_
#define TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_PLATFORM_GENERIC_H_

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/toolchain.h>

#define PLAT_UI8  uint8_t
#define PLAT_UI16 uint16_t
#define PLAT_UI32 uint32_t
#define PLAT_UI64 uint64_t
#define PLAT_I8   int8_t
#define PLAT_I16  int16_t
#define PLAT_I32  int32_t

#define PLAT_PACKED_STRUCT __packed

#endif /* TESSERA_DRIVERS_CRYPTO_STSAFE_A120_STSELIB_STSE_PLATFORM_GENERIC_H_ */
