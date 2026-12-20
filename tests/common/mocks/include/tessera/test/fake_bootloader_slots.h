/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake bootloader slots driver for unit tests (L1).
 *
 * A devicetree node with compatible "tessera,fake-bootloader-slots" becomes a bootloader slots
 * device whose driver API functions are the FFF fakes below. The module under test uses the
 * bootloader slots API (<tessera/drivers/bootloader_slots.h>).
 *
 * Default behaviour, restored before each test: every fake returns 0 and writes nothing. A test
 * gives a custom_fake to report slots or code.
 */

#ifndef TESSERA_TEST_FAKE_BOOTLOADER_SLOTS_H_
#define TESSERA_TEST_FAKE_BOOTLOADER_SLOTS_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/fff.h>

#include <tessera/drivers/bootloader_slots.h>

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_FAKE_VALUE_FUNC(int, fake_bootloader_slots_read, const struct device *,
			struct bootloader_slots_state *);
DECLARE_FAKE_VALUE_FUNC(int, fake_bootloader_slots_read_code, const struct device *, int, uint32_t,
			void *, size_t);

/** Reset every fake to its default behaviour. Called before each test by tests/common. */
void fake_bootloader_slots_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_TEST_FAKE_BOOTLOADER_SLOTS_H_ */
