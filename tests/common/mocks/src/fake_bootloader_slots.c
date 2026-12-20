/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fake bootloader slots driver for unit tests (L1). See <tessera/test/fake_bootloader_slots.h>.
 */

#define DT_DRV_COMPAT tessera_fake_bootloader_slots

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/fff.h>

#include <tessera/drivers/bootloader_slots.h>
#include <tessera/test/fake_bootloader_slots.h>

DEFINE_FAKE_VALUE_FUNC(int, fake_bootloader_slots_read, const struct device *,
		       struct bootloader_slots_state *);
DEFINE_FAKE_VALUE_FUNC(int, fake_bootloader_slots_read_code, const struct device *, int, uint32_t,
		       void *, size_t);

static DEVICE_API(bootloader_slots, fake_bootloader_slots_api) = {
	.read = fake_bootloader_slots_read,
	.read_code = fake_bootloader_slots_read_code,
};

void fake_bootloader_slots_reset(void)
{
	RESET_FAKE(fake_bootloader_slots_read);
	RESET_FAKE(fake_bootloader_slots_read_code);
}

#define FAKE_BOOTLOADER_SLOTS_DEFINE(inst)                                                         \
	DEVICE_DT_INST_DEFINE(inst, NULL, NULL, NULL, NULL, POST_KERNEL,                           \
			      CONFIG_KERNEL_INIT_PRIORITY_DEVICE, &fake_bootloader_slots_api);

DT_INST_FOREACH_STATUS_OKAY(FAKE_BOOTLOADER_SLOTS_DEFINE)
