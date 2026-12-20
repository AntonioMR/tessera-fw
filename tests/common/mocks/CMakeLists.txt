# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Shared FFF mocks of the Zephyr driver APIs, added to the tessera_test_common library.

zephyr_include_directories(include)

zephyr_library_sources_ifdef(CONFIG_TESSERA_FAKE_BOOTLOADER_SLOTS src/fake_bootloader_slots.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_FAKE_GPIO src/fake_gpio.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_FAKE_I2C src/fake_i2c.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_FAKE_ST25DV src/fake_st25dv.c)
