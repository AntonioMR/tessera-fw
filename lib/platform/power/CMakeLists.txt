# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_power)
zephyr_library_sources(
  power_channels.c
  power_charger_decoder.c
  power_system_off.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_POWER_MODULE power_module.c)
