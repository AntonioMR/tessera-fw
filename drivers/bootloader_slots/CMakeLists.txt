# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Bootloader slots drivers: one source file per backend. The rule of b0 is a file of its own, which
# the unit tests build without the nRF Connect SDK.

if(CONFIG_TESSERA_BOOTLOADER_SLOTS)
  zephyr_library_named(tessera_bootloader_slots)
  zephyr_library_sources_ifdef(CONFIG_TESSERA_BOOTLOADER_SLOTS_NRF
    bootloader_slots_b0.c
    bootloader_slots_nrf.c
  )
endif()
