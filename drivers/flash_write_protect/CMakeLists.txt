# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Flash write protection drivers: one source file per backend.

if(CONFIG_TESSERA_FLASH_WRITE_PROTECT)
  zephyr_library_named(tessera_flash_write_protect)
  zephyr_library_sources_ifdef(CONFIG_TESSERA_FLASH_WRITE_PROTECT_NRF
    flash_write_protect_nrf.c
  )
endif()
