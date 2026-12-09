# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# VBUS detection drivers: one source file per backend.

if(CONFIG_TESSERA_VBUS_DETECT)
  zephyr_library_named(tessera_vbus_detect)
  zephyr_library_sources_ifdef(CONFIG_TESSERA_VBUS_DETECT_NRF vbus_detect_nrf.c)
endif()
