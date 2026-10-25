# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Provisioning-data drivers: one source file per backend.

if(CONFIG_TESSERA_PROVISIONING_DATA)
  zephyr_library_named(tessera_provisioning_data)
  zephyr_library_sources_ifdef(CONFIG_TESSERA_PROVISIONING_DATA_EMULATED
    provisioning_data_emulated.c
  )
endif()
