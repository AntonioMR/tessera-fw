# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_settings_service)
zephyr_library_sources(
  settings_service_channels.c
  settings_service_schema.c
  settings_service_values.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_SETTINGS_SERVICE_MODULE
  settings_service_module.c
  settings_service_storage.c
)
