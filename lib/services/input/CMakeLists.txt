# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_input_service)
zephyr_library_sources(
  input_service_buttons.c
  input_service_channels.c
  input_service_recogniser.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_INPUT_SERVICE_MODULE
  input_service_module.c
)
