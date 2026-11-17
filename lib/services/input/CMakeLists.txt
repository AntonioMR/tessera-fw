# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_input_service)
zephyr_library_sources(
  input_service_channels.c
  input_service_recogniser.c
)
