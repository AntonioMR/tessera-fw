# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_fault)
zephyr_library_sources(
  fault_handler.c
  fault_record.c
  fault_service.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_FAULT_SUPERVISOR fault_supervisor.c)
