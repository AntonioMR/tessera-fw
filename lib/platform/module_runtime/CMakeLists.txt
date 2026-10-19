# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_module_runtime)
zephyr_library_sources(module_runtime.c)

# Module descriptors, sorted by their numeric start order, and listener registrations.
zephyr_linker_sources(SECTIONS module_runtime.ld)
zephyr_iterable_section(NAME module_runtime_module NUMERIC KVMA RAM_REGION GROUP RODATA_REGION)
zephyr_iterable_section(NAME module_runtime_listener KVMA RAM_REGION GROUP RODATA_REGION)
