# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_bootloader_indication)
zephyr_library_sources(bootloader_indication.c)
# Handler of the status hook of MCUboot, declared by the hook (lib/bootloader/status).
zephyr_library_include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../status)
