# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_bootloader_recovery)
zephyr_library_sources(
  recovery_entry.c
  recovery_supervision.c
)
# Handler of the status hook of MCUboot, declared by the hook (lib/bootloader/status).
zephyr_library_include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../status)
# Stop of the bootloader pattern of LED-2 before a reset (lib/bootloader/indication).
zephyr_library_include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../indication)

# The supervision of recovery mode sees each line that serial recovery reads: the reference of
# MCUboot to console_read() is linked to __wrap_console_read() (recovery_supervision.c).
zephyr_ld_options(-Wl,--wrap=console_read)
