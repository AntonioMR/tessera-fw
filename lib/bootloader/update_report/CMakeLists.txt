# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_update_report)
zephyr_library_sources(update_report.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_BOOTLOADER_UPDATE_REPORT
  update_report_mcuboot.c
)
# Deviation D-8 (docs/coding_standard.md): with the medium profile of fault injection hardening,
# bootutil/bootutil_public.h declares functions of MCUboot that return a volatile int (fih_ret), and
# -Wextra would report the qualifier on each.
set_source_files_properties(update_report_mcuboot.c PROPERTIES
  COMPILE_OPTIONS -Wno-ignored-qualifiers
)
# Handler of the status hook of MCUboot, declared by the hook (lib/bootloader/status).
zephyr_library_include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../status)
