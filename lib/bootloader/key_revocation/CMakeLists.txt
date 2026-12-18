# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_bootloader_key_revocation)
zephyr_library_sources(key_revocation_store.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_BOOTLOADER_KEY_REVOCATION
  key_revocation_mcuboot.c
)
# Deviation D-8 (docs/coding_standard.md): with the medium profile of fault injection hardening,
# the functions of MCUboot that this file declares and defines return a volatile int (fih_ret),
# and -Wextra would report the qualifier on each of them.
set_source_files_properties(key_revocation_mcuboot.c PROPERTIES
  COMPILE_OPTIONS -Wno-ignored-qualifiers
)
# Handler of the status hook of MCUboot, declared by the hook (lib/bootloader/status), and the
# store of the first valid key (lib/bootloader/monotonic_store).
zephyr_library_include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/../status
  ${CMAKE_CURRENT_SOURCE_DIR}/../monotonic_store
)
