# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_settings_integration)

# The application state channel, which the service observes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# The writes, deletes and erases of the storage fail when a test asks for it (src/settings_test.c).
zephyr_ld_options(
  -Wl,--wrap=settings_save_one
  -Wl,--wrap=settings_delete
  -Wl,--wrap=flash_area_erase
)

target_sources(app PRIVATE
  src/settings_test.c
  src/test_settings_erase.c
  src/test_settings_failures.c
  src/test_settings_run.c
  src/test_settings_start.c
  src/test_settings_test_mode.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
