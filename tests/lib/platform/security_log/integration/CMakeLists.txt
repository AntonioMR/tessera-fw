# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_security_log_integration)

# The application state channel, which the log observes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# Module-internal header of the log: the storage, which the tests read directly.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/platform/security_log
)

# The writes and the erases of the storage fail when a test asks for it (src/security_log_test.c).
zephyr_ld_options(
  -Wl,--wrap=settings_save_one
  -Wl,--wrap=flash_area_erase
)

target_sources(app PRIVATE
  src/security_log_test.c
  src/test_security_log_bucket.c
  src/test_security_log_confirmed.c
  src/test_security_log_erase.c
  src/test_security_log_test_mode.c
  src/test_security_log_unreadable.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
