# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_key_revocation_unit)

# Module-internal headers of the store of the first valid key and of the monotonic store.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/bootloader/key_revocation
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/bootloader/monotonic_store
)
target_sources(app PRIVATE src/test_key_revocation_store.c)
