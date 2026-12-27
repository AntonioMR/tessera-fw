# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_nfc_unit)

# Module-internal headers of the NFC content service.
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/nfc)
target_sources(app PRIVATE
  src/test_event_debounce.c
  src/test_tag_content.c
)
